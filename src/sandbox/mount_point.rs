//! Coordinate bwrap mount points across independent fnox processes.
use std::fs::{self, File, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub struct MountPoint {
    path: PathBuf,
    file: File,
    marker: PathBuf,
    lease: File,
}

// All launches must agree even across login sessions and HOME overrides.
// Look for our directory before choosing an unused name: a foreign entry
// that occupied an earlier name may have disappeared in the meantime.
fn registry_path(base: &Path, uid: u32) -> io::Result<PathBuf> {
    let prefix = format!("fnox-bwrap-{uid}-");
    let mut existing = None;
    let mut occupied = std::collections::BTreeSet::new();
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(index) = name
            .to_str()
            .and_then(|s| s.strip_prefix(&prefix))
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        // Ignore aliases such as -00, which must not tie the real -0.
        if name.to_str() != Some(format!("{prefix}{index}").as_str()) {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        // A writable /tmp allows unrelated sibling directories. Prefer
        // the oldest private directory, breaking ties by canonical index.
        if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o777 == 0o700 {
            let candidate = (meta.created().ok(), index);
            existing = Some(existing.map_or(candidate, |old| std::cmp::min(old, candidate)));
        }
        occupied.insert(index);
    }
    if let Some((_, index)) = existing {
        return Ok(base.join(format!("{prefix}{index}")));
    }
    let index = (0..).find(|i| !occupied.contains(i)).unwrap();
    Ok(base.join(format!("{prefix}{index}")))
}

pub(super) fn registry() -> PathBuf {
    static DIR: std::sync::LazyLock<PathBuf> = std::sync::LazyLock::new(|| {
        let uid = nix::unistd::geteuid().as_raw();
        let base = super::canonicalize_lossy(Path::new("/tmp"));
        registry_path(&base, uid).unwrap_or_else(|_| base.join(format!("fnox-bwrap-{uid}-0")))
    });
    DIR.clone()
}

#[test]
fn a_foreign_entry_cannot_displace_an_active_registry() {
    let root = tempfile::tempdir().unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let first = registry_path(root.path(), uid).unwrap();
    File::create(&first).unwrap();
    let second = registry_path(root.path(), uid).unwrap();
    fs::DirBuilder::new().mode(0o700).create(&second).unwrap();
    fs::remove_file(first).unwrap();
    for suffix in ["00", "2", "999"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.path().join(format!("fnox-bwrap-{uid}-{suffix}")))
            .unwrap();
    }
    assert_eq!(registry_path(root.path(), uid).unwrap(), second);
}

// Include dangling symlinks, since bwrap can create a missing target.
pub(super) fn reserved(path: &Path) -> bool {
    let dir = registry();
    path.starts_with(&dir) || super::follow_links(path).starts_with(dir)
}

// Serialize joining with last-user removal. No directory lock is held
// while running the command.
pub(super) fn lock_registry() -> io::Result<File> {
    let dir = registry();
    if let Err(e) = fs::DirBuilder::new().mode(0o700).create(&dir)
        && e.kind() != io::ErrorKind::AlreadyExists
    {
        return Err(e);
    }
    let directory = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&dir)?;
    let meta = directory.metadata()?;
    if meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("insecure bwrap mount point directory"));
    }
    // Concurrent initializers may have observed different occupied names.
    // Refuse a split registry before creating any project files.
    static VERIFIED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if VERIFIED.get().is_none() {
        if registry_path(dir.parent().unwrap(), meta.uid())? != dir {
            return Err(io::Error::other("bwrap mount point directory changed"));
        }
        let _ = VERIFIED.set(());
    }
    directory.lock()?;
    Ok(directory)
}

fn unused(lease: &File) -> io::Result<bool> {
    match lease.try_lock() {
        Ok(()) => Ok(true),
        Err(TryLockError::WouldBlock) => Ok(false),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

impl MountPoint {
    pub fn acquire(path: PathBuf) -> io::Result<Option<Self>> {
        let _registry = lock_registry()?;
        // O_PATH pins the inode without requiring read access or opening
        // special files for I/O.
        let (file, created) = match File::options()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(file) => (file, false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (
                File::options()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?,
                true,
            ),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() != 0 {
            return Ok(None);
        }
        // A hard link at another name is not our mount point.
        let name = blake3::hash(path.as_os_str().as_encoded_bytes());
        let marker = registry().join(format!("{}-{}-{name}", meta.dev(), meta.ino()));
        let lease = match File::options()
            .read(true)
            .write(true)
            .create(created)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&marker)
        {
            Ok(lease) => lease,
            Err(e) if !created && e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                if created {
                    let _ = remove_if_unchanged(&path, &file);
                }
                return Err(e);
            }
        };
        if !created && unused(&lease)? {
            // A stale record after a crash is not evidence of ownership.
            fs::remove_file(marker)?;
            return Ok(None);
        }
        lease.lock_shared()?;
        Ok(Some(Self {
            path,
            file,
            marker,
            lease,
        }))
    }

    fn release(&self) -> io::Result<()> {
        let _registry = lock_registry()?;
        self.lease.unlock()?;
        if unused(&self.lease)? {
            fs::remove_file(&self.marker)?;
            remove_if_unchanged(&self.path, &self.file)?;
        }
        Ok(())
    }
}

fn remove_if_unchanged(path: &Path, file: &File) -> io::Result<()> {
    let original = file.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if current.len() == 0 && current.dev() == original.dev() && current.ino() == original.ino() {
        fs::remove_file(path)?;
    }
    Ok(())
}

impl Drop for MountPoint {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            tracing::debug!(?error, path = %self.path.display(), "could not remove sandbox mount point");
        }
    }
}
