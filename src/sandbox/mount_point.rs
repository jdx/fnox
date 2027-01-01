//! Coordinate bwrap mount points across independent fnox processes.
use std::fs::{self, File, TryLockError};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub struct MountPoint {
    path: PathBuf,
    _parent: File,
    file: File,
    marker: PathBuf,
    lease: File,
}

// All launches must agree even across login sessions and HOME overrides.
// A foreign entry can occupy a name in /tmp, so identify our directories
// by ownership and permissions before opening any of them.
fn candidates(base: &Path, uid: u32) -> io::Result<(Vec<PathBuf>, PathBuf)> {
    let prefix = format!("fnox-bwrap-{uid}-");
    let mut existing = Vec::new();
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
        if name.to_str() != Some(format!("{prefix}{index}").as_str()) {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if meta.is_dir() && meta.uid() == uid && meta.mode() & 0o777 == 0o700 {
            existing.push(entry.path());
        }
        occupied.insert(index);
    }
    existing.sort();
    let index = (0..).find(|i| !occupied.contains(i)).unwrap();
    Ok((existing, base.join(format!("{prefix}{index}"))))
}

// Publish a choice under locks on the private candidates, never on /tmp.
// A process that creates a second candidate after our scan must also lock
// ours before publishing, and will see our choice. Sort to avoid deadlocks.
fn initialize(base: &Path, uid: u32) -> io::Result<PathBuf> {
    let (mut dirs, next) = candidates(base, uid)?;
    if dirs.is_empty() {
        if let Err(e) = fs::DirBuilder::new().mode(0o700).create(next)
            && e.kind() != io::ErrorKind::AlreadyExists
        {
            return Err(e);
        }
        dirs = candidates(base, uid)?.0;
    }
    // A sandbox with a writable /tmp can create a younger sibling, even
    // with a lower index. The original ready file is never modified, so
    // its inode change time stays stable even as leases come and go.
    let selected = || {
        dirs.iter()
            .filter_map(|dir| {
                let meta = fs::symlink_metadata(dir.join("ready")).ok()?;
                (meta.is_file() && meta.uid() == uid && meta.nlink() == 1).then_some((
                    meta.ctime(),
                    meta.ctime_nsec(),
                    dir,
                ))
            })
            .min()
            .map(|(_, _, dir)| dir.clone())
    };
    if let Some(dir) = selected() {
        return Ok(dir);
    }
    let _locks = dirs
        .iter()
        .map(|dir| lock_directory(dir))
        .collect::<io::Result<Vec<_>>>()?;
    if let Some(dir) = selected() {
        return Ok(dir);
    }
    let first = dirs
        .first()
        .ok_or_else(|| io::Error::other("missing bwrap mount point directory"))?;
    File::create_new(first.join("ready"))?;
    Ok(first.clone())
}

static DIR: std::sync::OnceLock<io::Result<PathBuf>> = std::sync::OnceLock::new();

pub(super) fn registry() -> Option<&'static Path> {
    DIR.get()?.as_deref().ok()
}

pub(super) fn ensure_registry() -> io::Result<&'static Path> {
    DIR.get_or_init(|| initialize(&fs::canonicalize("/tmp")?, nix::unistd::geteuid().as_raw()))
        .as_deref()
        .map_err(|e| io::Error::new(e.kind(), e.to_string()))
}

#[test]
fn simultaneous_initializers_share_one_directory() {
    let root = tempfile::tempdir().unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let gate = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    gate.wait();
                    initialize(root.path(), uid).unwrap()
                })
            })
            .collect();
        let paths: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert!(paths.iter().all(|path| path == &paths[0] && path.is_dir()));
    });
}

#[test]
fn a_foreign_entry_cannot_displace_an_active_registry() {
    let root = tempfile::tempdir().unwrap();
    let uid = nix::unistd::geteuid().as_raw();
    let first = candidates(root.path(), uid).unwrap().1;
    File::create(&first).unwrap();
    let parent = File::open(root.path()).unwrap();
    parent.lock().unwrap();
    let second = initialize(root.path(), uid).unwrap();
    fs::remove_file(&first).unwrap();
    // Wait for a distinct filesystem timestamp before simulating a later launch.
    std::thread::sleep(std::time::Duration::from_millis(30));
    fs::DirBuilder::new().mode(0o700).create(&first).unwrap();
    File::create_new(first.join("ready")).unwrap();
    for suffix in ["00", "2", "999"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.path().join(format!("fnox-bwrap-{uid}-{suffix}")))
            .unwrap();
    }
    assert_eq!(initialize(root.path(), uid).unwrap(), second);
}

// Include dangling symlinks, since bwrap can create a missing target.
pub(super) fn reserved(path: &Path) -> bool {
    registry()
        .is_some_and(|dir| path.starts_with(dir) || super::follow_links(path).starts_with(dir))
}

// Serialize joining with last-user removal. No directory lock is held
// while running the command.
pub(super) fn lock_registry() -> io::Result<File> {
    lock_directory(ensure_registry()?)
}

fn lock_directory(dir: &Path) -> io::Result<File> {
    let directory = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    let meta = directory.metadata()?;
    if meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
        return Err(io::Error::other("insecure bwrap mount point directory"));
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

// The policy has already resolved the parent. Walk from / using only
// single-component, no-follow opens. Keep the final directory pinned for
// both creation and cleanup, even if the project tree is renamed.
fn pinned_path(path: &Path) -> io::Result<(File, PathBuf)> {
    pinned_below(File::open("/")?, path)
}

/// Like [`pinned_path`], with `dir` as the root that `path` starts from. The
/// returned path is valid while the returned directory is open.
pub(super) fn pinned_below(mut dir: File, path: &Path) -> io::Result<(File, PathBuf)> {
    let invalid = || io::Error::other("invalid mount point path");
    let mut parts = path.components();
    if parts.next() != Some(std::path::Component::RootDir) {
        return Err(invalid());
    }
    let Some(std::path::Component::Normal(name)) = parts.next_back() else {
        return Err(invalid());
    };
    let at = |dir: &File| PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    for part in parts {
        let std::path::Component::Normal(part) = part else {
            return Err(invalid());
        };
        dir = open_path(&at(&dir).join(part), libc::O_DIRECTORY | libc::O_NOFOLLOW)?;
    }
    let leaf = at(&dir).join(name);
    Ok((dir, leaf))
}

/// Opens `path` without access to its contents, which needs no permission to
/// read it and does nothing to a special file.
pub(super) fn open_path(path: &Path, flags: libc::c_int) -> io::Result<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_PATH | flags)
        .open(path)
}

#[test]
fn replaced_parent_cannot_redirect_creation() {
    let root = tempfile::tempdir().unwrap();
    let parent = root.path().join("parent");
    let outside = root.path().join("outside");
    fs::create_dir(&parent).unwrap();
    fs::create_dir(&outside).unwrap();
    let target = parent.join("placeholder");
    let (_dir, leaf) = pinned_path(&target).unwrap();
    fs::rename(&parent, root.path().join("moved")).unwrap();
    std::os::unix::fs::symlink(&outside, parent).unwrap();
    assert!(pinned_path(&target).is_err());
    File::create_new(leaf).unwrap();
    assert!(!outside.join("placeholder").exists());
}

/// What a placeholder at `path` holds. Git takes an empty `commondir` for an
/// error, also outside the sandbox. This one names the directory it is in,
/// which is what a missing one means.
fn placeholder_contents(path: &Path) -> &'static [u8] {
    if path.ends_with("commondir") {
        b".\n"
    } else {
        b""
    }
}

/// Whether what is at `path` could be a placeholder of `fnox`, going by what it
/// holds.
pub(super) fn like_placeholder(path: &Path) -> bool {
    let contents = placeholder_contents(path);
    fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.len() == contents.len() as u64)
        && (contents.is_empty() || fs::read(path).is_ok_and(|read| read == contents))
}

/// Makes the placeholder at `path`, which never shows up half written.
fn create_placeholder(path: &Path) -> io::Result<File> {
    let contents = placeholder_contents(path);
    if contents.is_empty() {
        return File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path);
    }
    let dir = path.parent().expect("a placeholder is in a directory");
    let mut file = tempfile::Builder::new().prefix(".fnox-").tempfile_in(dir)?;
    io::Write::write_all(&mut file, contents)?;
    Ok(file.persist_noclobber(path)?)
}

impl MountPoint {
    pub fn acquire(path: PathBuf) -> io::Result<Option<Self>> {
        let _registry = lock_registry()?;
        let name = blake3::hash(path.as_os_str().as_encoded_bytes());
        let (parent, path) = pinned_path(&path)?;
        let (file, created) = match open_path(&path, libc::O_NOFOLLOW) {
            Ok(file) => (file, false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (create_placeholder(&path)?, true),
            Err(e) => return Err(e),
        };
        let meta = file.metadata()?;
        if !like_placeholder(&path) {
            return Ok(None);
        }
        // A hard link at another name is not our mount point.
        let marker = ensure_registry()?.join(format!("{}-{}-{name}", meta.dev(), meta.ino()));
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
            _parent: parent,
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
    if like_placeholder(path) && current.dev() == original.dev() && current.ino() == original.ino()
    {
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
