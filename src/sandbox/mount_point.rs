//! Coordinate bwrap mount points across independent fnox processes.
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub struct MountPoint {
    path: PathBuf,
    file: File,
}

// A shared open-file-description lock on one byte beyond EOF marks an
// fnox placeholder without putting anything in the config file. Unlike
// process locks, these survive other opens and closes by the config loader.
// F_OFD_GETLK ignores our own lock, so it can also identify the last user.
fn is_marker(lock: &libc::flock) -> bool {
    lock.l_type == libc::F_RDLCK as libc::c_short
        && lock.l_pid == -1
        && lock.l_start == MARKER
        && lock.l_len == 1
}

const MARKER: libc::off_t = 0x464e4f58; // FNOX

fn record_lock(file: &File, operation: libc::c_int, kind: libc::c_int) -> io::Result<libc::flock> {
    // SAFETY: flock contains only integers. Zero means SEEK_SET and pid 0.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = kind as libc::c_short;
    lock.l_start = MARKER;
    lock.l_len = 1;
    // SAFETY: both OFD operations take a pointer to a live flock.
    if unsafe { libc::fcntl(file.as_raw_fd(), operation, &mut lock) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(lock)
}

fn lock_parent(path: &Path) -> io::Result<File> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing mount point parent"))?;
    let directory = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    directory.lock()?;
    Ok(directory)
}

impl MountPoint {
    pub fn acquire(path: PathBuf) -> io::Result<Option<Self>> {
        // Serialize creation and joining with last-user removal. Never hold
        // a directory lock while running a command or locking another path.
        let _parent = lock_parent(&path)?;
        let file = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() == 0 => {
                let file = match File::options()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(&path)
                {
                    Ok(file) => file,
                    // An unreadable file still gets masked by bwrap. We have
                    // no evidence that fnox owns it, so leave it alone.
                    Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Ok(None),
                    Err(e) => return Err(e),
                };
                if !is_marker(&record_lock(&file, libc::F_OFD_GETLK, libc::F_WRLCK)?) {
                    return Ok(None);
                }
                file
            }
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => File::options()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)?,
            Err(e) => return Err(e),
        };
        record_lock(&file, libc::F_OFD_SETLK, libc::F_RDLCK)?;
        Ok(Some(Self { path, file }))
    }

    fn release(&self) -> io::Result<()> {
        let _parent = lock_parent(&self.path)?;
        if record_lock(&self.file, libc::F_OFD_GETLK, libc::F_WRLCK)?.l_type
            == libc::F_UNLCK as libc::c_short
        {
            let original = self.file.metadata()?;
            let current = fs::symlink_metadata(&self.path)?;
            if current.len() == 0
                && current.mode() & 0o400 != 0
                && current.dev() == original.dev()
                && current.ino() == original.ino()
            {
                fs::remove_file(&self.path)?;
            }
        }
        // Release before unlocking the directory so simultaneous exits
        // cannot both see another user and leave the file behind.
        record_lock(&self.file, libc::F_OFD_SETLK, libc::F_UNLCK)?;
        Ok(())
    }
}

impl Drop for MountPoint {
    fn drop(&mut self) {
        if let Err(error) = self.release() {
            tracing::debug!(?error, path = %self.path.display(), "could not remove sandbox mount point");
        }
    }
}
