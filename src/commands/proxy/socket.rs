//! The Unix sockets that `fnox proxy serve` and `fnox proxy relay` listen on.

use super::*;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use tokio::net::{UnixListener, UnixStream};

/// The path of a socket in fnox's state directory, which it creates for only
/// this user to reach
pub(super) fn default_path(name: &str) -> PathBuf {
    crate::env::FNOX_STATE_DIR.join("proxy").join(name)
}

/// Binds the socket at `path`, or the default one for `fnox proxy <command>`,
/// replacing one that nothing answers. Only this user can connect to it, unless
/// it is `open` to all.
pub(super) async fn listen(
    path: Option<&Path>,
    command: &str,
    open: bool,
) -> Result<(UnixListener, SocketFile)> {
    let default = path.is_none();
    let path = path.map_or_else(
        || default_path(&format!("{command}.sock")),
        Path::to_path_buf,
    );
    let failed = |error: std::io::Error| {
        FnoxError::Config(format!("failed to listen on {}: {error}", path.display()))
    };
    if default && let Some(dir) = path.parent() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(failed)?;
    }
    let running = || {
        FnoxError::Config(format!(
            "`fnox proxy {command}` is already running on {}",
            path.display()
        ))
    };
    // Held for as long as this listens, so that of two that start at once,
    // one can't remove the other's socket
    let lock = lock_beside(&path).map_err(failed)?.ok_or_else(running)?;
    if let Ok(found) = std::fs::symlink_metadata(&path) {
        if !found.file_type().is_socket() {
            return Err(FnoxError::Config(format!(
                "{} exists and is not a socket",
                path.display()
            )));
        }
        match UnixStream::connect(&path).await {
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(&path).map_err(failed)?;
            }
            _ => return Err(running()),
        }
    }
    // Both commands check who connects. This only decides who can try.
    let hidden = if open { 0o111 } else { 0o177 };
    // Not `chmod` afterwards: someone who can write to the directory could
    // have put a link to another file there by then
    // SAFETY: umask takes only an integer and always succeeds. It is
    // process-wide, but nothing else here creates files yet.
    let before = unsafe { libc::umask(hidden) };
    let bound = UnixListener::bind(&path);
    // SAFETY: as above.
    unsafe { libc::umask(before) };
    let listener = bound.map_err(failed)?;
    Ok((listener, SocketFile { path, _lock: lock }))
}

/// Locks `<path>.lock`, or returns `None` if another process has it locked. The
/// file is left behind: removing it would let two processes lock two of them.
fn lock_beside(path: &Path) -> std::io::Result<Option<std::fs::File>> {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        // Opening a FIFO, which another user may have put there, would block
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(PathBuf::from(name))?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("its lock file is not a regular file"));
    }
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Removes the socket file when dropped, and only then lets another server in
pub(super) struct SocketFile {
    path: PathBuf,
    _lock: std::fs::File,
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl SocketFile {
    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    /// The path with `suffix` added. As the whole name of the socket is in it, its
    /// lock covers this path too.
    pub(super) fn beside(&self, suffix: &str) -> PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        path.push(suffix);
        path.into()
    }
}
