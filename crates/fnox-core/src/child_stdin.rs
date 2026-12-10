//! Write to a child process's stdin without letting the child kill fnox.
//!
//! fnox runs with SIGPIPE at SIG_DFL so that a closed stdout ends it quietly
//! (see `main.rs`). A CLI that fails early, say because it is not signed in,
//! can exit without reading its stdin. A write to it then hits a closed pipe,
//! and SIGPIPE would end fnox with exit code 141 and no message, hiding the
//! CLI's own error. These helpers ignore SIGPIPE for the write and treat a
//! closed pipe as done, so the caller goes on to the child's exit status and
//! stderr, which say what went wrong.

use std::io::{ErrorKind, Write};
use tokio::io::AsyncWriteExt;

/// Write `input` to `pipe` and close it, carrying on if the child has already
/// closed its end
pub async fn write_all(mut pipe: tokio::process::ChildStdin, input: &[u8]) -> std::io::Result<()> {
    let written = {
        #[cfg(unix)]
        let _ignore = IgnoreSigpipe::new();
        pipe.write_all(input).await
    };
    // Dropping the pipe closes it, which is how the child sees the end of its input
    drop(pipe);
    closed_pipe_is_ok(written)
}

/// Blocking form of [`write_all`]. The caller closes `pipe` by dropping it.
pub fn write_all_blocking(pipe: &mut impl Write, input: &[u8]) -> std::io::Result<()> {
    let written = {
        #[cfg(unix)]
        let _ignore = IgnoreSigpipe::new();
        pipe.write_all(input)
    };
    closed_pipe_is_ok(written)
}

fn closed_pipe_is_ok(written: std::io::Result<()>) -> std::io::Result<()> {
    match written {
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Ok(()),
        result => result,
    }
}

/// Ignores SIGPIPE while any guard is alive, so a write to a child that exited
/// without reading its stdin fails with EPIPE instead of killing fnox.
///
/// The disposition is process-wide, so the guard covers only the write to the
/// child, and the last guard to drop puts back what was there before: output
/// that fnox prints afterwards still ends it quietly on a closed stdout.
#[cfg(unix)]
struct IgnoreSigpipe;

/// Live guards, and the disposition the first one replaced
#[cfg(unix)]
static IGNORE_SIGPIPE: std::sync::Mutex<(usize, libc::sighandler_t)> =
    std::sync::Mutex::new((0, libc::SIG_DFL));

#[cfg(unix)]
impl IgnoreSigpipe {
    fn new() -> Self {
        let mut state = IGNORE_SIGPIPE.lock().unwrap_or_else(|e| e.into_inner());
        if state.0 == 0 {
            // SAFETY: SIG_IGN is not a handler function, so no code runs in
            // signal context.
            let previous = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
            if previous != libc::SIG_ERR {
                state.1 = previous;
            }
        }
        state.0 += 1;
        Self
    }
}

#[cfg(unix)]
impl Drop for IgnoreSigpipe {
    fn drop(&mut self) {
        let mut state = IGNORE_SIGPIPE.lock().unwrap_or_else(|e| e.into_inner());
        state.0 -= 1;
        if state.0 == 0 {
            // SAFETY: the disposition was SIG_DFL, SIG_IGN or a handler that
            // was installed before, so putting it back is as safe as it was.
            unsafe { libc::signal(libc::SIGPIPE, state.1) };
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::process::Stdio;

    #[tokio::test]
    async fn a_child_that_exits_without_reading_is_not_an_error() {
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", "exit 3"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        // Wait so the read end is closed before the write
        assert_eq!(child.wait().await.unwrap().code(), Some(3));
        write_all(stdin, b"template").await.unwrap();
    }

    #[test]
    fn a_closed_pipe_is_not_an_error_when_blocking() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe returns
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors are new and owned here
        let (read, mut write) = unsafe {
            use std::os::fd::FromRawFd;
            (
                std::fs::File::from_raw_fd(fds[0]),
                std::fs::File::from_raw_fd(fds[1]),
            )
        };
        drop(read);
        write_all_blocking(&mut write, b"value").unwrap();
    }
}
