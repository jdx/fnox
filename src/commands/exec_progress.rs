//! Minimal CLX/1 producer for the secret resolution phase. Do not publish
//! provider names, secret names, values, counts, command lines or errors.
//! Keep fnox's Rust 1.95 baseline without pulling in a terminal renderer.
use crate::env;
use nix::sys::signal::{SigSet, Signal};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

pub(super) struct Resolution {
    outcome: Sender<bool>,
    published: Receiver<()>,
    success: bool,
}

impl Resolution {
    pub(super) fn start() -> Option<Self> {
        if env::var("CLX_PROTOCOL_VERSION").as_deref() != Ok("1")
            || env::var("CLX_NO_PROGRESS")
                .is_ok_and(|value| value == "1" || value.eq_ignore_ascii_case("true"))
        {
            return None;
        }
        let fd = env::var("CLX_PROGRESS_FD").ok()?.parse::<i32>().ok()?;
        let parent = env::var("CLX_PARENT_ID").unwrap_or_else(|_| "root".into());
        if fd < 3
            || !(1..=64).contains(&parent.len())
            || !parent
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        {
            return None;
        }
        // SAFETY: duplicate the inherited descriptor without taking ownership of
        // it. The new descriptor belongs to the writer and closes across exec.
        let fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return None;
        }
        // SAFETY: the nonnegative descriptor above is newly owned.
        let writer = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        let mut ready = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: fstat initializes stat on success. poll has exactly one entry.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags < 0
                || flags & libc::O_ACCMODE != libc::O_WRONLY
                || libc::fstat(fd, stat.as_mut_ptr()) != 0
                || stat.assume_init().st_mode & libc::S_IFMT != libc::S_IFIFO
                || libc::poll(&mut ready, 1, 0) != 1
                || ready.revents != libc::POLLOUT
            {
                return None;
            }
        }

        Self::spawn(
            format!("fnox.{}", std::process::id()),
            parent,
            move |line| {
                // SAFETY: writer and line remain live for this single atomic write.
                let n =
                    unsafe { libc::write(writer.as_raw_fd(), line.as_ptr().cast(), line.len()) };
                n == line.len() as isize
            },
        )
    }

    fn spawn(
        id: String,
        parent: String,
        mut write: impl FnMut(&[u8]) -> bool + Send + 'static,
    ) -> Option<Self> {
        // A competing producer can fill the pipe after poll. One worker owns
        // both writes so a delayed start always has its finish queued behind it.
        // Only that worker blocks SIGPIPE. Leave the shared pipe flags alone.
        let (outcome, resolved) = mpsc::channel();
        let (done, published) = mpsc::channel();
        std::thread::Builder::new().spawn(move || {
            let mut mask = SigSet::empty();
            mask.add(Signal::SIGPIPE);
            if mask.thread_block().is_err() {
                return;
            }
            let start = serde_json::json!({"event":"start","id":id,"parent":parent,"label":"fnox · resolve secrets"});
            let line = format!("{start}\n");
            if line.len() > 512 || !write(line.as_bytes()) {
                return;
            }
            let outcome = if resolved.recv().unwrap_or(false) { "success" } else { "failure" };
            let finish = serde_json::json!({"event":"finish","id":id,"outcome":outcome});
            write(format!("{finish}\n").as_bytes());
            let _ = done.send(());
        }).ok()?;
        Some(Self {
            outcome,
            published,
            success: false,
        })
    }

    pub(super) fn finish(mut self) {
        self.success = true;
    }
}

impl Drop for Resolution {
    fn drop(&mut self) {
        if self.outcome.send(self.success).is_ok() {
            // Give a responsive host time to receive both records before exec.
            let _ = self.published.recv_timeout(Duration::from_millis(25));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delayed_start_still_publishes_its_finish() {
        let (release, blocked) = mpsc::channel();
        let (records, received) = mpsc::channel();
        let job = Resolution::spawn("test".into(), "root".into(), move |line| {
            let event: serde_json::Value = serde_json::from_slice(line).unwrap();
            if event["event"] == "start" {
                blocked.recv().unwrap();
            }
            records.send(event).is_ok()
        })
        .unwrap();
        job.finish();
        release.send(()).unwrap();
        let events: Vec<_> = received.into_iter().collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["event"], "start");
        assert_eq!(events[1]["event"], "finish");
        assert_eq!(events[1]["outcome"], "success");
    }
}
