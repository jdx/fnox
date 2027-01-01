//! Minimal CLX/1 producer for the secret resolution phase. Do not publish
//! provider names, secret names, values, counts, command lines or errors.
//! Keep fnox's Rust 1.95 baseline without pulling in a terminal renderer.
use crate::env;
use nix::sys::signal::{SigSet, Signal};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

pub(super) struct Resolution {
    fd: i32,
    id: String,
    success: bool,
    announced: bool,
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
        let mut job = Self {
            fd,
            id: format!("fnox.{}", std::process::id()),
            success: false,
            announced: false,
        };
        job.announced = job.send(serde_json::json!({"event":"start","id":job.id,"parent":parent,"label":"fnox · resolve secrets"}));
        job.announced.then_some(job)
    }

    pub(super) fn finish(mut self) {
        self.success = true;
    }

    fn send(&self, event: serde_json::Value) -> bool {
        let line = format!("{event}\n");
        if line.len() > 512 {
            return false;
        }

        // SAFETY: duplicate the inherited descriptor without taking ownership of
        // it. The new descriptor belongs to the writer and closes across exec.
        let fd = unsafe { libc::fcntl(self.fd, libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return false;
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
                return false;
            }
        }

        // Another producer can fill the pipe after poll. Bound the wait rather
        // than changing O_NONBLOCK on a shared open file description. Only the
        // disposable thread blocks SIGPIPE, so the command inherits no change.
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new().spawn(move || {
            let mut mask = SigSet::empty();
            mask.add(Signal::SIGPIPE);
            if mask.thread_block().is_ok() {
                // SAFETY: writer and line remain live for this single atomic write.
                let n =
                    unsafe { libc::write(writer.as_raw_fd(), line.as_ptr().cast(), line.len()) };
                let _ = tx.send(n == line.len() as isize);
            }
        });
        spawned.is_ok() && rx.recv_timeout(Duration::from_millis(25)).unwrap_or(false)
    }
}

impl Drop for Resolution {
    fn drop(&mut self) {
        if !self.announced {
            return;
        }
        let outcome = if self.success { "success" } else { "failure" };
        self.send(serde_json::json!({"event":"finish","id":self.id,"outcome":outcome}));
    }
}
