//! Minimal CLX/1 producer for the secret resolution phase. Do not publish
//! provider names, secret names, values, counts, command lines or errors.
//! Keep fnox's Rust 1.95 baseline without pulling in a terminal renderer.
use std::env;

pub(super) struct Resolution {
    fd: i32,
    id: String,
    success: bool,
}

impl Resolution {
    pub(super) fn start() -> Option<Self> {
        if env::var("CLX_PROTOCOL_VERSION").as_deref() != Ok("1")
            || env::var_os("CLX_NO_PROGRESS").is_some()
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
        let job = Self {
            fd,
            id: format!("fnox.{}", std::process::id()),
            success: false,
        };
        job.send(serde_json::json!({"event":"start","id":job.id,"parent":parent,"label":"fnox · resolve secrets"}));
        Some(job)
    }

    pub(super) fn finish(mut self) {
        self.success = true;
    }

    fn send(&self, event: serde_json::Value) {
        let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
        let line = format!("{event}\n");
        // SAFETY: fstat initializes stat on success. Never assume ownership
        // of an inherited descriptor. Refuse stale files and sockets, then
        // write a single bounded UTF-8 record from a live buffer.
        unsafe {
            if libc::fstat(self.fd, stat.as_mut_ptr()) != 0
                || stat.assume_init().st_mode & libc::S_IFMT != libc::S_IFIFO
            {
                return;
            }
            let flags = libc::fcntl(self.fd, libc::F_GETFL);
            if flags >= 0 && flags & libc::O_ACCMODE == libc::O_WRONLY && line.len() <= 512 {
                libc::write(self.fd, line.as_ptr().cast(), line.len());
            }
        }
    }
}

impl Drop for Resolution {
    fn drop(&mut self) {
        let outcome = if self.success { "success" } else { "failure" };
        self.send(serde_json::json!({"event":"finish","id":self.id,"outcome":outcome}));
    }
}
