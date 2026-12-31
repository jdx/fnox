//! Terminal input that arrived after a prompt had its answer.
//!
//! A prompt for one line ends at the first line break, so the rest of a pasted
//! value stays in the terminal's input buffer. There it would answer the next
//! prompt, or reach the shell as commands once fnox exits.

use std::time::Duration;

/// How long the terminal has to stay quiet before a paste counts as over
const QUIET: Duration = Duration::from_millis(150);

/// Throw away input that is still waiting, and return whether there was any
pub fn discard() -> bool {
    let mut found = false;
    let _raw = imp::RawInput::new();
    // A long paste arrives in pieces
    while imp::wait(QUIET) {
        found = true;
        imp::flush();
    }
    found
}

/// Run a prompt without letting the end of a child process interrupt it.
///
/// Once fnox has run a command, tokio handles SIGCHLD, and a signal that arrives
/// while a prompt reads from the terminal can end that read with an error. This
/// happens on macOS, for instance when the command that opened the browser exits.
/// Tokio's other threads still get the signal.
pub fn uninterrupted<T>(prompt: impl FnOnce() -> T) -> T {
    let _blocked = imp::ChildSignals::block();
    prompt()
}

#[cfg(unix)]
mod imp {
    use std::time::Duration;

    /// SIGCHLD stays blocked on this thread until dropped
    pub struct ChildSignals(Option<libc::sigset_t>);

    impl ChildSignals {
        pub fn block() -> Self {
            let mut set = std::mem::MaybeUninit::uninit();
            let mut original = std::mem::MaybeUninit::uninit();
            // SAFETY: sigemptyset initializes `set`, and pthread_sigmask fills in
            // `original` when it returns 0
            unsafe {
                libc::sigemptyset(set.as_mut_ptr());
                libc::sigaddset(set.as_mut_ptr(), libc::SIGCHLD);
                let blocked =
                    libc::pthread_sigmask(libc::SIG_BLOCK, set.as_ptr(), original.as_mut_ptr());
                Self((blocked == 0).then(|| original.assume_init()))
            }
        }
    }

    impl Drop for ChildSignals {
        fn drop(&mut self) {
            if let Some(original) = &self.0 {
                // SAFETY: `original` came from pthread_sigmask
                unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, original, std::ptr::null_mut()) };
            }
        }
    }

    /// Reads as single bytes and without echo, until dropped. Otherwise a last
    /// line without a line break would not count as waiting.
    pub struct RawInput(Option<libc::termios>);

    impl RawInput {
        pub fn new() -> Self {
            let mut termios = std::mem::MaybeUninit::uninit();
            // SAFETY: tcgetattr fills in the struct when it returns 0
            let original = unsafe {
                if libc::tcgetattr(libc::STDIN_FILENO, termios.as_mut_ptr()) != 0 {
                    return Self(None);
                }
                termios.assume_init()
            };
            let mut raw = original;
            raw.c_lflag &= !(libc::ICANON | libc::ECHO);
            // SAFETY: `raw` is a valid termios
            unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) };
            Self(Some(original))
        }
    }

    impl Drop for RawInput {
        fn drop(&mut self) {
            if let Some(original) = &self.0 {
                // SAFETY: `original` came from tcgetattr
                unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, original) };
            }
        }
    }

    /// Whether input is waiting, or arrives within `timeout`
    pub fn wait(timeout: Duration) -> bool {
        let mut fd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd
        let ready = unsafe { libc::poll(&mut fd, 1, timeout.as_millis() as libc::c_int) };
        // A closed terminal reports only an error or hangup, forever
        ready > 0 && fd.revents & libc::POLLIN != 0 && fd.revents & libc::POLLHUP == 0
    }

    pub fn flush() {
        // SAFETY: tcflush only takes a file descriptor and a flag
        unsafe { libc::tcflush(libc::STDIN_FILENO, libc::TCIFLUSH) };
    }
}

#[cfg(windows)]
mod imp {
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Console::{
        FlushConsoleInputBuffer, GetStdHandle, INPUT_RECORD, KEY_EVENT, PeekConsoleInputW,
        STD_INPUT_HANDLE,
    };

    /// Windows has no such signals
    pub struct ChildSignals;

    impl ChildSignals {
        pub fn block() -> Self {
            Self
        }
    }

    /// Waiting key presses can be seen in any console mode
    pub struct RawInput;

    impl RawInput {
        pub fn new() -> Self {
            Self
        }
    }

    /// Whether a key press is waiting, or arrives within `timeout`. Other events,
    /// such as the release of the Enter key that ended the prompt, don't count.
    pub fn wait(timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if key_press_waiting() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn key_press_waiting() -> bool {
        // SAFETY: INPUT_RECORD is plain data, and the buffer's length is passed on
        unsafe {
            let mut records: [INPUT_RECORD; 64] = std::mem::zeroed();
            let mut count = 0;
            let read = PeekConsoleInputW(
                GetStdHandle(STD_INPUT_HANDLE),
                records.as_mut_ptr(),
                records.len() as u32,
                &mut count,
            );
            read != 0
                && records[..count as usize].iter().any(|record| {
                    record.EventType == KEY_EVENT as u16 && record.Event.KeyEvent.bKeyDown != 0
                })
        }
    }

    pub fn flush() {
        // SAFETY: only takes the console's input handle
        unsafe { FlushConsoleInputBuffer(GetStdHandle(STD_INPUT_HANDLE)) };
    }
}
