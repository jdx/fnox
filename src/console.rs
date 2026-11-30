//! Console behavior shared by commands that run a child in fnox's console.

/// Keeps Ctrl-C and Ctrl-Break from ending fnox while a child it waits on
/// shares the console.
///
/// Windows delivers a console's Ctrl-C to every process attached to it. The
/// child gets the event too and decides what to do with it, but if fnox exits
/// at once, its parent shell takes the console back while the child may still
/// be running. `cmd.exe`, for one, answers Ctrl-C in a batch file with a
/// "Terminate batch job (Y/N)?" prompt and then reads the console alongside
/// the shell, leaving the terminal unusable. With this handler fnox ignores
/// the event and waits for the child to exit, then exits with its status.
///
/// The handler stays installed until fnox exits. A handler function, unlike
/// `SetConsoleCtrlHandler(NULL, TRUE)`, is not inherited by child processes,
/// so commands spawned afterwards still receive Ctrl-C normally. Closing the
/// console, logoff and shutdown still end fnox. Does nothing on other
/// platforms, where fnox forwards signals itself.
pub fn ignore_interrupts_while_child_runs() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{FALSE, TRUE};
        use windows_sys::Win32::System::Console::{
            CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler,
        };
        use windows_sys::core::BOOL;

        unsafe extern "system" fn handler(event: u32) -> BOOL {
            match event {
                CTRL_C_EVENT | CTRL_BREAK_EVENT => TRUE,
                _ => FALSE,
            }
        }

        // SAFETY: `handler` is a plain function that lives for the whole
        // program and touches no state.
        if unsafe { SetConsoleCtrlHandler(Some(handler), TRUE) } == 0 {
            tracing::debug!(
                "failed to install console control handler: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}
