use crate::commands::Cli;
use crate::error::{FnoxError, Result};
use std::path::PathBuf;

/// Run a command here for `fnox proxy ssh` on another machine (internal)
///
/// `fnox proxy ssh` starts this over SSH. It reads the command, placeholders
/// and proxy password from standard input, runs the command in the sandbox with
/// SOCKET as its only way out, and stops it when the proxy goes away. It needs
/// no fnox config; if this machine has one, the command doesn't get the
/// variables that config names, and the sandbox hides its key files.
#[derive(Debug, usage_rs::Args)]
pub struct ProxyRemoteCommand {
    /// Unix socket that `ssh` forwards to the proxy
    #[usage(long, value_name = "PATH")]
    socket: PathBuf,
}

impl ProxyRemoteCommand {
    pub async fn run(&self, cli: &Cli) -> Result<()> {
        #[cfg(unix)]
        {
            let status = remote::run(cli, &self.socket).await?;
            std::process::exit(status);
        }
        #[cfg(not(unix))]
        {
            let _ = (cli, &self.socket);
            Err(FnoxError::Config(
                "proxy-remote is only available on Unix".to_string(),
            ))
        }
    }
}

#[cfg(unix)]
mod remote {
    use super::*;
    use crate::commands::proxy::{AMBIENT_CREDENTIAL_ENV_VARS, set_proxy_env};
    use crate::commands::sandbox_bridge::{listen, offer_at_most};
    use crate::proxy::{ProxyEndpoint, ProxyListener, RemoteLink, RemoteStart};
    use crate::sandbox::{OwnConfig, Protections, Sandbox, SandboxPolicy};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::os::unix::process::ExitStatusExt;
    use std::path::Path;
    use std::process::Stdio;
    use std::time::Duration;
    use tokio::signal::unix::{Signal, SignalKind, signal};

    /// How long to wait for a killed command to exit.
    const STOP_TIMEOUT: Duration = Duration::from_secs(5);

    /// The status when the command was stopped because the proxy went away.
    /// Usually nobody is left to see it.
    const LOST: i32 = 1;

    fn failed(what: &str, error: std::io::Error) -> FnoxError {
        FnoxError::Config(format!("{what}: {error}"))
    }

    /// Prints without panicking when the SSH connection is already gone, and
    /// without waiting long when it is stuck.
    fn say(message: std::fmt::Arguments<'_>) {
        let message = format!("{message}\n");
        let (done, written) = std::sync::mpsc::channel();
        let writer = std::thread::Builder::new().spawn(move || {
            use std::io::Write;
            let _ = std::io::stderr().write_all(message.as_bytes());
            let _ = done.send(());
        });
        if writer.is_ok() {
            let _ = written.recv_timeout(Duration::from_secs(1));
        }
    }

    /// How many connections to relay at once. Any user of this machine can
    /// connect to the relay, so they must not be able to use up fnox's file
    /// descriptors, which it needs to find and stop the command's processes.
    fn relay_limit() -> usize {
        /// The descriptors that `relay` holds for a connection
        const EACH: u64 = 4;
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is valid to write to.
        let known = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0;
        // As a u64 on every platform
        #[allow(clippy::unnecessary_cast)]
        let files = if known { limit.rlim_cur as u64 } else { 256 };
        (files.saturating_sub(64) / EACH).clamp(8, 128) as usize
    }

    pub(super) async fn run(cli: &Cli, forwarded: &Path) -> Result<i32> {
        // Registered first, so no signal can end fnox before it cleans up.
        let mut signals = Signals::new()?;
        let start = read_start()?;

        // Only this user can enter it. The socket moves in, so other users
        // can't reach it whatever mode sshd gave it, and is removed with it.
        let dir = tempfile::Builder::new()
            .prefix("fnox-remote-")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in(forwarded.parent().unwrap_or(Path::new("/tmp")))
            .map_err(|error| failed("failed to create the session directory", error))?;
        let socket = dir.path().join("proxy.sock");
        take_socket(forwarded, &socket)?;
        let ca = dir.path().join("ca.pem");
        let mut bundle = std::fs::File::create(&ca)
            .map_err(|error| failed("failed to create the CA file", error))?;
        crate::proxy::write_trust_bundle(&mut bundle, &start.ca)?;
        drop(bundle);

        let cwd = enter(&start.dir)?;
        let own = OwnConfig::of_every_profile(cli, &start.profiles)?;
        let sandbox = match &start.sandbox {
            Some(sandbox) => {
                let policy =
                    SandboxPolicy::for_remote_rules(&own, &sandbox.settings, sandbox.backend)?;
                Some(Sandbox::prepare(policy, sandbox.backend)?)
            }
            None => {
                say(format_args!(
                    "warning: fnox proxy is not sandboxing the command on this machine; it can bypass the proxy"
                ));
                None
            }
        };
        // Not before: the landlock sandbox checks itself on a fork of this
        // process, whose memory it has to read.
        crate::proxy::deny_inspection();
        let mut endpoint = ProxyEndpoint {
            token: start.token.clone(),
            address: None,
            socket: Some(socket.clone()),
            ca,
        };
        // Everything but bwrap, which takes the socket itself, needs the
        // proxy on a loopback port.
        if matches!(
            sandbox.as_ref().map(Sandbox::listener),
            None | Some(ProxyListener::Loopback)
        ) {
            let listener = listen(0)?;
            endpoint.address = Some(
                listener
                    .local_addr()
                    .map_err(|error| failed("failed to read the proxy relay's address", error))?,
            );
            offer_at_most(relay_limit(), listener, socket.clone())?;
        }

        let (mut command, mount_points, protections) = match &sandbox {
            Some(sandbox) => {
                let launch = sandbox.launch(&endpoint, &start.command)?;
                let ca = launch.ca_path.to_string_lossy();
                let mut command = tokio::process::Command::new(launch.program);
                command.args(launch.args);
                scrub(&mut command, &own);
                for key in crate::sandbox::UNSET_ENV {
                    command.env_remove(key);
                }
                command.envs(launch.env);
                set_proxy_env(&mut command, &start.env, &launch.proxy_url, &ca);
                sandbox.confine(&mut command, &endpoint)?;
                (command, launch.mount_points, launch.protections)
            }
            None => {
                let mut command = tokio::process::Command::new(&start.command[0]);
                command.args(&start.command[1..]);
                scrub(&mut command, &own);
                let url = endpoint.proxy_url().expect("the relay has an address");
                set_proxy_env(
                    &mut command,
                    &start.env,
                    &url,
                    &endpoint.ca.to_string_lossy(),
                );
                (command, Vec::new(), Protections::default())
            }
        };
        let contained = sandbox.as_ref().is_some_and(Sandbox::contains_processes);
        let mut output = Output::default();
        let [stdout, stderr] = if contained {
            [Stdio::inherit(), Stdio::inherit()]
        } else {
            [
                output.relay(libc::STDOUT_FILENO)?,
                output.relay(libc::STDERR_FILENO)?,
            ]
        };
        command
            .env("PWD", &cwd)
            .stdin(Stdio::inherit())
            .stdout(stdout)
            .stderr(stderr)
            .kill_on_drop(true);

        // Last, so that the trusted half hears of a command only once it can
        // start, and the command never runs without a proxy.
        let mut link = RemoteLink::connect(&socket, &start.token).await?;
        // Its own process group, to signal as a whole. The Linux sandboxes
        // start a session, which is one already and can't be both.
        if cfg!(target_os = "macos") || sandbox.is_none() {
            command.process_group(0);
        }
        let outcome = supervise(command, contained, protections, &mut link, &mut signals).await;
        let stopped = sandbox.as_ref().map_or(Ok(()), Sandbox::stop_remaining);
        let mut status = match outcome {
            Ok(status) => status,
            Err(source) => {
                say(format_args!(
                    "Error: failed to run {}: {source}",
                    start.command[0]
                ));
                1
            }
        };
        if let Err(error) = stopped {
            say(format_args!("Error: {error}"));
            status = 1;
        }
        drop(mount_points);
        tokio::select! {
            () = output.finish() => {}
            () = link.lost() => {}
        }
        // Before the status is reported, so the files are gone by the time
        // `fnox proxy ssh` exits.
        drop(sandbox);
        drop(dir);
        link.finish(status).await;
        Ok(status)
    }

    /// Passes the command's output on. A process that outlives the command,
    /// where the sandbox can't rule that out, then holds a pipe to fnox and
    /// not sshd's, which would keep the SSH connection open.
    #[derive(Default)]
    struct Output {
        ended: std::sync::Arc<std::sync::atomic::AtomicBool>,
        relays: Vec<tokio::sync::oneshot::Receiver<()>>,
    }

    impl Output {
        /// How often a relay without output checks whether the command ended.
        const POLL_MS: i32 = 100;
        /// The most output passed on after the command ended. A pipe holds
        /// less, so more than this is from a process that is still writing.
        const MAX_LEFT: usize = 1024 * 1024;

        /// A pipe for the command to write to, whose contents go to this
        /// process's descriptor `target`.
        fn relay(&mut self, target: libc::c_int) -> Result<Stdio> {
            use std::os::fd::BorrowedFd;
            // SAFETY: standard output and error stay open for the process's life.
            let target = unsafe { BorrowedFd::borrow_raw(target) }
                .try_clone_to_owned()
                .map_err(|error| failed("failed to relay the command's output", error))?;
            let (reader, writer) = std::io::pipe()
                .map_err(|error| failed("failed to relay the command's output", error))?;
            let ended = self.ended.clone();
            let (done, relay) = tokio::sync::oneshot::channel();
            std::thread::Builder::new()
                .name("fnox-remote-output".to_string())
                .spawn(move || {
                    Self::copy(reader, std::fs::File::from(target), &ended);
                    let _ = done.send(());
                })
                .map_err(|error| failed("failed to relay the command's output", error))?;
            self.relays.push(relay);
            Ok(Stdio::from(writer))
        }

        fn copy(
            mut from: std::io::PipeReader,
            mut to: std::fs::File,
            ended: &std::sync::atomic::AtomicBool,
        ) {
            use std::io::{Read, Write};
            use std::os::fd::AsRawFd;
            use std::sync::atomic::Ordering;

            let interrupted =
                |error: &std::io::Error| error.kind() == std::io::ErrorKind::Interrupted;
            let mut buffer = [0; 16 * 1024];
            let mut left = Self::MAX_LEFT;
            loop {
                // Read before the poll: what the command wrote is in the pipe
                // by the time it has ended.
                let was_ended = ended.load(Ordering::Acquire);
                let mut poll = libc::pollfd {
                    fd: from.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `poll` is one valid entry.
                let ready = unsafe { libc::poll(&mut poll, 1, Self::POLL_MS) };
                if ready < 0 && interrupted(&std::io::Error::last_os_error()) {
                    continue;
                }
                if ready <= 0 {
                    if was_ended {
                        return;
                    }
                    continue;
                }
                let read = match from.read(&mut buffer) {
                    Err(error) if interrupted(&error) => continue,
                    Ok(0) | Err(_) => return,
                    Ok(read) => read,
                };
                if to.write_all(&buffer[..read]).is_err() {
                    return;
                }
                if was_ended {
                    left = left.saturating_sub(read);
                    if left == 0 {
                        return;
                    }
                }
            }
        }

        /// Waits until the output of a command that has ended is passed on.
        async fn finish(&mut self) {
            self.ended.store(true, std::sync::atomic::Ordering::Release);
            for relay in &mut self.relays {
                let _ = relay.await;
            }
        }
    }

    /// Reads the start message from standard input without buffering, so what
    /// follows it is left for the command.
    fn read_start() -> Result<RemoteStart> {
        use std::os::fd::AsFd;
        let input = std::io::stdin()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|error| failed("failed to read the session", error))?;
        let start = RemoteStart::read_from(&mut std::fs::File::from(input))?;
        if start.command.is_empty() {
            return Err(FnoxError::CommandNotSpecified);
        }
        Ok(start)
    }

    /// Moves the socket sshd made into the session directory, if it is one
    /// and is this user's.
    fn take_socket(forwarded: &Path, socket: &Path) -> Result<()> {
        let unusable = |error: std::io::Error| {
            failed(
                &format!(
                    "sshd did not forward the proxy's socket to {}",
                    forwarded.display()
                ),
                error,
            )
        };
        let metadata = std::fs::symlink_metadata(forwarded).map_err(unusable)?;
        // SAFETY: geteuid takes no arguments and always succeeds.
        let user = unsafe { libc::geteuid() };
        if !metadata.file_type().is_socket() || metadata.uid() != user {
            return Err(unusable(std::io::Error::other(
                "it is not a socket of this user",
            )));
        }
        std::fs::rename(forwarded, socket).map_err(unusable)
    }

    /// Enters the directory to run in and returns its real path.
    fn enter(dir: &str) -> Result<PathBuf> {
        let home = &*crate::env::HOME_DIR;
        let path = match dir.strip_prefix("~/") {
            Some(rest) => home.join(rest),
            None if dir == "~" => home.clone(),
            None => home.join(dir),
        };
        std::fs::canonicalize(&path)
            .and_then(|real| std::env::set_current_dir(&real).map(|()| real))
            .map_err(|error| failed(&format!("cannot run in {}", path.display()), error))
    }

    /// Removes this machine's own credentials from the command's environment.
    fn scrub(command: &mut tokio::process::Command, own: &OwnConfig) {
        for key in AMBIENT_CREDENTIAL_ENV_VARS {
            command.env_remove(key);
        }
        for key in &own.env {
            command.env_remove(key);
        }
    }

    struct Signals([Signal; 3]);

    impl Signals {
        fn new() -> Result<Self> {
            let watch =
                |kind| signal(kind).map_err(|error| failed("failed to watch for signals", error));
            Ok(Self([
                watch(SignalKind::interrupt())?,
                watch(SignalKind::terminate())?,
                watch(SignalKind::hangup())?,
            ]))
        }

        async fn next(&mut self) -> i32 {
            let [interrupt, terminate, hangup] = &mut self.0;
            tokio::select! {
                _ = interrupt.recv() => libc::SIGINT,
                _ = terminate.recv() => libc::SIGTERM,
                _ = hangup.recv() => libc::SIGHUP,
            }
        }
    }

    /// Runs `command` until it exits, the proxy goes away or fnox is told to
    /// stop, and leaves none of its processes running. `contained` says that
    /// killing the command takes its processes with it; otherwise the command
    /// must lead a process group.
    async fn supervise(
        mut command: tokio::process::Command,
        contained: bool,
        protections: Protections,
        link: &mut RemoteLink,
        signals: &mut Signals,
    ) -> std::io::Result<i32> {
        if !contained {
            #[cfg(target_os = "linux")]
            // SAFETY: prctl takes only integer arguments. A process whose
            // parent exits is then handed to fnox, which can find it.
            unsafe {
                libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
            }
        }
        let mut child = command.spawn()?;
        // Closes this process's ends of the output pipes
        drop(command);
        let group = child.id().map(|pid| pid as libc::pid_t);
        let mut watch = protections.watch(&child)?;
        let mut exposed = None;
        let ended = tokio::select! {
            status = child.wait() => Ok(status?),
            () = link.lost() => Err(LOST),
            signal = signals.next() => Err(128 + signal),
            error = watch.failed() => {
                exposed = Some(error);
                Err(1)
            }
        };
        if ended.is_err() {
            if let (false, Some(group)) = (contained, group) {
                let _ = kill_all(group);
            }
            let _ = child.start_kill();
            // After the kill: a stuck connection must not delay it
            if exposed.is_none() && matches!(ended, Err(LOST)) {
                say(format_args!(
                    "Error: lost the connection to the proxy; stopping the command"
                ));
            }
            // A command stuck in the kernel may not exit even when killed
            let _ = tokio::time::timeout(STOP_TIMEOUT, child.wait()).await;
        }
        if let (false, Some(group)) = (contained, group) {
            let deadline = tokio::time::Instant::now() + STOP_TIMEOUT;
            loop {
                let left = kill_all(group);
                if matches!(left, Ok(false)) {
                    break;
                }
                // Ones handed to fnox stay in the group until it reaps them.
                // SAFETY: waitpid may be given no status to fill in.
                while unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } > 0 {}
                if tokio::time::Instant::now() > deadline {
                    return Err(std::io::Error::other(match left {
                        Ok(_) => "some of the command's processes could not be stopped".to_string(),
                        Err(error) => format!(
                            "could not check whether the command left processes running: {error}"
                        ),
                    }));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        if let Some(error) = exposed {
            return Err(error);
        }
        Ok(match ended {
            Ok(status) => status
                .code()
                .or_else(|| status.signal().map(|signal| 128 + signal))
                .unwrap_or(1),
            Err(status) => status,
        })
    }

    /// Kills the command's process group and every process descended from
    /// this one, and returns whether there were any, or an error if only the
    /// group could be killed because processes can't be listed. On macOS one that left
    /// the group and whose parent has exited is not found.
    fn kill_all(group: libc::pid_t) -> std::io::Result<bool> {
        // Listed before the kill, while their parents are still there
        let descendants = descendants(std::process::id() as libc::pid_t);
        // SAFETY: kill takes only integers. The group can't belong to anyone
        // else while a member is left, and signalling an empty one fails.
        let any = unsafe { libc::kill(-group, libc::SIGKILL) } == 0;
        let descendants = descendants?;
        for &pid in &descendants {
            // SAFETY: as above.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        Ok(any || !descendants.is_empty())
    }

    /// The processes descended from `root`, leaving out ones that have exited.
    fn descendants(root: libc::pid_t) -> std::io::Result<Vec<libc::pid_t>> {
        let processes = processes()?;
        let mut found = Vec::new();
        let mut parents = vec![root];
        while let Some(parent) = parents.pop() {
            for process in processes.iter().filter(|process| process.parent == parent) {
                parents.push(process.pid);
                if !process.zombie {
                    found.push(process.pid);
                }
            }
        }
        Ok(found)
    }

    struct Process {
        pid: libc::pid_t,
        parent: libc::pid_t,
        zombie: bool,
    }

    #[cfg(target_os = "linux")]
    fn processes() -> std::io::Result<Vec<Process>> {
        let parse = |pid, stat: &[u8]| {
            // The name in parentheses can hold anything, so the fields are
            // read after its last `)`.
            let end = stat.iter().rposition(|&byte| byte == b')')?;
            let rest = std::str::from_utf8(&stat[end + 1..]).ok()?;
            let mut fields = rest.split_ascii_whitespace();
            let zombie = matches!(fields.next()?, "Z" | "X");
            let parent = fields.next()?.parse().ok()?;
            Some(Process {
                pid,
                parent,
                zombie,
            })
        };
        let mut processes = Vec::new();
        for entry in std::fs::read_dir("/proc")? {
            let name = entry?.file_name();
            let Some(pid) = name.to_str().and_then(|name| name.parse().ok()) else {
                continue;
            };
            match std::fs::read(format!("/proc/{pid}/stat")) {
                Ok(stat) => processes.extend(parse(pid, &stat)),
                // It has exited, or /proc hides it because it is another
                // user's, which fnox could not stop either
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::ENOENT | libc::ESRCH | libc::EPERM | libc::EACCES)
                    ) => {}
                // Such as no file descriptor left: the list would be incomplete
                Err(error) => return Err(error),
            }
        }
        Ok(processes)
    }

    #[cfg(not(target_os = "linux"))]
    fn processes() -> std::io::Result<Vec<Process>> {
        // Not from `PATH`, which can name a directory the command may write
        let ps = std::process::Command::new("/bin/ps")
            .args(["-A", "-o", "pid=,ppid=,stat="])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let own = ps.id() as libc::pid_t;
        let output = ps.wait_with_output()?;
        if !output.status.success() {
            return Err(std::io::Error::other(format!("ps: {}", output.status)));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_ascii_whitespace();
                Some(Process {
                    pid: fields.next()?.parse().ok()?,
                    parent: fields.next()?.parse().ok()?,
                    zombie: fields.next()?.starts_with('Z'),
                })
            })
            .filter(|process| process.pid != own)
            .collect())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn descendants_include_grandchildren() {
            let mut child = std::process::Command::new("sh")
                .args(["-c", "sleep 30 & echo $!; wait"])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let mut line = String::new();
            std::io::BufRead::read_line(
                &mut std::io::BufReader::new(child.stdout.take().unwrap()),
                &mut line,
            )
            .unwrap();
            let grandchild: libc::pid_t = line.trim().parse().unwrap();
            let found = descendants(std::process::id() as libc::pid_t).unwrap();
            // SAFETY: the sleep started above.
            unsafe { libc::kill(grandchild, libc::SIGKILL) };
            child.wait().unwrap();
            assert!(found.contains(&(child.id() as libc::pid_t)), "{found:?}");
            assert!(found.contains(&grandchild), "{found:?}");
        }

        #[tokio::test]
        async fn output_ends_with_the_command_even_if_the_pipe_stays_open() {
            use std::io::{Read, Write};
            let (reader, mut writer) = std::io::pipe().unwrap();
            let (mut passed_on, target) = std::io::pipe().unwrap();
            let ended = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flag = ended.clone();
            let relay = std::thread::spawn(move || {
                let target = std::fs::File::from(std::os::fd::OwnedFd::from(target));
                Output::copy(reader, target, &flag);
            });
            writer.write_all(b"last words").unwrap();
            ended.store(true, std::sync::atomic::Ordering::Release);
            relay.join().unwrap();
            let mut text = String::new();
            passed_on.read_to_string(&mut text).unwrap();
            assert_eq!(text, "last words");
            // Still open, as in a process that outlived the command
            drop(writer);
        }

        #[test]
        fn only_a_socket_is_taken() {
            let dir = tempfile::tempdir().unwrap();
            let forwarded = dir.path().join("forwarded");
            let socket = dir.path().join("proxy.sock");
            assert!(take_socket(&forwarded, &socket).is_err());
            std::fs::write(&forwarded, "").unwrap();
            assert!(take_socket(&forwarded, &socket).is_err());
            std::fs::remove_file(&forwarded).unwrap();
            let _listener = std::os::unix::net::UnixListener::bind(&forwarded).unwrap();
            take_socket(&forwarded, &socket).unwrap();
            assert!(!forwarded.exists() && socket.exists());
        }
    }
}
