use crate::commands::Cli;
use crate::error::{FnoxError, Result};
use std::path::PathBuf;

/// Run a command here for `fnox proxy ssh` on another machine (internal)
///
/// `fnox proxy ssh` starts this over SSH. It reads the command, placeholders
/// and proxy password from standard input, runs the command in the sandbox with
/// SOCKET as its only way out, and stops it when the proxy goes away. It reads
/// no fnox config.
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
    use crate::commands::sandbox_bridge::{listen, offer};
    use crate::config::Config;
    use crate::proxy::{ProxyEndpoint, ProxyListener, RemoteLink, RemoteStart};
    use crate::sandbox::{Sandbox, SandboxPolicy};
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

    /// Prints without panicking when the SSH connection is already gone.
    fn say(message: std::fmt::Arguments<'_>) {
        use std::io::Write;
        let _ = writeln!(std::io::stderr(), "{message}");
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
        let sandbox = match &start.sandbox {
            Some(sandbox) => {
                let policy = SandboxPolicy::for_profiles(
                    cli,
                    &Config::new(),
                    &sandbox.settings,
                    sandbox.backend,
                    start.profiles.clone(),
                )?;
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
            offer(listener, socket.clone())?;
        }

        let (mut command, mount_points) = match &sandbox {
            Some(sandbox) => {
                let launch = sandbox.launch(&endpoint, &start.command)?;
                let ca = launch.ca_path.to_string_lossy();
                let mut command = tokio::process::Command::new(launch.program);
                command.args(launch.args);
                scrub(&mut command);
                for key in crate::sandbox::UNSET_ENV {
                    command.env_remove(key);
                }
                command.envs(launch.env);
                set_proxy_env(&mut command, &start.env, &launch.proxy_url, &ca);
                sandbox.confine(&mut command, &endpoint)?;
                (command, launch.mount_points)
            }
            None => {
                let mut command = tokio::process::Command::new(&start.command[0]);
                command.args(&start.command[1..]);
                scrub(&mut command);
                let url = endpoint.proxy_url().expect("the relay has an address");
                set_proxy_env(
                    &mut command,
                    &start.env,
                    &url,
                    &endpoint.ca.to_string_lossy(),
                );
                (command, Vec::new())
            }
        };
        command
            .env("PWD", &cwd)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);

        // Last, so that the trusted half hears of a command only once it can
        // start, and the command never runs without a proxy.
        let mut link = RemoteLink::connect(&socket, &start.token).await?;
        let contained = sandbox.as_ref().is_some_and(Sandbox::contains_processes);
        // Its own process group, to signal as a whole. The Linux sandboxes
        // start a session, which is one already and can't be both.
        if cfg!(target_os = "macos") || sandbox.is_none() {
            command.process_group(0);
        }
        let outcome = supervise(command, contained, &mut link, &mut signals).await;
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
        crate::sandbox::remove_mount_points(&mount_points);
        // Before the status is reported, so the files are gone by the time
        // `fnox proxy ssh` exits.
        drop(sandbox);
        drop(dir);
        link.finish(status).await;
        Ok(status)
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
    fn scrub(command: &mut tokio::process::Command) {
        for key in AMBIENT_CREDENTIAL_ENV_VARS {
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
        let group = child.id().map(|pid| pid as libc::pid_t);
        let ended = tokio::select! {
            status = child.wait() => Ok(status?),
            () = link.lost() => {
                say(format_args!("Error: lost the connection to the proxy; stopping the command"));
                Err(LOST)
            }
            signal = signals.next() => Err(128 + signal),
        };
        if ended.is_err() {
            if let (false, Some(group)) = (contained, group) {
                kill_all(group);
            }
            let _ = child.start_kill();
            // A command stuck in the kernel may not exit even when killed
            let _ = tokio::time::timeout(STOP_TIMEOUT, child.wait()).await;
        }
        if let (false, Some(group)) = (contained, group) {
            let deadline = tokio::time::Instant::now() + STOP_TIMEOUT;
            while kill_all(group) {
                // Ones handed to fnox stay in the group until it reaps them.
                // SAFETY: waitpid may be given no status to fill in.
                while unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) } > 0 {}
                if tokio::time::Instant::now() > deadline {
                    return Err(std::io::Error::other(
                        "some of the command's processes could not be stopped",
                    ));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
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
    /// this one, and returns whether there were any. On macOS one that left
    /// the group and whose parent has exited is not found.
    fn kill_all(group: libc::pid_t) -> bool {
        // Listed before the kill, while their parents are still there
        let descendants = descendants(std::process::id() as libc::pid_t);
        // SAFETY: kill takes only integers. The group can't belong to anyone
        // else while a member is left, and signalling an empty one fails.
        let any = unsafe { libc::kill(-group, libc::SIGKILL) } == 0;
        for &pid in &descendants {
            // SAFETY: as above.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        any || !descendants.is_empty()
    }

    /// The processes descended from `root`, leaving out ones that have exited.
    fn descendants(root: libc::pid_t) -> Vec<libc::pid_t> {
        let processes = processes();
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
        found
    }

    struct Process {
        pid: libc::pid_t,
        parent: libc::pid_t,
        zombie: bool,
    }

    #[cfg(target_os = "linux")]
    fn processes() -> Vec<Process> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .filter_map(|entry| {
                let pid = entry.ok()?.file_name().to_str()?.parse().ok()?;
                // The name in parentheses can hold anything, so the fields are
                // read after its last `)`.
                let stat = std::fs::read(format!("/proc/{pid}/stat")).ok()?;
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
            })
            .collect()
    }

    #[cfg(not(target_os = "linux"))]
    fn processes() -> Vec<Process> {
        let Ok(ps) = std::process::Command::new("ps")
            .args(["-A", "-o", "pid=,ppid=,stat="])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            return Vec::new();
        };
        let own = ps.id() as libc::pid_t;
        let Ok(output) = ps.wait_with_output() else {
            return Vec::new();
        };
        String::from_utf8_lossy(&output.stdout)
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
            .collect()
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
            let found = descendants(std::process::id() as libc::pid_t);
            // SAFETY: the sleep started above.
            unsafe { libc::kill(grandchild, libc::SIGKILL) };
            child.wait().unwrap();
            assert!(found.contains(&(child.id() as libc::pid_t)), "{found:?}");
            assert!(found.contains(&grandchild), "{found:?}");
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
