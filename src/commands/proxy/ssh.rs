//! `fnox proxy ssh`: the proxy stays on this machine and the command runs on
//! another one. See [`crate::proxy::RemoteStart`] for how the halves talk.

use super::*;
#[cfg(unix)]
use crate::proxy::{RemoteSandbox, RemoteSession, RemoteStart};

/// Run a command on another machine, with the proxy on this one
///
/// Connects to HOST with `ssh` and runs COMMAND there with placeholders. Its
/// requests come back through the SSH connection to the proxy on this machine,
/// which holds the rules and the real credentials. HOST needs fnox, but no
/// fnox config, provider or key.
///
/// The command always runs in the sandbox that `fnox proxy run --sandbox`
/// uses, with this config's `sandbox_*` settings applied on HOST, unless you
/// pass `--no-sandbox`. If HOST can't provide the sandbox, the command does
/// not run.
///
/// If the proxy stops or the connection is lost, the command is stopped within
/// a few seconds. fnox exits with the command's exit status. The command gets
/// this command's standard input, but no terminal.
///
/// Root on HOST, or anyone there who learns the session's password, can make
/// the requests your rules allow for as long as the command runs. Unix only.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example(
        "fnox proxy ssh buildbox --dir src/app -- cargo build",
        header = "Build in ~/src/app on buildbox"
    ),
    example(
        "fnox proxy ssh me@buildbox -o Port=2222 --dir /srv/app -- ./deploy",
        header = "Pass an option to ssh"
    ),
    after_long_help = "See also:\n- Credential proxy over SSH: https://fnox.jdx.dev/guide/remote-proxy"
)]
pub(super) struct ProxySshCommand {
    /// Option for `ssh`, as in `-o Port=2222`; can be repeated
    ///
    /// Your `~/.ssh/config` applies too.
    #[usage(short = 'o', long, value_name = "OPTION")]
    ssh_option: Vec<String>,

    /// Directory on HOST to run the command in
    ///
    /// The command may write to it, except with the landlock sandbox.
    ///
    /// A relative path, or one that starts with `~/`, is in your home
    /// directory on HOST. Quote `~`, or your shell expands it on this machine.
    #[usage(long, value_name = "PATH")]
    dir: String,

    /// Run the command without the sandbox
    ///
    /// It can then use HOST's network directly and read your files there.
    #[usage(long)]
    no_sandbox: bool,

    /// Path of fnox on HOST, if it isn't on the `PATH` that `ssh` gives
    #[usage(long, value_name = "PATH", default = "fnox")]
    remote_fnox: String,

    /// Which sandbox to use if HOST runs Linux
    ///
    /// Overrides `sandbox_backend` in `[proxy]`.
    #[usage(long, value_enum)]
    sandbox_backend: Option<SandboxBackend>,

    /// Where to run the command, as you would give it to `ssh`
    #[usage(arg)]
    host: String,

    /// Command to run, with its arguments
    ///
    /// It is run as given, without a shell on HOST.
    #[usage(arg, double_dash = "automatic")]
    command: Vec<String>,
}

impl ProxySshCommand {
    #[cfg(not(unix))]
    pub(super) async fn run(&self, _inputs: Inputs<'_>) -> Result<()> {
        Err(FnoxError::Config(
            "fnox proxy ssh is only supported on Unix".to_string(),
        ))
    }

    #[cfg(unix)]
    pub(super) async fn run(&self, inputs: Inputs<'_>) -> Result<()> {
        if self.command.is_empty() {
            return Err(FnoxError::CommandNotSpecified);
        }
        let proxy_config = inputs
            .config
            .proxy
            .as_ref()
            .ok_or_else(|| FnoxError::Config("No [proxy] configuration found".to_string()))?;
        crate::proxy::validate_config(proxy_config)?;
        let sandbox = if self.no_sandbox && self.sandbox_backend.is_none() {
            None
        } else {
            let backend = self
                .sandbox_backend
                .or(proxy_config.sandbox_backend)
                .unwrap_or_default();
            Some(RemoteSandbox::new(proxy_config, backend))
        };
        // Before any secret is resolved into this process's memory.
        crate::proxy::deny_inspection();
        // The proxy serves no MCP here: those tools can return real values
        // and run commands on this machine.
        let Prepared {
            mut plans,
            profile,
            scrub,
            guards,
            ..
        } = prepare(&inputs, proxy_config, [proxy_config]).await?;
        let plan = plans.remove(0);
        let session = std::sync::Arc::new(RemoteSession::default());
        plan.set_remote_session(session.clone());
        let placeholders = plan.child_env.clone();

        let dir = tempfile::Builder::new()
            .prefix("fnox-proxy-")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .map_err(|error| {
                FnoxError::Config(format!("failed to create the proxy directory: {error}"))
            })?;
        let socket = dir.path().join("proxy.sock");
        let running = RunningProxy::start(plan, ProxyListener::Unix(socket.clone())).await?;
        let start = RemoteStart {
            token: running.endpoint().token,
            ca: running.ca_pem().to_string(),
            env: placeholders,
            dir: self.dir.clone(),
            command: self.command.clone(),
            profiles: inputs.config.resolve_profiles(&profile).unwrap_or(profile),
            sandbox,
        };
        let (input, output) = std::io::pipe()
            .map_err(|error| FnoxError::Config(format!("failed to create a pipe: {error}")))?;
        send_input(start.to_bytes()?, output)?;

        // Unguessable, so no other user of HOST can take the name first
        let remote_socket = format!("/tmp/fnox-{}.sock", hex::encode(rand::random::<[u8; 16]>()));
        let mut ssh = tokio::process::Command::new("ssh");
        ssh.args(self.ssh_args(&socket, &remote_socket, has_session_options().await))
            .stdin(Stdio::from(input))
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        // `SendEnv` in the user's ssh config could pass these on
        for key in scrub.iter().chain(start.env.keys()) {
            ssh.env_remove(key);
        }

        let outcome =
            run_until_interrupted(ssh, SandboxSignals::new()?, Protections::default()).await;
        // Hangs up, which stops the command if it is still running
        session.close();
        running.shutdown().await;
        // `process::exit` below skips destructors
        drop((dir, guards));
        let status = match outcome {
            Ok(Outcome::Interrupted(signal)) => std::process::exit(128 + signal),
            Ok(Outcome::Exited(status)) => status,
            Err(source) => {
                return Err(FnoxError::CommandExecutionFailed {
                    command: "ssh".to_string(),
                    source,
                });
            }
        };
        if let Some(status) = session.status() {
            if status == 0 {
                return Ok(());
            }
            std::process::exit(status);
        }
        // `ssh` ended without the command's status, so whatever its own
        // status says, the command did not finish.
        use std::os::unix::process::ExitStatusExt;
        if session.connected() {
            eprintln!(
                "Error: lost the connection to {}; the command there is being stopped",
                self.host
            );
        } else {
            eprintln!("Error: the command was not started on {}", self.host);
        }
        std::process::exit(match (status.code(), status.signal()) {
            (_, Some(signal)) => 128 + signal,
            (Some(0) | None, None) => 1,
            (Some(code), None) => code,
        })
    }

    /// `ssh`'s arguments. Other users can read these with `ps`, so nothing
    /// secret goes here.
    #[cfg(unix)]
    fn ssh_args(
        &self,
        socket: &std::path::Path,
        remote_socket: &str,
        session_options: bool,
    ) -> Vec<std::ffi::OsString> {
        let mut args: Vec<std::ffi::OsString> = Vec::new();
        // ssh uses the first value it gets for an option, so these win over
        // `--ssh-option` and the user's ssh config, and the last ones only
        // over the latter.
        args.extend(["-T", "-a", "-x"].map(Into::into));
        for option in [
            // Without the forward there is no proxy
            "ExitOnForwardFailure=yes",
            // A shared connection would keep the forward after this one ends
            "ControlPath=none",
            // One in the user's config would replace the command below
            "RemoteCommand=none",
        ] {
            args.extend(["-o".into(), option.into()]);
        }
        if session_options {
            for option in SESSION_OPTIONS {
                args.extend(["-o".into(), option.into()]);
            }
        }
        for option in &self.ssh_option {
            args.extend(["-o".into(), option.into()]);
        }
        // Notice a dead connection in about as long as the remote half does
        for option in ["ServerAliveInterval=2", "ServerAliveCountMax=3"] {
            args.extend(["-o".into(), option.into()]);
        }
        let mut forward = std::ffi::OsString::from(format!("{remote_socket}:"));
        forward.push(socket);
        args.extend(["-R".into(), forward, "--".into(), self.host.clone().into()]);
        args.push(self.remote_command(remote_socket).into());
        args
    }

    /// What the login shell on HOST runs. sshd leaves the socket file behind,
    /// so it is removed even when fnox is missing there.
    #[cfg(unix)]
    fn remote_command(&self, remote_socket: &str) -> String {
        const SCRIPT: &str = r#"case "$1" in "~/"*) f="$HOME/${1#??}" ;; *) f="$1" ;; esac; if command -v "$f" >/dev/null 2>&1; then "$f" proxy-remote --socket "$2"; s=$?; else echo "fnox was not found on this machine (looked for $f); install it, or pass --remote-fnox PATH" >&2; s=127; fi; rm -f "$2"; exit $s"#;
        format!(
            "exec sh -c {} fnox-proxy {} {remote_socket}",
            quote(SCRIPT),
            quote(&self.remote_fnox)
        )
    }
}

/// Undo settings in the user's ssh config that drop the start message, run no
/// command, or let `ssh` exit before the command does.
#[cfg(unix)]
const SESSION_OPTIONS: [&str; 3] = [
    "StdinNull=no",
    "SessionType=default",
    "ForkAfterAuthentication=no",
];

/// Whether `ssh` knows [`SESSION_OPTIONS`]. OpenSSH before 8.7 doesn't, so its
/// config can't set them either, and it refuses to start if it is given them.
#[cfg(unix)]
async fn has_session_options() -> bool {
    let mut ssh = tokio::process::Command::new("ssh");
    // Prints the settings for a host without connecting to it
    ssh.args(["-G", "-F", "/dev/null"]);
    for option in SESSION_OPTIONS {
        ssh.args(["-o", option]);
    }
    ssh.arg("localhost")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|status| status.success())
}

/// Quotes `text` as one word for the login shell on the other machine, which
/// may be a POSIX shell or fish.
#[cfg(unix)]
fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

/// Writes the start message to `ssh`, then this process's standard input. On
/// a thread, because a read from a terminal can't be cancelled when the
/// command ends.
#[cfg(unix)]
fn send_input(start: Vec<u8>, mut output: std::io::PipeWriter) -> Result<()> {
    std::thread::Builder::new()
        .name("fnox-proxy-input".to_string())
        .spawn(move || {
            use std::io::{Read, Write};
            if output.write_all(&start).is_err() {
                return;
            }
            // Not `std::io::copy`: on Linux it splices into the pipe, which
            // locks the pipe while it waits for a terminal or a socket, so
            // `ssh` could not read even the start message until then.
            let mut stdin = std::io::stdin().lock();
            let mut buffer = [0; 16 * 1024];
            loop {
                match stdin.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        if output.write_all(&buffer[..read]).is_err() {
                            break;
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        })
        .map(drop)
        .map_err(|error| FnoxError::Config(format!("failed to start a thread: {error}")))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn command(remote_fnox: &str) -> ProxySshCommand {
        ProxySshCommand {
            ssh_option: vec!["Port=2222".into()],
            dir: "src/app".into(),
            no_sandbox: false,
            remote_fnox: remote_fnox.into(),
            sandbox_backend: None,
            host: "-oProxyCommand=evil".into(),
            command: vec!["make".into(), "SECRET-ARG".into()],
        }
    }

    #[test]
    fn ssh_args_end_options_before_the_host() {
        let args: Vec<String> = command("fnox")
            .ssh_args(
                std::path::Path::new("/run/p.sock"),
                "/tmp/fnox-1.sock",
                true,
            )
            .into_iter()
            .map(|arg| arg.into_string().unwrap())
            .collect();
        let separator = args.iter().position(|arg| arg == "--").unwrap();
        assert_eq!(args[separator + 1], "-oProxyCommand=evil");
        assert_eq!(args.len(), separator + 3);
        assert!(args.iter().any(|arg| arg == "/tmp/fnox-1.sock:/run/p.sock"));
        let place = |option: &str| args.iter().position(|arg| arg == option).unwrap();
        // ssh uses the first value it gets
        assert!(place("SessionType=default") < place("Port=2222"));
        assert!(!args.iter().any(|arg| arg.contains("SECRET-ARG")));
    }

    #[test]
    fn a_missing_fnox_is_reported_and_the_socket_removed() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("p.sock");
        for path in ["/nonexistent/it's fnox", "~/nonexistent/fnox"] {
            std::fs::write(&socket, "").unwrap();
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(command(path).remote_command(socket.to_str().unwrap()))
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(127));
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("nonexistent"), "{stderr}");
            assert!(!stderr.contains('~'), "{stderr}");
            assert!(!socket.exists());
        }
    }
}
