//! `fnox proxy relay`. See `crate::proxy::relay` for what it does with requests.

use super::*;
use std::path::PathBuf;

/// Send this machine's requests through `fnox proxy serve` on another
///
/// Keeps running, with a Unix socket that `git`, `gh` and other programs can be
/// set up to use. It passes their requests to HOST over one SSH connection,
/// and the proxy there puts in the real credentials. This machine only ever has
/// placeholders, and other traffic doesn't go through the relay.
///
/// `git` connects to the socket as a SOCKS5 proxy, and must trust the relay's
/// certificate. That is made anew at each start, is only good for the domains
/// given, and is written next to the socket. `gh` can use the socket directly.
///
/// If the connection to HOST is lost, requests wait up to 5 seconds for it to
/// return. After that they fail at once with an error that says so, and the
/// relay keeps trying to connect. HOST's key must already
/// be in `known_hosts`. On Linux, requests are labeled in the log on HOST with
/// the program and directory they come from. Only processes of this user, and
/// root, can use the socket. It needs no fnox config. Unix only.
///
/// Experimental: a relay and server of different fnox versions may not work together.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example(
        "fnox proxy relay --domain github.com --domain api.github.com proxyhost",
        header = "Relay requests from git and gh"
    ),
    after_long_help = "See also:\n- Shared credential proxy: https://fnox.jdx.dev/guide/shared-proxy"
)]
pub(super) struct ProxyRelayCommand {
    /// Option for `ssh`, as in `-o Port=2222`; can be repeated
    ///
    /// Your `~/.ssh/config` applies too.
    #[usage(short = 'o', long, value_name = "OPTION")]
    ssh_option: Vec<String>,

    /// Also fetch what an answer redirects to on another domain
    ///
    /// GitHub does this for logs, artifacts and release files. The relay
    /// connects to that domain directly from this machine, without a
    /// credential. It accepts only GET and HEAD requests for the exact address,
    /// for 5 minutes after the redirect, and only connects to public IP
    /// addresses. It logs them itself, because HOST doesn't see them. Works for
    /// programs that use the socket directly, such as `gh`, but not for `git`.
    #[usage(long)]
    allow_redirects: bool,

    /// Domain to relay requests for; can be repeated
    ///
    /// Requests for others are refused, except as `--allow-redirects` says. A
    /// rule on HOST must also allow each.
    #[usage(long, value_name = "DOMAIN")]
    domain: Vec<String>,

    /// Environment variable to label requests with; can be repeated
    ///
    /// Its value in the process that connects is logged on HOST, to tell
    /// sessions apart. Don't name one that holds a secret. Linux only.
    #[usage(long, value_name = "VARIABLE")]
    label: Vec<String>,

    /// Unix socket to listen on
    ///
    /// Defaults to `proxy/relay.sock` in fnox's state directory. The
    /// certificate is written beside it, as in `relay.sock.pem`.
    #[usage(long, value_name = "PATH")]
    socket: Option<PathBuf>,

    /// The machine that runs `fnox proxy serve`, as you would give it to `ssh`
    #[usage(arg)]
    host: String,
}

#[cfg(not(unix))]
impl ProxyRelayCommand {
    pub(super) async fn run(&self) -> Result<()> {
        Err(FnoxError::Config(
            "fnox proxy relay is only supported on Unix".to_string(),
        ))
    }
}

#[cfg(unix)]
impl ProxyRelayCommand {
    pub(super) async fn run(&self) -> Result<()> {
        let mut relay = crate::proxy::ProxyRelay::new(&self.domain, self.label.clone())?;
        if self.allow_redirects {
            relay.allow_redirects()?;
        }
        let stop = serve::stop_signal()
            .map_err(|error| FnoxError::Config(format!("failed to handle signals: {error}")))?;
        let (listener, socket) = socket::listen(self.socket.as_deref(), "relay", false).await?;
        let ca_path = socket.beside(".pem");
        write_certificate(&ca_path, &relay.ca_pem).map_err(|error| {
            FnoxError::Config(format!("failed to write {}: {error}", ca_path.display()))
        })?;
        eprintln!(
            "fnox proxy: relaying {} from {} (certificate: {})",
            self.domain.join(", "),
            socket.path().display(),
            ca_path.display()
        );
        let args = self.ssh_args();
        let connect = move || -> std::pin::Pin<Box<dyn Future<Output = _> + Send>> {
            let started = start_ssh(&args);
            Box::pin(std::future::ready(started))
        };
        // Removed while this still listens: once it doesn't, a new relay may
        // have put its own socket there
        let stop = async move {
            stop.await;
            drop(socket);
        };
        relay.run(listener, Box::new(connect), stop).await;
        Ok(())
    }

    fn ssh_args(&self) -> Vec<String> {
        let mut args: Vec<String> = ["-T", "-a", "-x"].map(Into::into).into();
        // ssh uses the first value it gets for an option, so these win over
        // `--ssh-option` and the user's ssh config
        let fixed = [
            // Nobody is there to answer a question, and a stranger that
            // answered in place of HOST would see every request
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            // A shared connection would outlive this one, or be a stuck one
            "ControlPath=none",
            "ControlMaster=no",
            "ClearAllForwardings=yes",
            "RemoteCommand=none",
            "PermitLocalCommand=no",
        ];
        let chosen = self.ssh_option.iter().map(String::as_str);
        for option in fixed.into_iter().chain(chosen) {
            args.extend(["-o".into(), option.into()]);
        }
        args.extend(["--".into(), self.host.clone()]);
        // The key's own command runs in place of this one. If it has none, the
        // key gives more access than it should, so don't go on.
        args.push(
            "echo 'fnox: this SSH key is not limited to `fnox proxy accept`; add command=\"...\" and restrict to its line in authorized_keys' >&2; exit 1"
                .into(),
        );
        args
    }
}

/// `ssh`, connected to `fnox proxy accept` on the other machine
#[cfg(unix)]
struct Ssh {
    stream: tokio::io::Join<tokio::process::ChildStdout, tokio::process::ChildStdin>,
    /// Killed when dropped
    _child: tokio::process::Child,
}

#[cfg(unix)]
fn start_ssh(args: &[String]) -> Result<Box<dyn crate::proxy::Transport>> {
    let mut command = tokio::process::Command::new("ssh");
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    // `SendEnv` in the user's ssh config could pass these on
    for key in AMBIENT_CREDENTIAL_ENV_VARS {
        command.env_remove(key);
    }
    let mut child = command
        .spawn()
        .map_err(|error| FnoxError::Config(format!("failed to start ssh: {error}")))?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let stdin = child.stdin.take().expect("stdin is piped");
    Ok(Box::new(Ssh {
        stream: tokio::io::join(stdout, stdin),
        _child: child,
    }))
}

#[cfg(unix)]
mod io {
    use super::Ssh;
    use std::io::Result;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    impl AsyncRead for Ssh {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<Result<()>> {
            Pin::new(&mut self.stream).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Ssh {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<Result<usize>> {
            Pin::new(&mut self.stream).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }
}

/// Replaces the file in one step, so that no program reads half of it. Anything
/// else at `path`, such as another relay's socket, is left alone.
#[cfg(unix)]
fn write_certificate(path: &std::path::Path, pem: &str) -> std::io::Result<()> {
    use std::io::Write;
    if std::fs::symlink_metadata(path).is_ok_and(|found| !found.is_file()) {
        return Err(std::io::Error::other("it exists and is not a regular file"));
    }
    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(pem.as_bytes())?;
    file.persist(path)?;
    Ok(())
}
