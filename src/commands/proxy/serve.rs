//! `fnox proxy serve` and `fnox proxy accept`. See `crate::proxy::serve` for
//! how they and the other machines talk.

use super::*;
use std::path::PathBuf;

/// Run one proxy for several other machines
///
/// Keeps running, and makes requests for the machines that connect to it over
/// SSH, with the real credentials that `[[proxy.rules]]` names. The machines
/// hold only placeholders. It opens no network port: each machine signs in to
/// this one's SSH server with a key that can only run `fnox proxy accept`.
///
/// Each rule must have `machines`, the names of the machines it is for, and a
/// fixed `placeholder`. The audit log must be on. Each request is written there
/// before it is sent, and refused if it can't be. A request that has a
/// credential of its own where a rule puts one is refused too.
///
/// Secrets are read once, at the start: restart it after you change one, or a
/// rule. Stop it with Ctrl-C or SIGTERM, and it revokes the leases it made.
/// Unix only.
///
/// Experimental: fnox has no command yet for the other machines to connect with.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example("fnox proxy serve", header = "Serve the machines the rules name"),
    after_long_help = "See also:\n- Credential proxy: https://fnox.jdx.dev/guide/proxy"
)]
pub(super) struct ProxyServeCommand {
    /// Another user on this machine who may run `fnox proxy accept`
    ///
    /// Use a separate account for the other machines' SSH keys. It is trusted
    /// to say which machine is connecting, and nothing else.
    #[usage(long, value_name = "USER")]
    allow_user: Option<String>,

    /// Unix socket to listen on
    ///
    /// Defaults to `proxy/serve.sock` in fnox's state directory. Required with
    /// `--allow-user`, in a directory that user can reach: they can't reach the
    /// default. Give `fnox proxy accept` the same path.
    #[usage(long, value_name = "PATH")]
    socket: Option<PathBuf>,
}

/// Connect another machine to `fnox proxy serve`
///
/// For the `command` of an SSH key in `authorized_keys`, never to run by hand.
/// It passes the connection on to `fnox proxy serve` on this machine and does
/// nothing else, so with `restrict` the key gives no other access. It needs no
/// fnox config. Unix only.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example(
        "restrict,command=\"/usr/local/bin/fnox proxy accept buildbox\" ssh-ed25519 AAAA...",
        header = "In authorized_keys, for a machine that rules call `buildbox`"
    ),
    after_long_help = "See also:\n- Credential proxy: https://fnox.jdx.dev/guide/proxy"
)]
pub(super) struct ProxyAcceptCommand {
    /// Unix socket of `fnox proxy serve`
    #[usage(long, value_name = "PATH")]
    socket: Option<PathBuf>,

    /// The machine this key belongs to, as in the rules' `machines`
    #[usage(arg)]
    machine: String,
}

#[cfg(not(unix))]
impl ProxyServeCommand {
    pub(super) async fn run(&self, _cli: &Cli, _config: Config) -> Result<()> {
        Err(FnoxError::Config(
            "fnox proxy serve is only supported on Unix".to_string(),
        ))
    }
}

#[cfg(not(unix))]
impl ProxyAcceptCommand {
    pub(super) async fn run(&self) -> Result<()> {
        Err(FnoxError::Config(
            "fnox proxy accept is only supported on Unix".to_string(),
        ))
    }
}

#[cfg(unix)]
fn default_socket() -> PathBuf {
    crate::env::FNOX_STATE_DIR.join("proxy").join("serve.sock")
}

#[cfg(unix)]
impl ProxyServeCommand {
    pub(super) async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        let proxy_config = config
            .proxy
            .as_ref()
            .ok_or_else(|| FnoxError::Config("No [proxy] configuration found".to_string()))?;
        let configs = crate::proxy::configs_by_machine(proxy_config)?;
        if !fnox_core::audit::is_enabled(&config) {
            return Err(FnoxError::Config(
                "`fnox proxy serve` needs the audit log; set `enabled = true` under `[audit]`, or FNOX_AUDIT=on"
                    .to_string(),
            ));
        }
        if self.allow_user.is_some() && self.socket.is_none() {
            return Err(FnoxError::Config(
                "`--allow-user` needs `--socket`, with a path that user can reach; give `fnox proxy accept` the same one"
                    .to_string(),
            ));
        }
        // SAFETY: geteuid takes no arguments and always succeeds.
        let mut users = vec![unsafe { libc::geteuid() }];
        if let Some(name) = &self.allow_user {
            let user = nix::unistd::User::from_name(name)
                .ok()
                .flatten()
                .ok_or_else(|| FnoxError::Config(format!("there is no user '{name}'")))?;
            users.push(user.uid.as_raw());
        }
        let stop = stop_signal()
            .map_err(|error| FnoxError::Config(format!("failed to handle signals: {error}")))?;
        let mut stop = Box::pin(stop);
        // Before the secrets, so that a second one started by mistake stops here
        let (listener, socket) = self.listen().await?;
        crate::proxy::deny_inspection();
        let prepared = tokio::select! {
            prepared = prepare(cli, &config, proxy_config, configs.values()) => Some(prepared?),
            () = &mut stop => None,
        };
        let Some(Prepared {
            plans,
            guards: _guards,
            ..
        }) = prepared
        else {
            drop(socket);
            // Returning would wait for a provider that is stuck. No lease has
            // been made yet: that takes a request.
            std::process::exit(0);
        };
        // Removed while this still listens: once it doesn't, a new server may
        // have put its own socket there
        let stop = async move {
            stop.await;
            drop(socket);
        };
        let names: Vec<_> = configs.keys().map(String::as_str).collect();
        eprintln!("fnox proxy: serving {}", names.join(", "));
        let plans = configs.keys().cloned().zip(plans).collect();
        crate::proxy::ProxyServer::new(plans, users)
            .run(listener, stop)
            .await;
        Ok(())
    }

    /// Binds the socket, replacing one that nothing answers.
    async fn listen(&self) -> Result<(tokio::net::UnixListener, SocketFile)> {
        use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
        let path = self.socket.clone().unwrap_or_else(default_socket);
        let failed = |error: std::io::Error| {
            FnoxError::Config(format!("failed to listen on {}: {error}", path.display()))
        };
        if self.socket.is_none()
            && let Some(dir) = path.parent()
        {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(failed)?;
        }
        let running = || {
            FnoxError::Config(format!(
                "`fnox proxy serve` is already running on {}",
                path.display()
            ))
        };
        // Held for as long as this listens, so that of two that start at once,
        // one can't remove the other's socket
        let lock = lock_beside(&path).map_err(failed)?.ok_or_else(running)?;
        if let Ok(found) = std::fs::symlink_metadata(&path) {
            if !found.file_type().is_socket() {
                return Err(FnoxError::Config(format!(
                    "{} exists and is not a socket",
                    path.display()
                )));
            }
            match tokio::net::UnixStream::connect(&path).await {
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(&path).map_err(failed)?;
                }
                _ => return Err(running()),
            }
        }
        // `serve` checks who connects. This only decides who can try.
        let hidden = if self.allow_user.is_some() {
            0o111
        } else {
            0o177
        };
        // Not `chmod` afterwards: someone who can write to the directory could
        // have put a link to another file there by then
        // SAFETY: umask takes only an integer and always succeeds. It is
        // process-wide, but nothing else here creates files yet.
        let before = unsafe { libc::umask(hidden) };
        let bound = tokio::net::UnixListener::bind(&path);
        // SAFETY: as above.
        unsafe { libc::umask(before) };
        let listener = bound.map_err(failed)?;
        Ok((listener, SocketFile { path, _lock: lock }))
    }
}

/// Locks `<path>.lock`, or returns `None` if another process has it locked. The
/// file is left behind: removing it would let two processes lock two of them.
#[cfg(unix)]
fn lock_beside(path: &std::path::Path) -> std::io::Result<Option<std::fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        // Opening a FIFO, which another user may have put there, would block
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(PathBuf::from(name))?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other("its lock file is not a regular file"));
    }
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Removes the socket file when dropped, and only then lets another server in
#[cfg(unix)]
struct SocketFile {
    path: PathBuf,
    _lock: std::fs::File,
}

#[cfg(unix)]
impl Drop for SocketFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Resolves when the user or a supervisor asks fnox to stop
#[cfg(unix)]
fn stop_signal() -> std::io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
            _ = hangup.recv() => {}
        }
    })
}

#[cfg(unix)]
impl ProxyAcceptCommand {
    pub(super) async fn run(&self) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        let socket = self.socket.clone().unwrap_or_else(default_socket);
        // "client-address client-port server-address server-port"
        let address = crate::env::var("SSH_CONNECTION")
            .ok()
            .and_then(|value| value.split(' ').next().map(str::to_string))
            .unwrap_or_default();
        let stream = crate::proxy::greet_server(&socket, &self.machine, address).await?;
        let (mut from_server, mut to_server) = tokio::io::split(stream);
        let upload = async {
            let _ = tokio::io::copy(&mut tokio::io::stdin(), &mut to_server).await;
            let _ = to_server.shutdown().await;
            // `serve` hangs up once it has answered
            std::future::pending::<()>().await;
        };
        let download = async {
            let mut stdout = tokio::io::stdout();
            let mut buffer = vec![0; 64 * 1024];
            loop {
                use tokio::io::AsyncReadExt;
                match from_server.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        if stdout.write_all(&buffer[..read]).await.is_err()
                            || stdout.flush().await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        };
        tokio::select! {
            () = upload => {}
            () = download => {}
        }
        // A blocked read of standard input would keep the runtime from ending
        std::process::exit(0);
    }
}
