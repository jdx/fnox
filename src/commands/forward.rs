use crate::commands::Cli;
use crate::config::Config;
use crate::error::{FnoxError, Result};
use std::path::PathBuf;

/// Share chosen secrets with another host over SSH
///
/// `fnox forward serve` resolves secrets here, where your password manager and
/// keys are, for a host that reaches it through a forwarded socket. Set
/// `FNOX_FORWARD_SOCK` on that host to the forwarded socket, and fnox reads the
/// secrets listed in `[forward] secrets` from this one. Unix only.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example("fnox forward serve", header = "Serve the secrets in [forward]"),
    after_long_help = "See also:\n- Forwarding over SSH: https://fnox.jdx.dev/guide/forwarding"
)]
pub struct ForwardCommand {
    #[usage(subcommand)]
    command: ForwardSubcommand,
}

#[derive(Debug, usage_rs::Subcommands)]
enum ForwardSubcommand {
    /// Answer reads from a forwarded socket until stopped
    ///
    /// Serves only the names in `[forward] secrets`, resolved with the config
    /// and profile this command started with. Provider prompts appear here, and
    /// each request is printed. Restart it to apply a changed list. With
    /// `[forward] use_daemon = true`, reads go through the daemon's cache.
    #[usage(
        example("fnox forward serve", header = "Listen on the default socket"),
        example(
            "fnox -P dev forward serve --socket ~/.fnox-forward.sock",
            header = "Serve a profile on a chosen socket"
        ),
        after_long_help = "See also:\n- Forwarding over SSH: https://fnox.jdx.dev/guide/forwarding"
    )]
    Serve {
        /// Socket to listen on; defaults to `forward.sock` in fnox's runtime
        /// directory
        #[usage(long, value_hint = usage_rs::ValueHint::FilePath)]
        socket: Option<PathBuf>,
    },
}

impl ForwardCommand {
    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        let ForwardSubcommand::Serve { socket } = &self.command;
        #[cfg(unix)]
        {
            server::serve(cli, config, socket.clone()).await
        }
        #[cfg(not(unix))]
        {
            let _ = (cli, config, socket);
            Err(FnoxError::Config(
                "fnox forward is only supported on Unix".to_string(),
            ))
        }
    }
}

#[cfg(unix)]
mod server {
    use super::*;
    use crate::config::SecretConfig;
    use crate::daemon::{Purpose, ResolveContext};
    use fnox_core::forward::{MAX_REQUEST_BYTES, PROTOCOL, Request, Response, SOCKET_VAR};
    use indexmap::IndexMap;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::FileTypeExt;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::signal::unix::{SignalKind, signal};

    /// How long a client may take to send its request.
    const READ_TIMEOUT: Duration = Duration::from_secs(10);

    fn record<'a>(
        response: &mut Response,
        names: impl Iterator<Item = &'a String>,
        mut values: IndexMap<String, Option<String>>,
    ) {
        for name in names {
            match values.swap_remove(name).flatten() {
                Some(value) => {
                    response.values.insert(name.clone(), value);
                }
                None => {
                    let reason = "has no value on the forwarding host".to_string();
                    response.errors.insert(name.clone(), reason);
                }
            }
        }
    }

    fn fail<'a>(
        response: &mut Response,
        names: impl Iterator<Item = &'a String>,
        error: FnoxError,
    ) {
        // The details stay here: they can describe this host
        eprintln!("Error: {error}");
        for name in names {
            let reason =
                "could not be resolved; see the terminal running `fnox forward serve`".to_string();
            response.errors.insert(name.clone(), reason);
        }
    }

    /// Resolving exports secrets so later providers can authenticate with them.
    /// This puts the server's own variables back, so one request's secrets don't
    /// stay behind for the next.
    struct RestoreEnv(Vec<(String, Option<std::ffi::OsString>)>);

    impl RestoreEnv {
        fn of<'a>(names: impl Iterator<Item = &'a String>) -> Self {
            Self(
                names
                    .map(|name| (name.clone(), fnox_core::env::var_os(name)))
                    .collect(),
            )
        }
    }

    impl Drop for RestoreEnv {
        fn drop(&mut self) {
            for (name, value) in self.0.drain(..) {
                match value {
                    Some(value) => fnox_core::env::set_var(name, value),
                    None => fnox_core::env::remove_var(name),
                }
            }
        }
    }

    struct Server {
        config: Config,
        /// Whether reads go through the daemon. The daemon reloads changed
        /// config files, so each request reloads them here too: a value
        /// resolved here for a cache miss must match the definition the
        /// daemon caches it under.
        use_daemon: bool,
        context: ResolveContext,
        profile: Vec<String>,
        secrets: IndexMap<String, SecretConfig>,
        allowed: Vec<String>,
        /// One resolution at a time, so prompts don't overlap
        resolving: tokio::sync::Mutex<()>,
    }

    pub async fn serve(cli: &Cli, config: Config, socket: Option<PathBuf>) -> Result<()> {
        // The server resolves here, even if this shell was itself set up to
        // read from another host.
        fnox_core::forward::disable();

        let profile = Config::get_profiles(cli.profile.as_slice());
        let secrets = config.get_secrets(&profile)?;
        let allowed = config
            .forward
            .as_ref()
            .and_then(|forward| forward.secrets.clone())
            .unwrap_or_default();
        if allowed.is_empty() {
            return Err(FnoxError::Config(
                "Nothing to forward: list the secrets to share in `[forward] secrets`".to_string(),
            ));
        }
        for name in allowed.iter().filter(|name| !secrets.contains_key(*name)) {
            tracing::warn!("[forward] secrets names '{name}', which this profile doesn't define");
        }

        let (path, listener) = bind(socket).await?;
        let mut interrupt = signal_stream(SignalKind::interrupt())?;
        let mut terminate = signal_stream(SignalKind::terminate())?;
        let mut hangup = signal_stream(SignalKind::hangup())?;

        eprintln!("Forwarding {} on {}", allowed.join(", "), path.display());
        eprintln!("Connect with: ssh -R REMOTE_SOCKET:{} HOST", path.display());
        eprintln!("Then on HOST: export {SOCKET_VAR}=REMOTE_SOCKET");

        // Without `use_daemon`, every request asks the providers with the
        // config this server started with. With it, the daemon's cache and
        // TTLs apply, and each request reloads changed config files as any
        // other read does; the list above stays as it started.
        let wants_daemon = config
            .forward
            .as_ref()
            .is_some_and(|forward| forward.use_daemon());
        let mut context = ResolveContext::from_cli(cli);
        let use_daemon =
            wants_daemon && !context.no_daemon && crate::daemon::config_enables_daemon(&config);
        if wants_daemon && !context.no_daemon && !use_daemon {
            tracing::warn!(
                "[forward] use_daemon is set, but the daemon is off; enable it with [daemon] enabled = true or FNOX_DAEMON=on"
            );
        }
        // Without the daemon, keep to the config this server started with
        context.no_daemon = !use_daemon;
        let server = Arc::new(Server {
            config,
            use_daemon,
            context,
            profile,
            secrets,
            allowed,
            resolving: tokio::sync::Mutex::new(()),
        });
        loop {
            let accepted = tokio::select! {
                _ = interrupt.recv() => break,
                _ = terminate.recv() => break,
                _ = hangup.recv() => break,
                accepted = listener.accept() => accepted,
            };
            match accepted {
                Ok((stream, _)) => {
                    let server = server.clone();
                    tokio::spawn(async move {
                        if let Err(error) = server.handle(stream).await {
                            tracing::warn!("forwarded request failed: {error}");
                        }
                    });
                }
                Err(error) => {
                    tracing::warn!("failed to accept a forwarded request: {error}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    fn signal_stream(kind: SignalKind) -> Result<tokio::signal::unix::Signal> {
        signal(kind).map_err(|e| FnoxError::Config(format!("Failed to watch for signals: {e}")))
    }

    async fn bind(socket: Option<PathBuf>) -> Result<(PathBuf, UnixListener)> {
        let path = match socket {
            // A chosen directory is the user's: leave its permissions alone
            Some(path) => path,
            None => {
                let runtime = fnox_client::RuntimeEnv::from_process();
                let path = fnox_client::path::runtime_dir(&runtime).join("forward.sock");
                crate::daemon::prepare_socket_path(&path)?;
                path
            }
        };
        let fail = |action: &str, error: std::io::Error| {
            FnoxError::Config(format!(
                "Failed to {action} forward socket {}: {error}",
                path.display()
            ))
        };
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.file_type().is_socket() => {
                return Err(FnoxError::Config(format!(
                    "{} exists and is not a socket",
                    path.display()
                )));
            }
            Ok(_) if UnixStream::connect(&path).await.is_ok() => {
                return Err(FnoxError::Config(format!(
                    "Another server is already listening on {}",
                    path.display()
                )));
            }
            Ok(_) => std::fs::remove_file(&path).map_err(|e| fail("remove the stale", e))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(fail("inspect the", e)),
        }
        let listener = UnixListener::bind(&path).map_err(|e| fail("bind the", e))?;
        crate::daemon::set_socket_permissions(&path)?;
        Ok((path, listener))
    }

    impl Server {
        async fn handle(&self, stream: UnixStream) -> Result<()> {
            fnox_client::peer::verify_peer(stream.as_raw_fd())
                .map_err(|e| FnoxError::Config(e.to_string()))?;
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            let mut limited = (&mut reader).take(MAX_REQUEST_BYTES as u64);
            let read = limited.read_until(b'\n', &mut line);
            tokio::time::timeout(READ_TIMEOUT, read)
                .await
                .map_err(|_| FnoxError::Config("timed out reading the request".to_string()))?
                .map_err(|e| FnoxError::Config(format!("failed to read the request: {e}")))?;
            // Someone checking whether a server is listening
            if line.is_empty() {
                return Ok(());
            }

            let response = match serde_json::from_slice::<Request>(&line) {
                Ok(request) if request.version == PROTOCOL => self.answer(request.read).await,
                Ok(request) => Response {
                    error: Some(format!(
                        "speaks protocol {PROTOCOL}, not {}; use the same fnox version on both hosts",
                        request.version
                    )),
                    ..Default::default()
                },
                Err(_) => Response {
                    error: Some("could not read the request".to_string()),
                    ..Default::default()
                },
            };
            let mut line = serde_json::to_vec(&response)?;
            line.push(b'\n');
            reader
                .into_inner()
                .write_all(&line)
                .await
                .map_err(|e| FnoxError::Config(format!("failed to answer: {e}")))
        }

        async fn answer(&self, names: Vec<String>) -> Response {
            let mut response = Response::default();
            let mut wanted = IndexMap::new();
            for name in names {
                if !self.allowed.contains(&name) {
                    // Quoted: the name comes from the other host
                    eprintln!("Refused {name:?}: not in [forward] secrets");
                    response.errors.insert(
                        name,
                        "is not in [forward] secrets on the forwarding host".to_string(),
                    );
                } else {
                    wanted.insert(name, ());
                }
            }
            if wanted.is_empty() {
                return response;
            }

            let _resolving = self.resolving.lock().await;
            let reloaded;
            let (config, secrets) = if self.use_daemon {
                match self.reload() {
                    Ok(current) => {
                        reloaded = current;
                        (&reloaded.0, &reloaded.1)
                    }
                    Err(error) => {
                        fail(&mut response, wanted.keys(), error);
                        return response;
                    }
                }
            } else {
                (&self.config, &self.secrets)
            };
            let mut defined = IndexMap::new();
            for name in wanted.into_keys() {
                if let Some(secret) = secrets.get(&name) {
                    defined.insert(name, secret.clone());
                } else {
                    response
                        .errors
                        .insert(name, "is not defined on the forwarding host".to_string());
                }
            }
            let wanted = defined;
            if wanted.is_empty() {
                return response;
            }

            let names: Vec<&str> = wanted.keys().map(String::as_str).collect();
            eprintln!("Forwarding {}", names.join(", "));
            // One batch, so one prompt. If it fails, ask for each name on its
            // own, so one broken secret doesn't take the others with it.
            match self.resolve(config, secrets, &wanted).await {
                Ok(values) => record(&mut response, wanted.keys(), values),
                Err(error) if wanted.len() == 1 => fail(&mut response, wanted.keys(), error),
                Err(_) => {
                    for (name, secret) in &wanted {
                        let one = IndexMap::from([(name.clone(), secret.clone())]);
                        match self.resolve(config, secrets, &one).await {
                            Ok(values) => record(&mut response, one.keys(), values),
                            Err(error) => fail(&mut response, one.keys(), error),
                        }
                    }
                }
            }
            response
        }

        /// The config files as they are now, and their secrets for this profile.
        fn reload(&self) -> Result<(Config, IndexMap<String, SecretConfig>)> {
            let config = Config::load_smart(&self.context.config)?;
            let secrets = config.get_secrets(&self.profile)?;
            Ok((config, secrets))
        }

        async fn resolve(
            &self,
            config: &Config,
            secrets: &IndexMap<String, SecretConfig>,
            wanted: &IndexMap<String, SecretConfig>,
        ) -> Result<IndexMap<String, Option<String>>> {
            let _env = RestoreEnv::of(secrets.keys());
            // Their providers may need other secrets, which are not sent
            let closure = crate::secret_resolver::with_read_dependencies(
                config,
                &self.profile,
                wanted,
                &|_| false,
            );
            crate::daemon::resolve_batch_with_context(
                &self.context,
                config,
                &self.profile,
                &closure,
                Purpose::Forward,
                true,
            )
            .await
        }
    }
}
