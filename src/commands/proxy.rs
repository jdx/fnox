use crate::commands::Cli;
use crate::config::{Config, ProxyConfig, SecretConfig};
use crate::error::{FnoxError, Result};
use crate::lease_backends::LeaseBackendConfig;
use crate::proxy::{ProxyListener, ProxyPlan, RunningProxy};
use crate::sandbox::{ConfigSource, Protections, Sandbox, SandboxBackend, SandboxPolicy};
use crate::secret_session::SecretSession;
use indexmap::IndexMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;

mod relay;
mod reload;
mod serve;
#[cfg(unix)]
mod socket;
mod ssh;

pub(crate) const AMBIENT_CREDENTIAL_ENV_VARS: &[&str] = &[
    // A forwarded socket would hand the child the real values
    "FNOX_FORWARD_SOCK",
    "FNOX_AGE_KEY",
    "FNOX_AGE_KEY_FILE",
    "OP_SERVICE_ACCOUNT_TOKEN",
    "BW_SESSION",
    "BWS_ACCESS_TOKEN",
    "INFISICAL_TOKEN",
    "KEEPASS_PASSWORD",
    "PASSWORDSTATE_API_KEY",
    "DOPPLER_TOKEN",
    "FNOX_DOPPLER_TOKEN",
    "KSM_CONFIG",
    "FNOX_KEEPER_CONFIG",
    "KSM_TOKEN",
    "FNOX_KEEPER_TOKEN",
    "FOKS_BOT_TOKEN",
    "FNOX_FOKS_BOT_TOKEN",
    "GOOGLE_APPLICATION_CREDENTIALS",
    // AWS SDK credential-chain inputs, including selectors and alternate
    // credential sources that can bypass explicitly brokered placeholders.
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_CONFIG_FILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_ROLE_SESSION_NAME",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
    "AWS_EC2_METADATA_SERVICE_ENDPOINT",
    "AWS_EC2_METADATA_SERVICE_ENDPOINT_MODE",
    "AWS_SDK_LOAD_CONFIG",
    // Vault configuration can point a child at an authenticated local agent or
    // supply enough TLS context to use credentials outside the proxy policy.
    "VAULT_TOKEN",
    "VAULT_ADDR",
    "VAULT_AGENT_ADDR",
    "VAULT_NAMESPACE",
    "VAULT_CLIENT_CERT",
    "VAULT_CLIENT_KEY",
    "VAULT_CACERT",
    "VAULT_CAPATH",
    "VAULT_TLS_SERVER_NAME",
    "VAULT_SKIP_VERIFY",
    "FNOX_VAULT_TOKEN",
    "FNOX_VAULT_ADDR",
    // Azure Identity treats these as credential-chain inputs rather than only
    // secret values, so remove the complete environment credential shape.
    "AZURE_CLIENT_ID",
    "AZURE_CLIENT_SECRET",
    "AZURE_TENANT_ID",
    "AZURE_CLIENT_CERTIFICATE_PATH",
    "AZURE_CLIENT_CERTIFICATE_PASSWORD",
    "AZURE_USERNAME",
    "AZURE_PASSWORD",
    "AZURE_FEDERATED_TOKEN_FILE",
    "AZURE_AUTHORITY_HOST",
    "AZURE_CONFIG_DIR",
    "AZURE_ACCESS_TOKEN",
    // pass-cli accepts both native and fnox-prefixed login/session controls.
    "PROTON_PASS_PASSWORD",
    "PROTON_PASS_TOTP",
    "PROTON_PASS_EXTRA_PASSWORD",
    "PROTON_PASS_PASSWORD_FILE",
    "PROTON_PASS_TOTP_FILE",
    "PROTON_PASS_EXTRA_PASSWORD_FILE",
    "PROTON_PASS_PERSONAL_ACCESS_TOKEN",
    "PROTON_PASS_AGENT_REASON",
    "PROTON_PASS_SESSION_DIR",
    "PROTON_PASS_KEY_PROVIDER",
    "PROTON_PASS_ENCRYPTION_KEY",
    "PROTON_PASS_LINUX_KEYRING",
    "FNOX_PROTON_PASS_PASSWORD",
    "FNOX_PROTON_PASS_TOTP",
    "FNOX_PROTON_PASS_EXTRA_PASSWORD",
    "FNOX_PROTON_PASS_PASSWORD_FILE",
    "FNOX_PROTON_PASS_TOTP_FILE",
    "FNOX_PROTON_PASS_EXTRA_PASSWORD_FILE",
    "FNOX_PROTON_PASS_PERSONAL_ACCESS_TOKEN",
    "FNOX_PROTON_PASS_AGENT_REASON",
    "FNOX_PROTON_PASS_SESSION_DIR",
    "FNOX_PROTON_PASS_KEY_PROVIDER",
    "FNOX_PROTON_PASS_ENCRYPTION_KEY",
    "FNOX_PROTON_PASS_LINUX_KEYRING",
];

/// Inject credentials into a command's HTTPS requests through a local proxy
///
/// `fnox proxy run` starts a local HTTPS proxy and runs a command that sees only
/// placeholder values. When the command sends a request that matches a
/// `[[proxy.rules]]` entry by domain, method, and path, the proxy swaps in the
/// real secret, or a short-lived credential it leases. The proxy controls where credentials are sent; it does not
/// sandbox the command unless you pass `--sandbox` to `run`. `fnox proxy ssh`
/// keeps the proxy here and runs the command, sandboxed, on another machine.
/// `fnox proxy serve` runs one proxy that several machines share, through
/// `fnox proxy relay` on each. Every subcommand except `accept` and `relay` requires a `[proxy]` table.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example("fnox proxy rules", header = "Check the rules"),
    example(
        "fnox proxy run -- node agent.js",
        header = "Run a command behind the proxy"
    ),
    after_long_help = "See also:\n- Credential proxy: https://fnox.jdx.dev/guide/proxy"
)]
pub struct ProxyCommand {
    #[usage(subcommand)]
    command: ProxySubcommand,
}

#[derive(Debug, usage_rs::Subcommands)]
enum ProxySubcommand {
    Accept(serve::ProxyAcceptCommand),
    Relay(relay::ProxyRelayCommand),
    /// Print the effective proxy rules
    ///
    /// Validates the `[proxy]` table and prints its egress mode, audit setting,
    /// and each rule's secret or lease, domain, methods, paths, header, query
    /// parameter or JSON field, and placeholder variable. Secrets are not
    /// resolved and no lease is minted.
    #[usage(
        example("fnox proxy rules", header = "Print the rules"),
        example(
            "fnox -P staging proxy rules",
            header = "Print another profile's rules"
        ),
        after_long_help = "See also:\n- Credential proxy: https://fnox.jdx.dev/guide/proxy"
    )]
    Rules,
    Run(ProxyRunCommand),
    Serve(serve::ProxyServeCommand),
    Ssh(ssh::ProxySshCommand),
}

/// Run a command with placeholder credentials behind the proxy
///
/// Resolves the secrets that `[[proxy.rules]]` names, the parent credentials of
/// the leases they name, and any secrets their providers need, starts the
/// proxy on a local port, and runs COMMAND with:
///
///  - each rule's variable set to a placeholder instead of the real value
///  - `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` pointing at the proxy, with
///    a per-session password that other users' processes don't have
///  - CA variables such as `SSL_CERT_FILE` pointing at the proxy's certificate
///  - every configured secret and common cloud credential variables removed
///
/// With `--sandbox` (or `sandbox = true`), the command also runs in an OS
/// sandbox: its only network route is the proxy, the filesystem is read-only
/// except for the working directory and temporary files, and fnox's
/// configuration, keys and common credential directories are hidden. With
/// the `landlock` backend the working directory is read-only too, and only
/// `sandbox_allow_write` paths and temporary files can be written.
///
/// A lease is minted when a request first needs it and renewed before it
/// expires; when the command exits, fnox revokes every lease it minted.
///
/// The command's HTTP client must honor those proxy and CA settings. fnox exits
/// with the command's exit status.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example(
        "fnox proxy run -- node agent.js",
        header = "Run an agent behind the proxy"
    ),
    example(
        "fnox -c ~/.config/fnox/agent.toml proxy run --reload --sandbox -- node agent.js",
        header = "Use later changes to the config without a restart"
    ),
    after_long_help = "See also:\n- Credential proxy: https://fnox.jdx.dev/guide/proxy"
)]
struct ProxyRunCommand {
    /// Run the command without the sandbox, even if `[proxy]` enables it
    #[usage(long)]
    no_sandbox: bool,

    /// Use changes to the config while the command runs
    ///
    /// Before each request, fnox checks whether its config files changed. If
    /// they did, it uses their secrets and rules from then on, without
    /// restarting the command: a rotated value replaces the old one behind the
    /// same placeholder, and a removed or narrowed rule stops applying. A
    /// config with an error is ignored until it is fixed.
    ///
    /// With `--sandbox`, the config must be outside the directories the
    /// command can write; name it with `--config`. Without a sandbox the
    /// command can edit the config itself, and so change where credentials go.
    #[usage(long)]
    reload: bool,

    /// Run the command in an OS sandbox whose only way out is the proxy
    ///
    /// Also enabled by `sandbox = true` in `[proxy]`. Needs `bwrap` (or, with
    /// `--sandbox-backend landlock`, Linux 6.12 or later) on Linux, or
    /// `sandbox-exec` on macOS, and fails instead of running unsandboxed.
    #[usage(long)]
    sandbox: bool,

    /// Which Linux sandbox to use; implies `--sandbox`
    ///
    /// `bwrap` (the default) needs unprivileged user namespaces. `landlock`
    /// works without them, as in a Docker container with the default seccomp
    /// profile, needs Linux 6.12 or later, and keeps the working directory
    /// read-only. Overrides `sandbox_backend` in `[proxy]`; ignored on macOS.
    #[usage(long, value_enum)]
    sandbox_backend: Option<SandboxBackend>,

    /// Command to run, with its arguments
    #[usage(
        arg,
        double_dash = "automatic",
        value_hint = usage_rs::ValueHint::CommandWithArguments
    )]
    command: Vec<String>,
}

impl ProxyCommand {
    pub(crate) fn serves_connections(&self) -> bool {
        matches!(
            self.command,
            ProxySubcommand::Run(_)
                | ProxySubcommand::Ssh(_)
                | ProxySubcommand::Serve(_)
                | ProxySubcommand::Accept(_)
                | ProxySubcommand::Relay(_)
        )
    }

    /// Whether the command uses no config, and so must work without one
    pub(crate) fn needs_no_config(&self) -> bool {
        matches!(
            self.command,
            ProxySubcommand::Accept(_) | ProxySubcommand::Relay(_)
        )
    }

    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        match &self.command {
            ProxySubcommand::Accept(command) => return command.run().await,
            ProxySubcommand::Relay(command) => return command.run().await,
            _ => {}
        }
        let (inputs, origins) = Inputs::new(cli, config)?;
        match &self.command {
            ProxySubcommand::Rules => {
                let config = &inputs.config;
                let leases = config.get_leases(&Config::get_profiles(&cli.profile))?;
                show_rules(config.proxy.as_ref().expect("checked"), &origins, &leases)
            }
            ProxySubcommand::Run(command) => command.run(inputs).await,
            ProxySubcommand::Ssh(command) => command.run(inputs).await,
            ProxySubcommand::Serve(command) => command.run(inputs).await,
            ProxySubcommand::Accept(_) | ProxySubcommand::Relay(_) => unreachable!("handled above"),
        }
    }
}

/// The config that a proxy command uses
struct Inputs<'a> {
    cli: &'a Cli,
    /// `--config`, or the global config if the project's own is ignored
    config_path: PathBuf,
    /// Its `[proxy]` has the rules of the `[proxy.projects]` entries for the
    /// working directory too
    config: Config,
    /// The config including the project's files, if those are ignored. It only
    /// says what the command must not get.
    ignored: Option<Config>,
}

impl<'a> Inputs<'a> {
    /// What to use instead of `loaded`, the config that `cli` names, if the
    /// user has fnox ignore the project's own. Also returns the
    /// `[proxy.projects]` entry of each rule at the end of the list that has
    /// one.
    fn new(cli: &'a Cli, loaded: Config) -> Result<(Self, Vec<String>)> {
        let dir = crate::env::current_dir()?;
        let mut inputs = Self {
            cli,
            config_path: cli.config.clone(),
            config: loaded,
            ignored: None,
        };
        // A file in fnox's own config directory is the user's choice, and is
        // loaded without the project's
        let discovers = crate::config::uses_config_discovery(&cli.config);
        let named_own =
            !discovers && Config::is_in_config_dir(cli.config.parent().unwrap_or(Path::new("")));
        if !named_own
            && let Some(global) = Config::load_global_only()?.proxy
            && let Some(project) = global.ignoring_project(&dir)?
        {
            inputs.ignore_project(&project, discovers)?;
        }
        let proxy = inputs.config.proxy.as_mut().ok_or_else(|| {
            FnoxError::Config(
                "No [proxy] configuration found; add one or more [[proxy.rules]]".to_string(),
            )
        })?;
        let origins = proxy.add_project_rules(&dir)?;
        mark_dormant_rules(&mut inputs.config, &Config::get_profiles(&cli.profile))?;
        if inputs.ignored.is_some() {
            inputs.check_rule_names()?;
        }
        Ok((inputs, origins))
    }

    /// Use the global config alone, as the `[proxy.projects]` entry `project`
    /// says
    fn ignore_project(&mut self, project: &str, discovers: bool) -> Result<()> {
        let global_path = Config::global_config_path();
        if !discovers {
            return Err(FnoxError::Config(format!(
                "--config names {}, but `ignore_project_config` of proxy.projects.\"{project}\" \
                 allows only config files in {} here; remove one of them",
                self.cli.config.display(),
                crate::env::FNOX_CONFIG_DIR.display()
            )));
        }
        let mut global = Config::load_smart(&global_path)?;
        let profiles = Config::get_profiles(&self.cli.profile);
        global.validate_profiles(&profiles, None).map_err(|error| {
            FnoxError::Config(format!(
                "only {} counts for this project, because of proxy.projects.\"{project}\": {error}",
                global_path.display()
            ))
        })?;
        check_ignores_project_files(&global, &profiles)?;
        // Shell integration loads the project's secrets into this process's
        // environment, where a secret without a value or a provider's login
        // would be looked up
        if super::hook_env::forget_previous_project() {
            return Err(FnoxError::Config(format!(
                "this shell has FNOX_ variables from a project's config, which can change what \
                 fnox reads, but proxy.projects.\"{project}\" ignores the project's config; \
                 open a new shell"
            )));
        }
        let to_json = |config: &Config| serde_json::to_value(&config.proxy).ok();
        let own_section = to_json(&self.config) != to_json(&global);
        tracing::info!(
            "fnox proxy: using only {}, because of proxy.projects.\"{project}\"{}",
            global_path.display(),
            if own_section {
                "; the project's own [proxy] section is ignored"
            } else {
                ""
            }
        );
        // Leases stay listed where `fnox lease` looks for them
        global.project_dir = self.config.project_dir.clone();
        self.ignored = Some(std::mem::replace(&mut self.config, global));
        self.config_path = global_path;
        Ok(())
    }

    /// Fails if a rule names something that only the ignored config can have
    fn check_rule_names(&self) -> Result<()> {
        let profiles = Config::get_profiles(&self.cli.profile);
        let secrets = self.config.get_secrets(&profiles)?;
        let leases = self.config.get_leases(&profiles)?;
        for rule in self.config.proxy.iter().flat_map(|proxy| &proxy.rules) {
            let (kind, known) = match (&rule.secret, &rule.lease) {
                (Some(secret), _) => ("secret", secrets.contains_key(secret)),
                (None, Some(lease)) => ("lease", leases.contains_key(lease)),
                (None, None) => continue,
            };
            if !known && !rule.dormant {
                return Err(FnoxError::Config(format!(
                    "Proxy rule references unknown {kind} '{}'; define it in {}, because the \
                     project's own config is ignored",
                    rule.name(),
                    self.config_path.display()
                )));
            }
        }
        Ok(())
    }

    fn config_source(&self) -> ConfigSource {
        ConfigSource::with_config(self.cli, self.config_path.clone())
    }
}

/// Fails if a provider of `config` would take settings from a file in the
/// project, whose config is ignored
pub(super) fn check_ignores_project_files(config: &Config, profile: &[String]) -> Result<()> {
    for (name, provider) in config.get_providers(profile)? {
        if provider.provider_type() != "infisical" {
            continue;
        }
        let settings = serde_json::to_value(&provider)
            .map_err(|error| FnoxError::Config(format!("failed to read a provider: {error}")))?;
        for field in ["project_id", "environment"] {
            if settings.get(field).is_none_or(serde_json::Value::is_null) {
                return Err(FnoxError::Config(format!(
                    "provider '{name}' needs `{field}` when the project's config is ignored: \
                     without it, the Infisical CLI can use the project's .infisical.json"
                )));
            }
        }
    }
    Ok(())
}

/// Only declarations count. A declared but unresolved secret still gets
/// its usual pending placeholder. Keep dormant rules for validation and
/// to prevent their destinations from becoming unrestricted tunnels.
fn mark_dormant_rules(config: &mut Config, profile: &[String]) -> Result<()> {
    if config
        .proxy
        .iter()
        .flat_map(|p| &p.rules)
        .any(|r| r.optional)
    {
        let secrets = config.get_secrets(profile)?;
        for rule in config.proxy.iter_mut().flat_map(|p| &mut p.rules) {
            rule.dormant = rule.optional
                && rule
                    .secret
                    .as_ref()
                    .is_some_and(|name| !secrets.contains_key(name));
        }
    }
    Ok(())
}

/// `origins` names the `[proxy.projects]` entries of the last rules
fn show_rules(
    proxy: &ProxyConfig,
    origins: &[String],
    leases: &IndexMap<String, LeaseBackendConfig>,
) -> Result<()> {
    crate::proxy::validate_config(proxy)?;
    if let Some(path) = &proxy.source_path {
        println!("config: {}", path.display());
    }
    println!("egress: {:?}", proxy.egress);
    println!("audit: {}", proxy.audit);
    if !proxy.allow_domains.is_empty() {
        println!("allow_domains: {}", proxy.allow_domains.join(","));
    }
    if !proxy.allow_private.is_empty() {
        println!("allow_private: {}", proxy.allow_private.join(","));
    }
    let shared = proxy.rules.len() - origins.len();
    for (index, rule) in proxy.rules.iter().enumerate() {
        let origin = index.checked_sub(shared).map(|index| &origins[index]);
        let status = if rule.dormant {
            " (optional, dormant)"
        } else if rule.optional {
            " (optional)"
        } else {
            ""
        };
        let methods = if rule.methods.is_empty() {
            "*".to_string()
        } else {
            rule.methods.join(",")
        };
        let paths = if rule.paths.is_empty() {
            "*".to_string()
        } else {
            rule.paths.join(",")
        };
        let (name, credential) = match (&rule.secret, &rule.lease) {
            (Some(secret), _) => (secret.clone(), None),
            (None, Some(lease)) => {
                let config = leases.get(lease).ok_or_else(|| unknown_lease(lease))?;
                let credential = crate::proxy::lease_credential(rule, lease, config)?;
                (format!("lease:{lease}"), Some(credential))
            }
            (None, None) => unreachable!("validate_config requires a secret or a lease"),
        };
        let env = rule
            .env
            .clone()
            .or_else(|| credential.clone())
            .unwrap_or_else(|| name.clone());
        println!(
            "{name}{status} -> https://{} methods={methods} paths={paths}{}{} {}{} env={env}{}{}{}",
            rule.domain,
            if rule.allow_encoded_slashes {
                " allow_encoded_slashes"
            } else {
                ""
            },
            rule.graphql
                .as_ref()
                .map(|graphql| {
                    let list = |fields: &[String]| {
                        if fields.is_empty() {
                            "none".to_string()
                        } else {
                            fields.join(",")
                        }
                    };
                    format!(
                        " graphql_queries={} graphql_mutations={}",
                        list(&graphql.queries),
                        list(&graphql.mutations)
                    )
                })
                .unwrap_or_default(),
            crate::proxy::target_label(rule),
            rule.json_require
                .iter()
                .map(|(pointer, value)| format!(
                    " json_require={}:{}",
                    pointer.escape_debug(),
                    serde_json::json!(value)
                ))
                .collect::<String>(),
            credential
                .map(|credential| format!(" credential={credential}"))
                .unwrap_or_default(),
            if rule.machines.is_empty() {
                String::new()
            } else {
                format!(" machines={}", rule.machines.join(","))
            },
            origin
                .map(|project| format!(" project={project}"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

/// Serves the MCP tools to each `fnox mcp` relay in the child, sharing this
/// run's secrets and handing values the user enters to the proxy
fn mcp_service(
    session: std::sync::Arc<SecretSession>,
    mcp_config: crate::config::McpConfig,
    proxy: crate::proxy::ProxyHandle,
) -> crate::proxy::McpService {
    std::sync::Arc::new(move |stream| {
        let server = crate::mcp::FnoxMcpServer::new(session.clone(), mcp_config.clone())
            .under_proxy(proxy.clone());
        let closed = server.connection_closer();
        Box::pin(async move {
            match rmcp::ServiceExt::serve(server, stream).await {
                Ok(running) => {
                    let _ = running.waiting().await;
                }
                Err(error) => tracing::debug!("MCP session over the proxy failed: {error}"),
            }
            closed.send_replace(true);
        })
    })
}

fn unknown_lease(lease: &str) -> FnoxError {
    FnoxError::Config(format!("Proxy rule references unknown lease '{lease}'"))
}

/// The leases the rules name, each once
fn rule_leases<'a>(
    proxy: &ProxyConfig,
    leases: &'a IndexMap<String, LeaseBackendConfig>,
) -> Result<IndexMap<&'a str, &'a LeaseBackendConfig>> {
    let mut used = IndexMap::new();
    for lease in proxy.rules.iter().filter_map(|rule| rule.lease.as_deref()) {
        let (name, config) = leases
            .get_key_value(lease)
            .ok_or_else(|| unknown_lease(lease))?;
        used.insert(name.as_str(), config);
    }
    Ok(used)
}

/// The secrets to resolve: the rules' secrets, the parent credentials of the
/// rules' leases, and whatever their providers need. Also returns the
/// secrets the leases read, which they look for in fnox's environment.
fn collect_requested_secrets(
    config: &Config,
    profile: &[String],
    proxy: &ProxyConfig,
    all_secrets: &IndexMap<String, SecretConfig>,
    leases: &IndexMap<String, LeaseBackendConfig>,
) -> Result<(
    IndexMap<String, SecretConfig>,
    IndexMap<String, SecretConfig>,
)> {
    let mut requested = IndexMap::new();
    for name in proxy
        .rules
        .iter()
        .filter(|rule| !rule.dormant)
        .filter_map(|rule| rule.secret.as_ref())
    {
        let secret = all_secrets.get(name).ok_or_else(|| {
            FnoxError::Config(format!("Proxy rule references unknown secret '{name}'"))
        })?;
        requested.insert(name.clone(), secret.clone());
    }

    let rule_leases = rule_leases(proxy, leases)?;
    let lease_inputs = if rule_leases.values().any(|lease| !lease.has_known_inputs()) {
        // A lease that doesn't declare its inputs (a `command` lease) may read
        // any secret, as it can under `fnox exec`
        all_secrets.clone()
    } else {
        let roots: Vec<String> = rule_leases
            .values()
            .flat_map(|lease| lease.consumed_env_vars().iter().map(|key| key.to_string()))
            .collect();
        if roots.is_empty() {
            IndexMap::new()
        } else {
            crate::secret_resolver::dependency_closure(config, profile, all_secrets, &roots)?
        }
    };
    for (name, secret) in &lease_inputs {
        requested
            .entry(name.clone())
            .or_insert_with(|| secret.clone());
    }

    // Nothing to resolve, so no provider either: a config with only lease
    // rules may have none
    if requested.is_empty() {
        return Ok((requested, lease_inputs));
    }
    let requested =
        crate::secret_session::with_provider_dependencies(config, profile, all_secrets, requested)?;
    Ok((requested, lease_inputs))
}

/// A proxy that is ready to start, and what its command must not inherit.
struct Prepared {
    /// One for each config that [`prepare`] was given
    plans: Vec<ProxyPlan>,
    session: std::sync::Arc<SecretSession>,
    profile: Vec<String>,
    /// Variables to remove from the environment of whatever fnox starts
    scrub: Vec<String>,
    guards: LeaseGuards,
}

/// Keeps the leases' parent credentials in this process's environment, and
/// the files they name, for as long as leases can be minted or revoked.
struct LeaseGuards {
    _files: Vec<tempfile::NamedTempFile>,
    _env: crate::lease::TempEnvGuard,
}

/// Resolves what the rules of `proxy_config` need, and builds a plan for each
/// of `scopes`, which have some of its rules each.
async fn prepare(
    inputs: &Inputs<'_>,
    proxy_config: &ProxyConfig,
    scopes: impl IntoIterator<Item = &ProxyConfig>,
) -> Result<Prepared> {
    let Inputs { cli, config, .. } = inputs;
    let profile = Config::get_profiles(&cli.profile);
    let all_secrets = config.get_secrets(&profile)?;
    let leases = config.get_leases(&profile)?;
    let (requested, lease_inputs) =
        collect_requested_secrets(config, &profile, proxy_config, &all_secrets, &leases)?;
    let session = SecretSession::new(
        config.clone(),
        profile.clone(),
        crate::daemon::ResolveContext {
            config: inputs.config_path.clone(),
            ..crate::daemon::ResolveContext::from_cli(cli)
        },
        crate::daemon::Purpose::Proxy,
        all_secrets.clone(),
    )
    .with_write_target(inputs.config_path.clone(), cli.write_profile.clone())
    .with_walk_up(cli.walk_up);
    // Proxy leases are always minted, so a left-out backend fails before
    // any secret is resolved.
    let rule_leases = rule_leases(proxy_config, &leases)?;
    for lease in rule_leases.values() {
        lease.ensure_in_build()?;
    }
    let resolved = session.resolve_now(&requested).await?;
    // A rule secret without a value is pending: the child still gets its
    // placeholder, and the proxy resolves it again when a request needs it
    let values: IndexMap<String, String> = proxy_config
        .rules
        .iter()
        .filter_map(|rule| {
            let secret = rule.secret.as_ref()?;
            let value = resolved.get(secret).cloned().flatten()?;
            Some((secret.clone(), value))
        })
        .collect();

    // Lease backends read their parent credentials from this process's
    // environment, to mint leases during the run and revoke them at its
    // end. The child never sees them: every secret is removed from its
    // environment below.
    let mut lease_env = crate::lease::TempEnvGuard::default();
    let lease_values: IndexMap<String, Option<String>> = lease_inputs
        .keys()
        .filter_map(|name| Some((name.clone(), resolved.get(name)?.clone())))
        .collect();
    let lease_files =
        crate::lease::set_secrets_as_env(&lease_values, &lease_inputs, &mut lease_env)?;
    for (name, lease) in &rule_leases {
        if let Some(missing) = lease.check_prerequisites() {
            return Err(FnoxError::Config(format!(
                "Proxy rule's lease '{name}' can't be minted: {missing}"
            )));
        }
    }

    // The ledger keeps a minted lease's credentials, encrypted, so it can
    // still be revoked if this session can't revoke it
    let encryption = if rule_leases.is_empty() {
        None
    } else {
        match crate::lease::find_encryption_provider(config, &profile).await {
            crate::lease::EncryptionProviderResult::Available(name, provider) => {
                Some((name, std::sync::Arc::from(provider)))
            }
            crate::lease::EncryptionProviderResult::Unavailable(name, error) => {
                tracing::debug!("encryption provider '{name}' is unavailable: {error}");
                None
            }
            crate::lease::EncryptionProviderResult::NotConfigured => None,
        }
    };
    // The parent credentials fnox resolved, and the ones a lease backend
    // reads from fnox's own environment instead
    let hidden: Vec<String> = lease_values
        .values()
        .flatten()
        .cloned()
        .chain(rule_leases.values().flat_map(|lease| {
            lease
                .consumed_env_vars()
                .iter()
                .filter_map(|key| crate::env::var(key).ok())
        }))
        .collect();
    let session = std::sync::Arc::new(session);
    let audit_log = fnox_core::audit::is_enabled(config).then(|| {
        let path = fnox_core::audit::log_path(config);
        std::sync::Arc::new(fnox_core::audit::AuditWriter::spawn(path))
    });
    let mut plans = Vec::new();
    for scope in scopes {
        let setup = crate::proxy::LeaseSetup {
            ledger: Some(crate::lease::project_dir_from_config(
                config,
                &inputs.config_path,
            )),
            encryption: encryption.clone(),
            hidden: hidden.clone(),
        };
        let plan = ProxyPlan::with_leases(scope, &values, &leases, setup)?;
        plan.set_session(session.clone());
        if let Some(writer) = &audit_log {
            plan.set_audit_log(writer.clone(), profile.clone());
        }
        plans.push(plan);
    }
    // Resolving later (a pending secret, or an MCP tool) must not prompt:
    // the child owns the terminal now
    crate::env::set_non_interactive(true);
    let pending: std::collections::BTreeSet<_> =
        plans.iter().flat_map(|plan| plan.pending()).collect();
    for secret in pending {
        tracing::warn!(
            "fnox proxy: '{secret}' is not set; requests that need it are refused until it is (for example, run `fnox set {secret}`)"
        );
    }
    // Do not inherit secrets already loaded by shell integration. Proxy
    // rules add back placeholders for the explicitly brokered values.
    let mut scrub: Vec<String> = all_secrets.keys().cloned().collect();
    // No placeholder overwrites an inherited credential for a dormant rule.
    for rule in proxy_config.rules.iter().filter(|rule| rule.dormant) {
        scrub.extend(rule.secret.iter().chain(&rule.env).cloned());
    }
    scrub.extend(
        AMBIENT_CREDENTIAL_ENV_VARS
            .iter()
            .map(|key| key.to_string()),
    );
    if let Some(ignored) = &inputs.ignored {
        scrub.extend(ignored.get_secrets(&profile)?.into_keys());
    }
    for config in std::iter::once(config).chain(&inputs.ignored) {
        for provider in config.get_providers(&profile)?.values() {
            scrub.extend(
                provider
                    .env_dependencies()
                    .iter()
                    .map(|key| key.to_string()),
            );
        }
    }
    // A lease's parent credential may come from fnox's own environment
    for lease in rule_leases.values() {
        scrub.extend(lease.consumed_env_vars().iter().map(|key| key.to_string()));
    }
    Ok(Prepared {
        plans,
        session,
        profile,
        scrub,
        guards: LeaseGuards {
            _files: lease_files,
            _env: lease_env,
        },
    })
}

/// Points `command` at the proxy: the placeholders, the proxy URL and its CA.
pub(crate) fn set_proxy_env(
    command: &mut tokio::process::Command,
    placeholders: &IndexMap<String, String>,
    proxy_url: &str,
    ca_path: &str,
) {
    command.env("FNOX_DAEMON", "off");
    command.env("FNOX_NON_INTERACTIVE", "1");
    command.envs(placeholders);
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env(key, proxy_url);
    }
    command.env("NO_PROXY", "localhost,127.0.0.1,::1");
    command.env("no_proxy", "localhost,127.0.0.1,::1");
    command.env("NODE_USE_ENV_PROXY", "1");
    for key in [
        "SSL_CERT_FILE",
        "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "GIT_SSL_CAINFO",
        "CARGO_HTTP_CAINFO",
        "DENO_CERT",
    ] {
        command.env(key, ca_path);
    }
}

impl ProxyRunCommand {
    fn sandbox_enabled(&self, proxy: &ProxyConfig) -> bool {
        self.sandbox || self.sandbox_backend.is_some() || (proxy.sandbox && !self.no_sandbox)
    }

    async fn run(&self, inputs: Inputs<'_>) -> Result<()> {
        if self.command.is_empty() {
            return Err(FnoxError::CommandNotSpecified);
        }
        let Inputs { cli, config, .. } = &inputs;
        let proxy_config = &config
            .proxy
            .as_ref()
            .ok_or_else(|| FnoxError::Config("No [proxy] configuration found".to_string()))?
            .for_directory(&crate::env::current_dir()?)?;
        crate::proxy::validate_config(proxy_config)?;
        let mut config_check = None;
        // Checked before any secret is resolved, so a machine that cannot
        // sandbox fails without having fetched anything.
        let sandbox = if self.sandbox_enabled(proxy_config) {
            let backend = self
                .sandbox_backend
                .or(proxy_config.sandbox_backend)
                .unwrap_or_default();
            let source = inputs.config_source();
            let own = ConfigSource::from(*cli);
            let mut configs = vec![(&source, config)];
            configs.extend(inputs.ignored.as_ref().map(|ignored| (&own, ignored)));
            let policy = SandboxPolicy::from_environment(&configs, proxy_config, backend)?;
            if self.reload {
                let check = reload::sandbox_check(source, policy.clone(), proxy_config, backend);
                check(config)?;
                config_check = Some(check);
            }
            Some(Sandbox::prepare(policy, backend)?)
        } else {
            None
        };
        // Before any secret is resolved into this process's memory.
        crate::proxy::deny_inspection();
        let Prepared {
            mut plans,
            session,
            profile,
            scrub,
            guards: _guards,
        } = prepare(&inputs, proxy_config, [proxy_config]).await?;
        let plan = plans.remove(0);
        if self.reload {
            if let Some(check) = config_check {
                session.set_config_check(check);
            }
            plan.set_reload(
                std::sync::Arc::new(reload::ConfigReload::new(&inputs, session.clone())),
                std::sync::Arc::new(config.clone()),
            );
        }
        plan.set_mcp_service(mcp_service(
            session,
            config.mcp.clone().unwrap_or_default(),
            plan.handle(),
        ));
        let child_env = plan.child_env.clone();
        let listener = sandbox
            .as_ref()
            .map_or(ProxyListener::Loopback, Sandbox::listener);
        let running = RunningProxy::start(plan, listener).await?;
        let endpoint = running.endpoint();
        // Launch can create host placeholders. Subscribe before that work
        // so even a signal during setup is observed by the supervisor.
        let signals = sandbox
            .as_ref()
            .map(|_| SandboxSignals::new())
            .transpose()?;
        let mut mount_points = Vec::new();
        let mut protections = Protections::default();
        let mut sandbox_env = Vec::new();
        let (program, args, proxy_url, ca_path) = match &sandbox {
            Some(sandbox) => {
                let launch = sandbox.launch(&endpoint, &self.command)?;
                mount_points = launch.mount_points;
                protections = launch.protections;
                sandbox_env = launch.env;
                (
                    launch.program,
                    launch.args,
                    launch.proxy_url,
                    launch.ca_path.to_string_lossy().to_string(),
                )
            }
            None => {
                tracing::warn!(
                    "fnox proxy is not sandboxing the command; same-user code may bypass the proxy (see --sandbox)"
                );
                if self.reload {
                    tracing::warn!(
                        "with --reload and no sandbox, the command can edit the fnox config to change where credentials are sent"
                    );
                }
                (
                    self.command[0].clone().into(),
                    self.command[1..].iter().map(Into::into).collect(),
                    running
                        .proxy_url()
                        .expect("a loopback proxy has a proxy URL"),
                    running.ca_path().to_string_lossy().to_string(),
                )
            }
        };

        let mut command = tokio::process::Command::new(program);
        command
            .args(args)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for key in &scrub {
            command.env_remove(key);
        }
        if sandbox.is_some() {
            for key in crate::sandbox::UNSET_ENV {
                command.env_remove(key);
            }
        }
        command.envs(sandbox_env);
        // `fnox mcp` in the child relays to the tools this process serves
        command.env(crate::proxy::MCP_RELAY_ENV, "1");
        command.env(crate::proxy::MCP_RELAY_PROFILE_ENV, profile.join(","));
        command.env(
            crate::proxy::MCP_RELAY_WALK_UP_ENV,
            if cli.walk_up { "1" } else { "0" },
        );
        set_proxy_env(&mut command, &child_env, &proxy_url, &ca_path);

        if let Some(sandbox) = &sandbox {
            sandbox.confine(&mut command, &endpoint)?;
        }

        let outcome = if let Some(signals) = signals {
            run_until_interrupted(command, signals, protections).await
        } else {
            run_forwarding_signals(command).await
        };
        let cleanup = match &sandbox {
            Some(sandbox) => sandbox.stop_remaining(),
            None => Ok(()),
        };
        drop(mount_points);
        running.shutdown().await;
        // `process::exit` below skips destructors, so this removes the
        // sandbox's socket directory.
        drop(sandbox);
        // Processes the sandbox could not stop are a failure, whatever the
        // command's own status.
        cleanup?;
        let status = match outcome {
            Ok(Outcome::Interrupted(signal)) => std::process::exit(128 + signal),
            Ok(Outcome::Exited(status)) => Ok(status),
            Err(error) => Err(error),
        };
        let status = status.map_err(|source| FnoxError::CommandExecutionFailed {
            command: self.command.join(" "),
            source,
        })?;

        if !status.success() {
            #[cfg(unix)]
            {
                use std::os::unix::process::ExitStatusExt;
                if let Some(signal) = status.signal() {
                    std::process::exit(128 + signal);
                }
            }
            std::process::exit(status.code().unwrap_or(1));
        }
        Ok(())
    }
}

/// Runs `command` without letting a signal end fnox first, so fnox can still
/// stop the proxy and revoke its leases when the command exits. `SIGTERM` and
/// `SIGHUP` are passed on. So is `SIGINT`, unless fnox is in its terminal's
/// foreground process group: Ctrl-C at the terminal has then reached the
/// command too, and passing it on would deliver it twice. A `kill -INT` sent
/// to fnox alone there can't be told apart from Ctrl-C, so it isn't passed
/// on; `SIGTERM` stops the command instead.
async fn run_forwarding_signals(mut command: tokio::process::Command) -> std::io::Result<Outcome> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        // Registered before the spawn, so no signal arrives unobserved.
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut terminate = signal(SignalKind::terminate())?;
        let mut hangup = signal(SignalKind::hangup())?;
        let mut child = command.spawn()?;
        loop {
            let number = tokio::select! {
                status = child.wait() => return status.map(Outcome::Exited),
                _ = interrupt.recv() => {
                    if terminal_interrupts_us() {
                        continue;
                    }
                    libc::SIGINT
                }
                _ = terminate.recv() => libc::SIGTERM,
                _ = hangup.recv() => libc::SIGHUP,
            };
            if let Some(pid) = child.id() {
                // SAFETY: kill takes only integer arguments.
                unsafe { libc::kill(pid as libc::pid_t, number) };
            }
        }
    }
    #[cfg(not(unix))]
    {
        // Ctrl-C reaches the command through the shared console. fnox waits
        // for it to exit so it can still stop the proxy and revoke leases.
        crate::console::ignore_interrupts_while_child_runs();
        command.status().await.map(Outcome::Exited)
    }
}

/// Whether fnox runs in its controlling terminal's foreground process group,
/// which the command shares: then Ctrl-C at the terminal reaches both of
/// them, even with stdin redirected from a file. A `SIGINT` without that
/// terminal, such as from a supervisor, reaches only fnox.
#[cfg(unix)]
fn terminal_interrupts_us() -> bool {
    let Ok(tty) = std::fs::File::open("/dev/tty") else {
        return false;
    };
    use std::os::fd::AsRawFd;
    // SAFETY: both take and return only integers, and `tty` stays open.
    unsafe {
        let foreground = libc::tcgetpgrp(tty.as_raw_fd());
        foreground != -1 && foreground == libc::getpgrp()
    }
}

/// How a command ended.
enum Outcome {
    Exited(std::process::ExitStatus),
    /// fnox was interrupted by this signal and stopped the command.
    Interrupted(i32),
}

/// How long fnox waits for a sandboxed command to exit after killing it.
const INTERRUPT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

struct SandboxSignals {
    #[cfg(unix)]
    subscriptions: [tokio::signal::unix::Signal; 3],
}

impl SandboxSignals {
    fn new() -> std::io::Result<Self> {
        #[cfg(unix)]
        use tokio::signal::unix::{SignalKind, signal};

        Ok(Self {
            #[cfg(unix)]
            subscriptions: [
                signal(SignalKind::interrupt())?,
                signal(SignalKind::terminate())?,
                signal(SignalKind::hangup())?,
            ],
        })
    }
}

/// Runs `command`, and if fnox is interrupted first, stops it so the caller
/// can remove the sandbox's placeholder files. The sandbox starts a session of
/// its own, so Ctrl-C reaches fnox and not the command.
async fn run_until_interrupted(
    mut command: tokio::process::Command,
    signals: SandboxSignals,
    protections: Protections,
) -> std::io::Result<Outcome> {
    #[cfg(unix)]
    {
        let [mut interrupt, mut terminate, mut hangup] = signals.subscriptions;
        let mut child = command.spawn()?;
        // Stopped, along with its placeholder files, when this returns: the
        // command has ended by then.
        let mut watch = protections.watch(&child)?;
        let stopped = tokio::select! {
            status = child.wait() => return status.map(Outcome::Exited),
            _ = interrupt.recv() => Ok(Outcome::Interrupted(libc::SIGINT)),
            _ = terminate.recv() => Ok(Outcome::Interrupted(libc::SIGTERM)),
            _ = hangup.recv() => Ok(Outcome::Interrupted(libc::SIGHUP)),
            error = watch.failed() => Err(error),
        };
        // A command stuck in the kernel may not exit at once even when
        // killed, so fnox stops waiting for it after a while. The sandbox's
        // cleanup then reports it if it is still running.
        let _ = child.start_kill();
        let _ = tokio::time::timeout(INTERRUPT_TIMEOUT, child.wait()).await;
        stopped
    }
    #[cfg(not(unix))]
    {
        let _ = (signals, protections);
        // Ctrl-C reaches the command through the shared console. fnox waits
        // for it to exit so it can still stop the proxy and revoke leases.
        crate::console::ignore_interrupts_while_child_runs();
        command.status().await.map(Outcome::Exited)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requested_secrets_include_provider_dependencies() {
        let config: Config = toml_edit::de::from_str(
            r#"
[providers.doppler]
type = "doppler"

[providers.plain]
type = "plain"

[secrets]
DOPPLER_TOKEN = { provider = "plain", value = "provider-token" }
API_TOKEN = { provider = "doppler", value = "api-token" }

[proxy]
[[proxy.rules]]
secret = "API_TOKEN"
domain = "api.example.com"
"#,
        )
        .unwrap();
        let profile = vec!["default".to_string()];
        let all_secrets = config.get_secrets(&profile).unwrap();

        let (requested, _) = collect_requested_secrets(
            &config,
            &profile,
            config.proxy.as_ref().unwrap(),
            &all_secrets,
            &IndexMap::new(),
        )
        .unwrap();

        assert!(requested.contains_key("API_TOKEN"));
        assert!(requested.contains_key("DOPPLER_TOKEN"));
    }

    #[test]
    fn ambient_credential_scrub_covers_provider_chains() {
        for key in [
            "KSM_CONFIG",
            "FNOX_KEEPER_CONFIG",
            "KSM_TOKEN",
            "FNOX_KEEPER_TOKEN",
            "AWS_PROFILE",
            "AWS_REGION",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "VAULT_ADDR",
            "VAULT_AGENT_ADDR",
            "AZURE_CLIENT_ID",
            "AZURE_TENANT_ID",
            "AZURE_FEDERATED_TOKEN_FILE",
            "PROTON_PASS_PASSWORD",
            "PROTON_PASS_SESSION_DIR",
            "FNOX_PROTON_PASS_ENCRYPTION_KEY",
        ] {
            assert!(
                AMBIENT_CREDENTIAL_ENV_VARS.contains(&key),
                "{key} must be removed from proxy children"
            );
        }
    }
}
