//! Validating `[proxy]` config and turning it into a running proxy's policy.

use super::*;
use crate::lease_backends::LeaseBackendConfig;

pub struct ProxyPlan {
    pub(super) policy: Arc<ProxyPolicy>,
    pub child_env: IndexMap<String, String>,
}

/// The rules of a config, checked and ready to use
pub(super) struct RuleSet {
    pub(super) rules: Vec<PreparedRule>,
    pub(super) infos: Vec<RuleInfo>,
    pub(super) child_env: IndexMap<String, String>,
    pub(super) redactions: Vec<RuleRedaction>,
    /// The variables rules inject from each lease
    pub(super) lease_credentials: IndexMap<String, Vec<String>>,
    pub(super) placeholders: HashMap<Source, String>,
}

/// Stops other processes of the same user, including the proxied command,
/// from reading this process's memory or environment through `/proc` or a
/// debugger. A child returns to the default when it execs a new program.
pub fn deny_inspection() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: PR_SET_DUMPABLE takes only integer arguments.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            tracing::warn!(
                "failed to protect proxy memory from inspection: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: PT_DENY_ATTACH ignores its pid, address, and data arguments.
        if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
            tracing::warn!(
                "failed to protect proxy memory from inspection: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

pub fn validate_config(config: &ProxyConfig) -> Result<()> {
    if config.rules.is_empty() {
        return Err(proxy_error("no rules are configured"));
    }
    validate_settings(config)
}

/// The checks of [`validate_config`] for a config that may have no rules
pub(super) fn validate_settings(config: &ProxyConfig) -> Result<()> {
    for rule in &config.rules {
        validate_rule(rule)?;
    }
    for domain in &config.allow_domains {
        if !is_valid_domain_pattern(domain) {
            return Err(proxy_error(format!(
                "allow_domains entry '{domain}' is not a valid domain"
            )));
        }
    }
    for entry in &config.allow_private {
        parse_allowed(entry)?;
    }
    if config.sandbox_allow_loopback_ports.contains(&0) {
        return Err(proxy_error(
            "sandbox_allow_loopback_ports cannot include port 0",
        ));
    }
    if config.max_body_bytes == Some(0) {
        return Err(proxy_error("max_body_bytes must be greater than zero"));
    }
    for machine in config.rules.iter().flat_map(|rule| &rule.machines) {
        check_machine_name(machine)?;
    }
    Ok(())
}

/// Checks a machine's name, which ends up in log lines and messages
pub(super) fn check_machine_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte));
    if valid {
        return Ok(());
    }
    Err(proxy_error(format!(
        "machine name '{}' is not valid; use up to 64 letters, digits, '-', '_' and '.'",
        name.escape_default()
    )))
}

impl ProxyPlan {
    /// Resolve pending secrets from `session` when a request needs them
    pub fn set_session(&self, session: Arc<crate::secret_session::SecretSession>) {
        self.policy.values.set_session(session);
    }

    /// Append request records to the `[audit]` log with `writer` instead of
    /// printing them on stderr
    pub fn set_audit_log(&self, writer: Arc<fnox_core::audit::AuditWriter>, profile: Vec<String>) {
        let sink = super::policy::AuditSink { writer, profile };
        let _ = self.policy.audit_log.set(sink);
    }

    /// Rule secrets that have no value yet
    pub fn pending(&self) -> Vec<String> {
        self.policy.values.pending()
    }

    /// Serve MCP to `fnox mcp` relays in the child with `service`
    pub fn set_mcp_service(&self, service: McpService) {
        let _ = self.policy.mcp.set(McpSlot(service));
    }

    /// Accept the link from `fnox proxy-remote`, which runs the command on
    /// another machine
    pub fn set_remote_session(&self, session: Arc<RemoteSession>) {
        let _ = self.policy.remote.set(session);
    }

    /// What the MCP tools may know about this proxy's rules and values
    pub fn handle(&self) -> ProxyHandle {
        ProxyHandle {
            policy: self.policy.clone(),
        }
    }

    /// Ask `source` before each request whether the config changed, and use
    /// the rules it has then
    pub fn set_reload(&self, source: Arc<dyn ReloadSource>, starting: Arc<crate::config::Config>) {
        // Until an edit is accepted, pending secrets come from this config and
        // not from one on disk that was rejected
        self.policy.values.accept(starting);
        let live = Live::new(self.policy.clone(), source, self.child_env.clone());
        let _ = self.policy.live.set(Arc::new(live));
    }

    /// A plan for rules that name only secrets
    pub fn new(config: &ProxyConfig, values: &IndexMap<String, String>) -> Result<Self> {
        Self::with_leases(config, values, &IndexMap::new(), LeaseSetup::default())
    }

    /// `values` holds the rule secrets that resolved; `leases` is the
    /// profile's lease backends, which lease rules name
    pub fn with_leases(
        config: &ProxyConfig,
        values: &IndexMap<String, String>,
        leases: &IndexMap<String, LeaseBackendConfig>,
        setup: LeaseSetup,
    ) -> Result<Self> {
        validate_config(config)?;
        let RuleSet {
            rules,
            infos,
            child_env,
            redactions,
            lease_credentials,
            placeholders: _,
        } = prepare_rules(config, values, leases, &HashMap::new())?;
        let known = values
            .iter()
            .map(|(secret, value)| (Source::secret(secret), value.clone()))
            .filter(|(source, _)| rules.iter().any(|rule| rule.source == *source))
            .collect();
        let leases = ProxyLeases::new(leases, &lease_credentials, setup)?;
        let (destinations, client) = upstream_client(config)?;

        Ok(Self {
            policy: Arc::new(ProxyPolicy {
                egress: config.egress,
                audit: config.audit,
                audit_log: std::sync::OnceLock::new(),
                max_body_bytes: config.max_body_bytes,
                rules,
                infos,
                dormant_rules: dormant_rules(config),
                allow_domains: lowercase(&config.allow_domains),
                destinations,
                token: data_encoding::HEXLOWER.encode(&rand::random::<[u8; 16]>()),
                values: Arc::new(SecretValues::new(redactions, known)),
                leases: Arc::new(leases),
                mcp: std::sync::OnceLock::new(),
                mcp_secrets: None,
                remote: std::sync::OnceLock::new(),
                live: std::sync::OnceLock::new(),
                client,
            }),
            child_env,
        })
    }
}

/// Checks the rules of `config` and prepares them. `values` holds the rule
/// secrets that have a value. `issued` holds the placeholders the command may
/// already have, which their secrets keep unless a rule sets another one.
pub(super) fn prepare_rules(
    config: &ProxyConfig,
    values: &IndexMap<String, String>,
    leases: &IndexMap<String, LeaseBackendConfig>,
    issued: &HashMap<Source, String>,
) -> Result<RuleSet> {
    let mut placeholders = HashMap::<Source, String>::new();
    let mut env_values = IndexMap::new();
    let mut prepared = Vec::new();
    let mut seen_placeholders = HashSet::new();
    let mut rule_infos = Vec::new();
    let mut lease_credentials = IndexMap::<String, Vec<String>>::new();

    for rule in &config.rules {
        if rule.dormant {
            continue;
        }
        let (source, default_env) = match (&rule.secret, &rule.lease) {
            (Some(secret), _) => (Source::secret(secret), secret.clone()),
            (None, Some(lease)) => {
                let lease_config = leases.get(lease).ok_or_else(|| {
                    proxy_error(format!("rule references unknown lease '{lease}'"))
                })?;
                let credential = lease_credential(rule, lease, lease_config)?;
                let credentials = lease_credentials.entry(lease.clone()).or_default();
                if !credentials.contains(&credential) {
                    credentials.push(credential.clone());
                }
                let source = Source::Lease {
                    lease: lease.clone(),
                    credential: credential.clone(),
                };
                (source, credential)
            }
            (None, None) => unreachable!("validate_rule requires a secret or a lease"),
        };
        // A secret without a value is pending: see `values.rs`. A lease
        // has no value until a request needs it: see `leases.rs`.
        let value = match &source {
            Source::Secret(secret) => values.get(secret),
            Source::Lease { .. } => None,
        };
        if value.is_some_and(|value| value.is_empty()) {
            return Err(proxy_error(format!("{source} resolved to an empty value")));
        }
        let placeholder = match placeholders.get(&source) {
            Some(existing) => {
                if let Some(configured) = &rule.placeholder
                    && configured != existing
                {
                    return Err(proxy_error(format!(
                        "rules for '{}' use different placeholders",
                        source.name()
                    )));
                }
                existing.clone()
            }
            None => {
                let placeholder = rule
                    .placeholder
                    .clone()
                    .or_else(|| issued.get(&source).cloned())
                    .unwrap_or_else(|| {
                        generated_placeholder(&match &source {
                            Source::Secret(secret) => secret.clone(),
                            Source::Lease { lease, credential } => {
                                format!("lease:{lease}:{credential}")
                            }
                        })
                    });
                if value.is_some_and(|value| *value == placeholder) {
                    return Err(proxy_error(format!(
                        "placeholder for '{}' must differ from the real value",
                        source.name()
                    )));
                }
                if !seen_placeholders.insert(placeholder.clone()) {
                    return Err(proxy_error("placeholders must be unique across secrets"));
                }
                placeholders.insert(source.clone(), placeholder.clone());
                placeholder
            }
        };

        // The placeholder can also come from another rule or an earlier config.
        validate_placeholder(rule, &placeholder)?;

        let env_name = rule.env.as_deref().unwrap_or(&default_env);
        check_env_name(rule, env_name)?;
        if !config.without_command
            && let Some(existing) = env_values.get(env_name)
            && existing != &placeholder
        {
            return Err(proxy_error(format!(
                "environment variable '{env_name}' maps to multiple secrets"
            )));
        }
        env_values.insert(env_name.to_string(), placeholder.clone());
        rule_infos.push(RuleInfo {
            secret: rule.secret.clone(),
            lease: rule.lease.clone(),
            env: env_name.to_string(),
            domain: rule.domain.to_ascii_lowercase(),
            placeholder: placeholder.clone(),
            in_child_env: true,
        });

        prepared.push(PreparedRule {
            source,
            domain: rule.domain.to_ascii_lowercase(),
            target: Target::for_rule(rule),
            methods: rule
                .methods
                .iter()
                .map(|method| method.to_ascii_uppercase())
                .collect(),
            paths: compile_paths(&rule.paths)?,
            allow_encoded_slashes: rule.allow_encoded_slashes,
            graphql: GraphqlLimit::for_rule(rule)?,
            json: JsonField::for_rule(rule)?,
            placeholder,
        });
    }

    let placeholder_values: Vec<_> = placeholders.values().collect();
    for (index, placeholder) in placeholder_values.iter().enumerate() {
        for other in placeholder_values.iter().skip(index + 1) {
            if placeholder.contains(other.as_str()) || other.contains(placeholder.as_str()) {
                return Err(proxy_error(
                    "one secret placeholder cannot contain another placeholder",
                ));
            }
        }
        if values
            .values()
            .any(|value| value.contains(placeholder.as_str()))
        {
            return Err(proxy_error(
                "a real secret value cannot contain a configured placeholder",
            ));
        }
    }

    let redactions = prepared
        .iter()
        .map(|rule| RuleRedaction {
            source: rule.source.clone(),
            placeholder: rule.placeholder.clone(),
            lenient: matches!(rule.target, Target::Query(_)),
            json: rule.json.is_some(),
            header: matches!(rule.target, Target::Header(_)),
        })
        .collect();
    Ok(RuleSet {
        rules: prepared,
        infos: rule_infos,
        child_env: env_values,
        redactions,
        lease_credentials,
        placeholders,
    })
}

/// The destinations `config` allows, and a client that connects only to those
pub(super) fn upstream_client(
    config: &ProxyConfig,
) -> Result<(Arc<DestinationPolicy>, reqwest::Client)> {
    let destinations = Arc::new(DestinationPolicy {
        allowed: config
            .allow_private
            .iter()
            .map(|entry| parse_allowed(entry))
            .collect::<Result<_>>()?,
    });
    let client = reqwest::Client::builder()
        .http1_only()
        .no_proxy()
        .dns_resolver(Arc::new(DestinationResolver(destinations.clone())))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| proxy_error(format!("failed to build upstream client: {error}")))?;
    Ok((destinations, client))
}

pub(super) fn dormant_rules(config: &ProxyConfig) -> Vec<DormantRule> {
    config
        .rules
        .iter()
        .filter(|rule| rule.dormant)
        .map(|rule| DormantRule {
            secret: rule.name().to_string(),
            domain: rule.domain.to_ascii_lowercase(),
        })
        .collect()
}

pub(super) fn lowercase(domains: &[String]) -> Vec<String> {
    domains
        .iter()
        .map(|domain| domain.to_ascii_lowercase())
        .collect()
}

pub(super) fn is_valid_domain_pattern(domain: &str) -> bool {
    if domain.trim().is_empty()
        || domain.contains('/')
        || domain.contains(':')
        || domain.ends_with('.')
        || domain.chars().any(char::is_whitespace)
    {
        return false;
    }
    // `*` is only valid as a leading `*.` label, and the rest must still name a
    // registrable-looking domain so that `*.com` cannot be written by accident.
    let host = domain.strip_prefix("*.").unwrap_or(domain);
    let wildcard = host.len() != domain.len();
    !(host.contains('*')
        || host.starts_with('.')
        || host.contains("..")
        || (wildcard && !host.contains('.')))
}

/// A placeholder in these would turn the child's `fnox mcp` relay off
fn check_env_name(rule: &ProxyRule, env_name: &str) -> Result<()> {
    if [MCP_RELAY_ENV, MCP_RELAY_PROFILE_ENV, MCP_RELAY_WALK_UP_ENV].contains(&env_name) {
        return Err(proxy_error(format!(
            "rule for '{}' can't use the environment variable '{env_name}', which fnox reserves",
            rule.name()
        )));
    }
    Ok(())
}

fn validate_placeholder(rule: &ProxyRule, placeholder: &str) -> Result<()> {
    if placeholder.is_empty() {
        return Err(proxy_error(format!(
            "placeholder for '{}' cannot be empty",
            rule.name()
        )));
    }
    // It takes the value's place in a JSON response as it is
    if rule.json_pointer.is_some()
        && placeholder.contains(|c: char| matches!(c, '"' | '\\') || c.is_control())
    {
        return Err(proxy_error(format!(
            "placeholder for '{}' cannot have a quote, backslash, or control character, because a rule with json_pointer uses it",
            rule.name()
        )));
    }

    Ok(())
}

pub(super) fn validate_rule(rule: &ProxyRule) -> Result<()> {
    if let Some(placeholder) = &rule.placeholder {
        validate_placeholder(rule, placeholder)?;
    }
    if rule.optional
        && let Some(secret) = &rule.secret
    {
        fnox_core::config::validate_secret_name(secret)?;
    }
    if rule.optional && rule.lease.is_some() {
        return Err(proxy_error("optional is only supported for secret rules"));
    }
    match (&rule.secret, &rule.lease) {
        (Some(_), Some(_)) => {
            return Err(proxy_error(format!(
                "rule for '{}' sets both secret and lease; choose one",
                rule.name()
            )));
        }
        (None, None) => {
            return Err(proxy_error(format!(
                "rule for domain '{}' needs a secret or a lease",
                rule.domain
            )));
        }
        (Some(secret), None) if secret.trim().is_empty() => {
            return Err(proxy_error("rule secret cannot be empty"));
        }
        (None, Some(lease)) if lease.trim().is_empty() => {
            return Err(proxy_error("rule lease cannot be empty"));
        }
        (Some(secret), None) if rule.credential.is_some() => {
            return Err(proxy_error(format!(
                "rule for '{secret}' sets credential, which only a lease rule can use"
            )));
        }
        (None, Some(lease))
            if rule
                .credential
                .as_deref()
                .is_some_and(|c| c.trim().is_empty()) =>
        {
            return Err(proxy_error(format!(
                "rule for lease '{lease}' has an empty credential"
            )));
        }
        _ => {}
    }
    // A lease rule's default variable depends on its lease: see `with_leases`
    if let Some(env_name) = rule
        .env
        .as_deref()
        .or(rule.secret.as_deref())
        .or(rule.credential.as_deref())
    {
        check_env_name(rule, env_name)?;
    }
    if !is_valid_domain_pattern(&rule.domain) {
        return Err(proxy_error(format!(
            "rule for '{}' has an invalid domain '{}'",
            rule.name(),
            rule.domain
        )));
    }
    if rule.header.is_some() && rule.query.is_some() {
        return Err(proxy_error(format!(
            "rule for '{}' sets both header and query; choose one",
            rule.name()
        )));
    }
    if rule.json_pointer.is_some() && (rule.header.is_some() || rule.query.is_some()) {
        return Err(proxy_error(format!(
            "rule for '{}' sets json_pointer and a header or query; choose one",
            rule.name()
        )));
    }
    if let Some(header) = &rule.header
        && (header.trim().is_empty()
            || !header
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
    {
        return Err(proxy_error(format!(
            "rule for '{}' has an invalid header name",
            rule.name()
        )));
    }
    if let Some(query) = &rule.query
        && query.is_empty()
    {
        return Err(proxy_error(format!(
            "rule for '{}' has an empty query parameter name",
            rule.name()
        )));
    }
    for method in &rule.methods {
        Method::from_bytes(method.as_bytes()).map_err(|_| {
            proxy_error(format!(
                "rule for '{}' has an invalid HTTP method '{method}'",
                rule.name()
            ))
        })?;
    }
    compile_paths(&rule.paths)?;
    GraphqlLimit::for_rule(rule)?;
    JsonField::for_rule(rule)?;
    Ok(())
}

pub(super) fn compile_paths(paths: &[String]) -> Result<Option<GlobSet>> {
    if paths.is_empty() {
        return Ok(None);
    }
    let mut builder = GlobSetBuilder::new();
    for path in paths {
        if !path.starts_with('/') {
            return Err(proxy_error(format!(
                "path pattern '{path}' must start with '/'"
            )));
        }
        builder.add(
            GlobBuilder::new(path)
                .literal_separator(true)
                .build()
                .map_err(|error| proxy_error(format!("invalid path pattern '{path}': {error}")))?,
        );
    }
    Ok(Some(builder.build().map_err(|error| {
        proxy_error(format!("invalid path patterns: {error}"))
    })?))
}

pub(super) fn generated_placeholder(name: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(name.as_bytes());
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(
        &std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_le_bytes(),
    );
    format!("fnox_proxy_{}", &hasher.finalize().to_hex()[..24])
}
