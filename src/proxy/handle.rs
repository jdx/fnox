//! What `fnox mcp` running inside `fnox proxy run` may learn about the proxy:
//! each rule's placeholder and destination, never a real value, plus a way to
//! hand the proxy a value the user just entered.

use super::*;

/// The CONNECT host a `fnox mcp` relay asks for to reach the proxy's MCP
/// service. The `.invalid` top-level domain never resolves (RFC 2606).
pub const MCP_HOST: &str = "fnox-mcp.invalid";

/// Set to `1` by `fnox proxy run` in the child's environment, so `fnox mcp`
/// relays to the proxy
pub const MCP_RELAY_ENV: &str = "FNOX_PROXY_MCP";

/// The profiles the proxy serves, comma-separated, for the relay to check
pub const MCP_RELAY_PROFILE_ENV: &str = "FNOX_PROXY_MCP_PROFILE";

/// `1` when the proxy was started with `--walk-up`, for the relay to check
pub const MCP_RELAY_WALK_UP_ENV: &str = "FNOX_PROXY_MCP_WALK_UP";

/// A client connection handed to the MCP service
pub trait ClientStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> ClientStream for T {}

/// Serves one relay connection
pub type McpService = Arc<
    dyn Fn(Box<dyn ClientStream>) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

/// Holds the [`McpService`] in the policy, which derives `Debug`
#[derive(Clone)]
pub(super) struct McpSlot(pub(super) McpService);

impl std::fmt::Debug for McpSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("McpService")
    }
}

/// A rule as the MCP tools describe it
#[derive(Debug, Clone)]
pub struct RuleInfo {
    /// The secret the rule injects, or `None` for a lease rule
    pub secret: Option<String>,
    /// The lease the rule injects a credential of
    pub lease: Option<String>,
    /// The child's environment variable that holds the placeholder
    pub env: String,
    pub domain: String,
    pub placeholder: String,
    /// Whether `env` holds the placeholder in the command's environment. It
    /// doesn't for a rule added while the command runs.
    pub in_child_env: bool,
}

#[derive(Clone)]
pub struct ProxyHandle {
    pub(super) policy: Arc<ProxyPolicy>,
}

impl ProxyHandle {
    /// The rules in use now
    fn current(&self) -> Arc<ProxyPolicy> {
        match self.policy.live.get() {
            Some(live) => live.current(),
            None => self.policy.clone(),
        }
    }

    /// With `--reload`, use the config as it is on disk now
    pub async fn reload(&self) {
        self.policy.reloaded().await;
    }

    /// The secrets the MCP tools may name: `mcp.secrets` of the config in use,
    /// or `starting` if it wasn't reloaded
    pub fn mcp_secrets(&self, starting: &Option<Vec<String>>) -> Option<Vec<String>> {
        self.current()
            .mcp_secrets
            .clone()
            .unwrap_or_else(|| starting.clone())
    }

    /// The rules that inject `secret`
    pub fn rules_for(&self, secret: &str) -> Vec<RuleInfo> {
        self.current()
            .infos
            .iter()
            .filter(|rule| rule.secret.as_deref() == Some(secret))
            .cloned()
            .collect()
    }

    pub fn is_dormant(&self, secret: &str) -> bool {
        self.current()
            .dormant_rules
            .iter()
            .any(|rule| rule.secret == secret)
    }

    /// Whether `secret` has no value yet
    pub fn is_pending(&self, secret: &str) -> bool {
        self.policy.values.value(&Source::secret(secret)).is_none()
    }

    /// Whether the proxy could use `value` for `secret`: the checks a value
    /// gets at startup
    pub fn check_value(&self, secret: &str, value: &str) -> Result<()> {
        self.policy.values.validate(&Source::secret(secret), value)
    }

    /// Whether the config on disk can't be used, so an older one is
    pub fn config_rejected(&self) -> bool {
        self.policy
            .live
            .get()
            .is_some_and(|live| live.is_rejected())
    }

    /// With `--reload`, the config in use, and how often it was reloaded
    pub fn accepted_config(&self) -> (Option<Arc<crate::config::Config>>, u64) {
        self.policy.values.accepted_config()
    }

    /// Inject `value` for `secret` from now on, unless the config was reloaded
    /// since there were `reloads` of them: the value may then be an old one.
    /// Returns whether it is used. A value it replaces stays redacted from
    /// responses for the rest of the run.
    pub fn set_value(&self, secret: &str, value: String, reloads: u64) -> Result<bool> {
        self.policy
            .values
            .replace_since(&Source::secret(secret), value, reloads)
    }

    /// Stop injecting the value the proxy has for `secret`, and resolve it
    /// from the config again when a request next needs it. The old value
    /// stays redacted from responses.
    pub fn forget_value(&self, secret: &str) {
        self.policy.values.forget(&Source::secret(secret))
    }
}
