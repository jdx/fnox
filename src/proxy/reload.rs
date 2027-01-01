//! Replacing a running proxy's rules when its config changes (`--reload`).
//!
//! The proxy asks a [`ReloadSource`] before each request whether the config
//! changed, so an edit applies to the next request without a file watcher. A
//! new [`ProxyPolicy`] then takes the old one's place. It shares the values,
//! leases, password and log, so placeholders keep working, and values that
//! are no longer injected stay redacted. Requests already forwarded finish.

use super::plan::{RuleSet, lowercase, prepare_rules, upstream_client, validate_settings};
use super::*;
use crate::config::Config;
use crate::lease_backends::LeaseBackendConfig;
use std::time::Duration;

/// How long a request waits for a config to be read before it is decided by
/// the rules in use
const RELOAD_TIMEOUT: Duration = Duration::from_secs(15);

/// A config that was read again
pub struct Reloaded {
    pub config: Arc<Config>,
    pub leases: IndexMap<String, LeaseBackendConfig>,
    /// Secrets whose current value may not be what the config now describes.
    /// They are resolved again when a request needs them.
    pub changed: HashSet<String>,
}

/// Where a proxy's rules come from while it runs
pub trait ReloadSource: Send + Sync {
    /// If the config changed since the last call, pass it to `apply`. Returns
    /// whether it was applied. An error leaves the rules as they are, and is
    /// returned once for each change. May block.
    fn reload(&self, apply: &mut dyn FnMut(Reloaded) -> Result<()>) -> Result<bool>;

    /// Whether the config was unusable when it was last read, so the one in
    /// use is older. Must not block.
    fn is_rejected(&self) -> bool;
}

/// The policy a proxy uses now, and where it gets the next one
pub(super) struct Live {
    current: std::sync::RwLock<Arc<ProxyPolicy>>,
    source: Arc<dyn ReloadSource>,
    /// Held while the source is asked, so requests wait for a reload that
    /// another one started instead of using the rules it replaces
    asking: Arc<tokio::sync::Mutex<()>>,
    /// The placeholders in the command's environment, by variable
    child_env: IndexMap<String, String>,
    /// Every placeholder handed out, so a secret whose rule is removed and
    /// added back keeps the one the command has
    issued: std::sync::Mutex<HashMap<Source, String>>,
}

impl std::fmt::Debug for Live {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `current` leads back here
        f.debug_struct("Live").finish_non_exhaustive()
    }
}

impl Live {
    pub(super) fn new(
        policy: Arc<ProxyPolicy>,
        source: Arc<dyn ReloadSource>,
        child_env: IndexMap<String, String>,
    ) -> Self {
        let issued = policy
            .rules
            .iter()
            .map(|rule| (rule.source.clone(), rule.placeholder.clone()))
            .collect();
        Self {
            current: std::sync::RwLock::new(policy),
            source,
            asking: Arc::default(),
            child_env,
            issued: std::sync::Mutex::new(issued),
        }
    }

    pub(super) fn is_rejected(&self) -> bool {
        self.source.is_rejected()
    }

    pub(super) fn current(&self) -> Arc<ProxyPolicy> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Use the config as it is now, if it changed and is usable
    async fn refresh(self: &Arc<Self>) {
        let reload = async {
            let asking = self.asking.clone().lock_owned().await;
            let live = self.clone();
            // The blocking task can't be stopped, so it keeps the lock
            tokio::task::spawn_blocking(move || {
                let _asking = asking;
                live.source.reload(&mut |reloaded| live.apply(reloaded))
            })
            .await
        };
        match tokio::time::timeout(RELOAD_TIMEOUT, reload).await {
            Ok(Ok(Ok(true))) => tracing::info!(
                target: "fnox::proxy",
                "the config changed; using its rules from now on"
            ),
            Ok(Ok(Ok(false))) => {}
            Ok(Ok(Err(error))) => tracing::warn!(
                "fnox proxy: the config changed but can't be used, so the previous rules stay in effect: {error}"
            ),
            Ok(Err(error)) => tracing::warn!("fnox proxy: config reload failed: {error}"),
            Err(_) => tracing::warn!(
                "fnox proxy: reading the config took longer than {}s, so the previous rules stay in effect for now",
                RELOAD_TIMEOUT.as_secs()
            ),
        }
    }

    fn apply(&self, reloaded: Reloaded) -> Result<()> {
        let Reloaded {
            config,
            leases,
            changed,
        } = reloaded;
        // Removing the last rule, or the whole table, withdraws every
        // credential: refusing that would keep them in use
        let proxy = config.proxy.clone().unwrap_or_default();
        validate_settings(&proxy)?;
        let old = self.current();
        let mut kept = old.values.secrets();
        kept.retain(|secret, _| !changed.contains(secret));
        let mut issued = self.issued.lock().unwrap_or_else(|e| e.into_inner());
        let RuleSet {
            rules,
            mut infos,
            child_env: _,
            redactions,
            lease_credentials,
            placeholders,
        } = prepare_rules(&proxy, &kept, &leases, &issued)?;
        old.leases.check_reload(&leases, &lease_credentials)?;
        for info in &mut infos {
            info.in_child_env = self.child_env.get(&info.env) == Some(&info.placeholder);
        }
        let (destinations, client) = upstream_client(&proxy)?;
        let policy = Arc::new(ProxyPolicy {
            egress: proxy.egress,
            audit: proxy.audit,
            audit_log: old.audit_log.clone(),
            max_body_bytes: proxy.max_body_bytes,
            rules,
            infos,
            dormant_domains: super::plan::dormant_domains(&proxy),
            allow_domains: lowercase(&proxy.allow_domains),
            destinations,
            token: old.token.clone(),
            values: old.values.clone(),
            leases: old.leases.clone(),
            mcp: old.mcp.clone(),
            mcp_secrets: Some(config.mcp.as_ref().and_then(|mcp| mcp.secrets.clone())),
            remote: old.remote.clone(),
            live: old.live.clone(),
            client,
        });
        issued.extend(placeholders);
        // Held over both changes: see `while_current`
        let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
        policy.values.reload(redactions, &changed, config);
        *current = policy;
        Ok(())
    }
}

impl ProxyPolicy {
    /// The policy to use for a request that arrives now, after reading a
    /// changed config. `None` without `--reload`: it is always this one.
    pub(super) async fn reloaded(&self) -> Option<Arc<ProxyPolicy>> {
        let live = self.live.get()?;
        live.refresh().await;
        Some(live.current())
    }

    /// Runs `decide`, unless another policy has replaced this one. A reload
    /// can't replace it meanwhile, so a value that belongs to new rules is
    /// never injected by the old ones.
    pub(super) fn while_current<T>(&self, decide: impl FnOnce() -> T) -> Option<T> {
        let Some(live) = self.live.get() else {
            return Some(decide());
        };
        let current = live.current.read().unwrap_or_else(|e| e.into_inner());
        std::ptr::eq(Arc::as_ptr(&current), self).then(decide)
    }
}
