//! The real values rules inject: secrets, and credentials of leases the
//! proxy mints (see `leases.rs`). A secret that isn't set when the proxy
//! starts is pending: its placeholder is handed out, requests that need it are
//! refused, and the proxy resolves it again when a request needs it, so a
//! value set during the run starts working without a restart.

use super::*;
use std::time::{Duration, Instant};

use crate::config::Config;
use crate::secret_session::SecretSession;

/// How often a pending secret may be resolved again
const PENDING_RETRY: Duration = Duration::from_secs(3);

/// How long a request waits for a pending secret to resolve before it is
/// refused as not set
const PENDING_LOAD_TIMEOUT: Duration = Duration::from_secs(15);

/// What a rule needs to redact its value from responses
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RuleRedaction {
    pub(super) source: Source,
    pub(super) placeholder: String,
    pub(super) lenient: bool,
    /// The rule injects into a JSON body
    pub(super) json: bool,
    /// The rule injects into a header, which can be a Basic login
    pub(super) header: bool,
}

#[derive(Debug, Default)]
struct Attempts {
    /// Last time each pending secret was resolved again
    last: HashMap<String, Instant>,
    /// Pending secrets being resolved now
    in_flight: HashSet<String>,
}

#[derive(Debug, Default)]
struct State {
    rules: Vec<RuleRedaction>,
    /// Rules a reload removed, whose values stay redacted from responses
    former: Vec<RuleRedaction>,
    /// With `--reload`, the config in use, to resolve pending secrets from
    /// instead of the one on disk, which may have been rejected
    config: Option<Arc<Config>>,
    /// Counts reloads, so a value read from an earlier config isn't used
    reloads: u64,
    values: HashMap<Source, String>,
    /// Values replaced during the run, still redacted from responses: a
    /// request sent with one may finish after the replacement. See
    /// [`SecretValues::drop_retired`] for the ones that expire.
    retired: Vec<(Source, String)>,
    redactions: Arc<Vec<Redaction>>,
}

impl State {
    fn update_redactions(&mut self) {
        let rules: Vec<_> = self.rules.iter().chain(&self.former).collect();
        self.redactions = Arc::new(build_redactions(&rules, &self.values, &self.retired));
    }

    /// Stop injecting the value of `source`, but keep redacting it
    fn retire(&mut self, source: &Source) -> bool {
        let Some(old) = self.values.remove(source) else {
            return false;
        };
        self.retired.push((source.clone(), old));
        true
    }
}

#[derive(Debug)]
pub(super) struct SecretValues {
    state: std::sync::RwLock<State>,
    /// Where pending secrets are resolved from; without one they stay pending
    session: std::sync::OnceLock<Arc<SecretSession>>,
    /// Shared with a config reload still running on the blocking pool
    attempts: Arc<std::sync::Mutex<Attempts>>,
}

impl SecretValues {
    /// `values` holds the secrets that resolved at startup; every rule secret
    /// missing from it is pending
    pub(super) fn new(rules: Vec<RuleRedaction>, values: HashMap<Source, String>) -> Self {
        let mut state = State {
            rules,
            values,
            ..State::default()
        };
        state.update_redactions();
        Self {
            state: std::sync::RwLock::new(state),
            session: std::sync::OnceLock::new(),
            attempts: Arc::new(std::sync::Mutex::new(Attempts::default())),
        }
    }

    pub(super) fn set_session(&self, session: Arc<SecretSession>) {
        let _ = self.session.set(session);
    }

    pub(super) fn value(&self, source: &Source) -> Option<String> {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values
            .get(source)
            .cloned()
    }

    pub(super) fn redactions(&self) -> Arc<Vec<Redaction>> {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .redactions
            .clone()
    }

    /// Rule secrets that have no value yet
    pub(super) fn pending(&self) -> Vec<String> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut pending: Vec<String> = Vec::new();
        for rule in &state.rules {
            if let Source::Secret(secret) = &rule.source
                && !state.values.contains_key(&rule.source)
                && !pending.contains(secret)
            {
                pending.push(secret.clone());
            }
        }
        pending
    }

    /// Use `value` for a still-pending `secret`; returns whether it was. A
    /// refresh never replaces a value: that would drop the old value's
    /// redaction while a response that echoes it may still be in flight.
    /// `reload` is the reload count when the value's config was read.
    pub(super) fn fill(&self, secret: &str, value: String, reload: u64) -> Result<bool> {
        let source = Source::secret(secret);
        if self.value(&source).is_some() {
            return Ok(false);
        }
        self.set_checked(&source, value, Some(reload), true)
    }

    /// Resolve pending secrets from `config`, the one the proxy started with
    pub(super) fn accept(&self, config: Arc<Config>) {
        self.state.write().unwrap_or_else(|e| e.into_inner()).config = Some(config);
    }

    /// The config in use, if the proxy can reload it, and the number of reloads
    pub(super) fn accepted_config(&self) -> (Option<Arc<Config>>, u64) {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        (state.config.clone(), state.reloads)
    }

    /// As [`Self::replace`], but only if the config wasn't reloaded since the
    /// count was `reload`; returns whether the value is used
    pub(super) fn replace_since(
        &self,
        source: &Source,
        value: String,
        reload: u64,
    ) -> Result<bool> {
        self.set_checked(source, value, Some(reload), false)
    }

    /// Use `value` for `source` from now on, replacing any value it has. The
    /// replaced value stays redacted from responses for the rest of the run.
    pub(super) fn replace(&self, source: &Source, value: String) -> Result<()> {
        self.set_checked(source, value, None, false).map(|_| ())
    }

    /// Drop the value of `source`. A secret becomes pending again, so the
    /// next request that needs it resolves it from the config as it is on
    /// disk. The value it had stays redacted from responses for the rest of
    /// the run.
    pub(super) fn forget(&self, source: &Source) {
        {
            let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
            if !state.retire(source) {
                return;
            }
            state.update_redactions();
        }
        // Due at once, not after PENDING_RETRY
        if let Source::Secret(secret) = source {
            self.attempts
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .last
                .remove(secret);
        }
    }

    /// Stop redacting `expired`, values that `source` had before and that no
    /// longer give access to anything
    pub(super) fn drop_retired(&self, source: &Source, expired: &[&String]) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state
            .retired
            .retain(|(retired, value)| retired != source || !expired.contains(&value));
        state.update_redactions();
    }

    /// The checks a value gets before the proxy uses it, the same as at
    /// startup
    pub(super) fn validate(&self, source: &Source, value: &str) -> Result<()> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        Self::validate_with(&state.rules, source, value)
    }

    fn validate_with(rules: &[RuleRedaction], source: &Source, value: &str) -> Result<()> {
        if value.is_empty() {
            return Err(proxy_error(format!("{source} resolved to an empty value")));
        }
        for rule in rules {
            if rule.source == *source && rule.placeholder == value {
                return Err(proxy_error(format!(
                    "placeholder for '{}' must differ from the real value",
                    source.name()
                )));
            }
            if value.contains(rule.placeholder.as_str()) {
                return Err(proxy_error(
                    "a real secret value cannot contain a configured placeholder",
                ));
            }
        }
        Ok(())
    }

    /// Use `value` for `source` after the checks startup values get. With
    /// `reload`, only if the config wasn't reloaded since that reload count,
    /// and with `only_pending`, only if it has no value.
    fn set_checked(
        &self,
        source: &Source,
        value: String,
        reload: Option<u64>,
        only_pending: bool,
    ) -> Result<bool> {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        if reload.is_some_and(|reload| state.reloads != reload)
            || (only_pending && state.values.contains_key(source))
        {
            return Ok(false);
        }
        Self::validate_with(&state.rules, source, &value)?;
        if let Some(old) = state.values.insert(source.clone(), value)
            && state.values.get(source) != Some(&old)
        {
            state.retired.push((source.clone(), old));
        }
        state.update_redactions();
        Ok(true)
    }

    /// The secrets that have a value
    pub(super) fn secrets(&self) -> IndexMap<String, String> {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        state
            .values
            .iter()
            .filter_map(|(source, value)| match source {
                Source::Secret(secret) => Some((secret.clone(), value.clone())),
                Source::Lease { .. } => None,
            })
            .collect()
    }

    /// Serve `rules` from now on, and resolve pending secrets from `config`.
    /// A secret in `changed`, or that no rule uses any more, loses its value,
    /// which stays redacted from responses.
    pub(super) fn reload(
        &self,
        rules: Vec<RuleRedaction>,
        changed: &HashSet<String>,
        config: Arc<Config>,
    ) {
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        let stale: Vec<Source> = state
            .values
            .keys()
            .filter(|source| match source {
                Source::Secret(secret) => {
                    changed.contains(secret) || !rules.iter().any(|rule| rule.source == **source)
                }
                Source::Lease { .. } => false,
            })
            .cloned()
            .collect();
        for source in &stale {
            state.retire(source);
        }
        let old = std::mem::replace(&mut state.rules, rules);
        for rule in old {
            if !state.former.contains(&rule) {
                state.former.push(rule);
            }
        }
        state.config = Some(config);
        state.reloads += 1;
        state.update_redactions();
        // What was tried with the previous config says nothing about this one
        *self.attempts.lock().unwrap_or_else(|e| e.into_inner()) = Attempts::default();
    }

    /// Resolve the pending ones among `secrets` again, each at most once per
    /// [`PENDING_RETRY`] and never twice at once, from the config as it is on
    /// disk now
    pub(super) async fn refresh(&self, secrets: &[&str]) {
        let Some(session) = self.session.get() else {
            return;
        };
        // Pick the due secrets and record the attempt before any slow work,
        // so a failed config reload also waits PENDING_RETRY and another
        // request doesn't load the same secret meanwhile. The lock is not
        // held while providers run.
        let (due, accepted, reloads) = {
            let state = self.state.read().unwrap_or_else(|e| e.into_inner());
            let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let mut due: Vec<String> = Vec::new();
            for secret in secrets {
                if state.values.contains_key(&Source::secret(secret))
                    || due.iter().any(|picked| picked == secret)
                    || attempts.in_flight.contains(*secret)
                    || attempts
                        .last
                        .get(*secret)
                        .is_some_and(|last| now.duration_since(*last) < PENDING_RETRY)
                {
                    continue;
                }
                attempts.last.insert(secret.to_string(), now);
                attempts.in_flight.insert(secret.to_string());
                due.push(secret.to_string());
            }
            (due, state.config.clone(), state.reloads)
        };
        if due.is_empty() {
            return;
        }
        // Clears the in-flight marks however this ends, including when the
        // request is dropped mid-load
        let in_flight = Arc::new(InFlight {
            attempts: self.attempts.clone(),
            secrets: due.clone(),
        });
        // Reading the config is blocking file I/O: keep it off the async
        // workers, and within the same deadline as the lookups. A timeout
        // can't stop the blocking task, so it keeps the marks until it ends;
        // otherwise every later request could start another stalled reload.
        let is_accepted = accepted.is_some();
        let reload = tokio::task::spawn_blocking({
            let session = session.clone();
            let in_flight = in_flight.clone();
            move || {
                let _in_flight = in_flight;
                match accepted {
                    Some(config) => Ok(config),
                    None => session.load_config().map(Arc::new),
                }
            }
        });
        let config = match tokio::time::timeout(PENDING_LOAD_TIMEOUT, reload).await {
            Ok(Ok(Ok(config))) => config,
            Ok(Ok(Err(error))) => {
                tracing::warn!("fnox proxy: could not reload the config: {error}");
                return;
            }
            Ok(Err(error)) => {
                tracing::warn!("fnox proxy: config reload failed: {error}");
                return;
            }
            Err(_) => {
                tracing::warn!(
                    "fnox proxy: reloading the config took longer than {}s",
                    PENDING_LOAD_TIMEOUT.as_secs()
                );
                return;
            }
        };
        for secret in &due {
            let loaded = tokio::time::timeout(PENDING_LOAD_TIMEOUT, async {
                if is_accepted {
                    session.load_value_without_daemon(&config, secret).await
                } else {
                    session.load_value(&config, secret).await
                }
            });
            let Ok(loaded) = loaded.await else {
                tracing::warn!(
                    "fnox proxy: resolving '{secret}' took longer than {}s; it stays pending",
                    PENDING_LOAD_TIMEOUT.as_secs()
                );
                continue;
            };
            match loaded {
                Ok(Some(value)) => match self.fill(secret, value, reloads) {
                    Ok(true) => tracing::info!(
                        target: "fnox::proxy",
                        secret = secret.as_str(),
                        "pending secret is now set"
                    ),
                    Ok(false) => {}
                    Err(error) => tracing::warn!("fnox proxy: {error}"),
                },
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!("fnox proxy: could not resolve '{secret}': {error}")
                }
            }
        }
    }
}

/// Removes the in-flight marks of a refresh when it, and the config reload it
/// started, have both ended
struct InFlight {
    attempts: Arc<std::sync::Mutex<Attempts>>,
    secrets: Vec<String>,
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        for secret in &self.secrets {
            attempts.in_flight.remove(secret);
        }
    }
}

/// One redaction per distinct value and per way a Basic login can encode it,
/// longest first, so a value that contains another is replaced whole
fn build_redactions(
    rules: &[&RuleRedaction],
    values: &HashMap<Source, String>,
    retired: &[(Source, String)],
) -> Vec<Redaction> {
    let mut redactions: Vec<Redaction> = Vec::new();
    let current = values
        .iter()
        .map(|(source, value)| (source, value.as_str()));
    let retired = retired
        .iter()
        .map(|(source, value)| (source, value.as_str()));
    for (source, value) in current.chain(retired) {
        for rule in rules.iter().filter(|rule| rule.source == *source) {
            match redactions
                .iter_mut()
                .find(|redaction| redaction.value == value.as_bytes())
            {
                Some(existing) => {
                    existing.lenient |= rule.lenient;
                    existing.json |= rule.json;
                }
                None => redactions.push(Redaction {
                    value: value.as_bytes().to_vec(),
                    placeholder: rule.placeholder.as_bytes().to_vec(),
                    lenient: rule.lenient,
                    json: rule.json,
                }),
            }
            if !rule.header {
                continue;
            }
            for form in super::basic::encoded_forms(value.as_bytes()) {
                if !redactions.iter().any(|redaction| redaction.value == form) {
                    redactions.push(Redaction {
                        value: form,
                        placeholder: rule.placeholder.as_bytes().to_vec(),
                        lenient: false,
                        json: false,
                    });
                }
            }
        }
    }
    redactions.sort_by_key(|redaction| std::cmp::Reverse(redaction.value.len()));
    redactions
}
