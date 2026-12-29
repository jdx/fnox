use crate::child_env;
use crate::commands::Cli;
use crate::config::{Config, ProviderConfig, SecretConfig};
use crate::error::{FnoxError, Result};
use crate::secret_resolver::{resolve_secrets_batch, resolve_secrets_batch_with_pre_resolved};
use fnox_client::path::{RuntimeEnv, SocketKey};
#[cfg(any(unix, windows))]
use fnox_client::wire::MAX_LINE_BYTES;
pub use fnox_client::wire::Purpose;
use fnox_client::wire::{
    CacheEntryInfo, CallError, Request, ResolveBatchRequest, ResolveEnvRequest, ResolveOneRequest,
    ResolveWarning, Response, StoreResolvedRequest,
};
use fnox_client::{MIN_PROTOCOL, WIRE_VERSION, daemon_env_override, platform_supported};
use indexmap::IndexMap;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
#[cfg(any(unix, windows))]
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
#[cfg(windows)]
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;
#[cfg(any(unix, windows))]
use tokio::task::JoinSet;

const SHUTDOWN_GRACE_PERIOD: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct ResolveContext {
    pub config: PathBuf,
    pub profile: Vec<String>,
    pub age_key_file: Option<PathBuf>,
    pub if_missing: Option<String>,
    pub no_defaults: bool,
    pub non_interactive: bool,
    pub no_daemon: bool,
}

impl ResolveContext {
    pub fn from_cli(cli: &Cli) -> Self {
        let settings = crate::settings::Settings::try_get().ok();
        Self::from_cli_and_settings(cli, settings.as_deref())
    }

    /// The context for `cli` and the settings that fill what it left unset.
    fn from_cli_and_settings(cli: &Cli, settings: Option<&crate::settings::SettingsData>) -> Self {
        let profile = if cli.profile.is_empty() {
            Config::normalize_profiles(
                settings
                    .map(|settings| settings.profile.as_slice())
                    .unwrap_or_default(),
            )
        } else {
            Config::normalize_profiles(&cli.profile)
        };
        Self {
            config: cli.config.clone(),
            profile,
            age_key_file: cli
                .age_key_file
                .clone()
                .or_else(|| settings.and_then(|settings| settings.age_key_file.clone())),
            if_missing: cli
                .if_missing
                .clone()
                .or_else(|| settings.and_then(|settings| settings.if_missing.clone())),
            no_defaults: cli.no_defaults || settings.is_some_and(|settings| settings.no_defaults),
            non_interactive: cli.non_interactive || crate::env::is_non_interactive(),
            no_daemon: cli.no_daemon,
        }
    }

    /// Which daemon serves this context.
    pub fn socket_key(&self) -> SocketKey {
        SocketKey::new(
            &self.profile,
            self.no_defaults,
            self.if_missing.clone(),
            self.age_key_file.clone(),
        )
    }
}

/// What a failed call to the daemon says, in fnox's own error type.
fn into_fnox_error(error: CallError) -> FnoxError {
    FnoxError::Config(error.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    /// Secret name, kept alongside the hash so entries can be evicted by key.
    secret: String,
    hash: String,
}

/// Effective TTLs for one cached secret. `None` means that timer is not set.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct CacheTtls {
    /// Sliding: restarts on every read.
    ttl: Option<Duration>,
    /// Absolute: counted from when the value was stored; reads never extend it.
    max_ttl: Option<Duration>,
}

/// The parts of a request's cache key that can be named to the user. The key
/// also covers the config, the secret's definition and the environment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct KeyParts {
    /// `None` when the key does not include the working directory.
    cwd: Option<String>,
    /// The `--if-missing` override, normalized.
    if_missing: Option<&'static str>,
    /// Absolute path of the age key file, when one is named.
    age_key_file: Option<String>,
    no_defaults: bool,
    /// Empty when commands share entries.
    purpose: String,
}

/// A cached value with the bookkeeping its TTLs need.
struct CacheEntry {
    value: String,
    profile: Vec<String>,
    /// The command that filled the entry.
    purpose: String,
    parts: KeyParts,
    stored_at: Instant,
    last_used: Instant,
    ttls: CacheTtls,
}

impl CacheEntry {
    fn new(
        value: String,
        profile: &[String],
        purpose: &str,
        parts: KeyParts,
        ttls: CacheTtls,
    ) -> Self {
        let now = Instant::now();
        Self {
            value,
            profile: profile.to_vec(),
            purpose: purpose.to_string(),
            parts,
            stored_at: now,
            last_used: now,
            ttls,
        }
    }

    fn idle_left(&self, now: Instant) -> Option<Duration> {
        self.ttls
            .ttl
            .map(|ttl| ttl.saturating_sub(now.saturating_duration_since(self.last_used)))
    }

    fn max_left(&self, now: Instant) -> Option<Duration> {
        self.ttls
            .max_ttl
            .map(|ttl| ttl.saturating_sub(now.saturating_duration_since(self.stored_at)))
    }

    fn expired(&self, now: Instant) -> bool {
        self.idle_left(now).is_some_and(|left| left.is_zero())
            || self.max_left(now).is_some_and(|left| left.is_zero())
    }
}

#[derive(Default)]
struct DaemonState {
    // Missing values are not cache hits: a provider may recover between requests.
    cache: HashMap<CacheKey, CacheEntry>,
    /// Incremented on every clear. A foreground resolution records the epoch it
    /// started at so its write-back can be rejected for keys cleared meanwhile.
    epoch: u64,
    /// Epoch of the last full clear.
    full_clear_epoch: u64,
    /// Epoch of the last keyed clear for each secret name.
    key_clear_epochs: HashMap<String, u64>,
}

impl DaemonState {
    /// The cached value for `key`, restarting its sliding TTL. An entry whose
    /// TTL has run out is evicted and counts as a miss.
    fn get(&mut self, key: &CacheKey) -> Option<String> {
        let now = Instant::now();
        let entry = self.cache.get_mut(key)?;
        if entry.expired(now) {
            self.cache.remove(key);
            return None;
        }
        entry.last_used = now;
        Some(entry.value.clone())
    }

    fn insert(
        &mut self,
        key: CacheKey,
        value: String,
        profile: &[String],
        purpose: &str,
        parts: KeyParts,
        ttls: CacheTtls,
    ) {
        // A foreground batch sends its cache hits back with the newly resolved
        // values. Keep a live entry holding the same value, so only a real
        // resolve starts a new `max_cache_ttl` window.
        let now = Instant::now();
        if let Some(entry) = self.cache.get_mut(&key)
            && entry.value == value
            && !entry.expired(now)
        {
            entry.ttls = ttls;
            return;
        }
        self.cache
            .insert(key, CacheEntry::new(value, profile, purpose, parts, ttls));
    }

    /// The value cached under the first of `keys` that has one.
    fn get_first(&mut self, keys: impl IntoIterator<Item = CacheKey>) -> Option<String> {
        keys.into_iter().find_map(|key| self.get(&key))
    }

    /// Why each of `secrets` missed although it has entries: the parts in which
    /// its closest one differs from the request. Secrets without an entry get
    /// no line. One pass over the cache, however many secrets missed.
    fn explain_misses(
        &self,
        secrets: &[String],
        profile: &[String],
        parts: &KeyParts,
    ) -> Vec<String> {
        if secrets.is_empty() {
            return Vec::new();
        }
        let now = Instant::now();
        let missed = secrets.iter().map(String::as_str).collect::<HashSet<_>>();
        let mut closest = HashMap::<&str, Vec<String>>::new();
        for (key, entry) in &self.cache {
            let Some(secret) = missed.get(key.secret.as_str()) else {
                continue;
            };
            if entry.expired(now) {
                continue;
            }
            let differences = key_differences(&entry.profile, &entry.parts, profile, parts);
            let rank = |d: &Vec<String>| (d.len(), d.join("; "));
            match closest.get(secret) {
                Some(best) if rank(best) <= rank(&differences) => {}
                _ => {
                    closest.insert(secret, differences);
                }
            }
        }
        secrets
            .iter()
            .filter_map(|secret| {
                let differences = closest.get(secret.as_str())?;
                let reason = if differences.is_empty() {
                    "the config, secret definition or environment differs".to_string()
                } else {
                    differences.join("; ")
                };
                Some(format!("cache miss for {secret}: {reason}"))
            })
            .collect()
    }

    /// Drop expired entries and describe the rest, without their values.
    fn entries(&mut self) -> Vec<CacheEntryInfo> {
        let now = Instant::now();
        self.cache.retain(|_, entry| !entry.expired(now));
        let mut entries = self
            .cache
            .iter()
            .map(|(key, entry)| CacheEntryInfo {
                key: key.secret.clone(),
                profile: entry.profile.clone(),
                purpose: entry.purpose.clone(),
                cwd: entry.parts.cwd.clone(),
                if_missing: entry.parts.if_missing.map(str::to_string),
                age_key_file: entry.parts.age_key_file.clone(),
                no_defaults: entry.parts.no_defaults,
                age_secs: now.saturating_duration_since(entry.stored_at).as_secs(),
                idle_left_secs: entry.idle_left(now).map(|d| d.as_secs()),
                max_left_secs: entry.max_left(now).map(|d| d.as_secs()),
            })
            .collect::<Vec<_>>();
        entries.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.purpose.cmp(&b.purpose)));
        entries
    }

    fn clear(&mut self, keys: Vec<String>) {
        self.epoch += 1;
        if keys.is_empty() {
            self.cache.clear();
            self.full_clear_epoch = self.epoch;
            self.key_clear_epochs.clear();
        } else {
            let keys = keys.into_iter().collect::<HashSet<_>>();
            self.cache
                .retain(|cache_key, _| !keys.contains(&cache_key.secret));
            for key in keys {
                self.key_clear_epochs.insert(key, self.epoch);
            }
        }
    }

    /// Whether `key` was cleared after a resolution that started at `epoch`.
    fn cleared_since(&self, key: &str, epoch: u64) -> bool {
        self.full_clear_epoch > epoch
            || self
                .key_clear_epochs
                .get(key)
                .is_some_and(|cleared| *cleared > epoch)
    }
}

/// The named key parts in which an entry differs from a request.
fn key_differences(
    entry_profile: &[String],
    entry: &KeyParts,
    profile: &[String],
    request: &KeyParts,
) -> Vec<String> {
    let mut differences = Vec::new();
    let mut compare = |name: &str, entry: &str, request: &str| {
        if entry != request {
            differences.push(format!("{name} differs (entry={entry}, request={request})"));
        }
    };
    compare("profile", &entry_profile.join(","), &profile.join(","));
    // A stricter entry serves this request, so only name the policy when it
    // is one the request can't use.
    let if_missing = entry.if_missing.unwrap_or("default");
    if !accepted_if_missing(request.if_missing).contains(&entry.if_missing) {
        compare(
            "if_missing",
            if_missing,
            request.if_missing.unwrap_or("default"),
        );
    }
    compare(
        "working directory",
        entry.cwd.as_deref().unwrap_or("any"),
        request.cwd.as_deref().unwrap_or("any"),
    );
    compare(
        "age key file",
        entry.age_key_file.as_deref().unwrap_or("default"),
        request.age_key_file.as_deref().unwrap_or("default"),
    );
    compare(
        "no_defaults",
        &entry.no_defaults.to_string(),
        &request.no_defaults.to_string(),
    );
    compare("command", &entry.purpose, &request.purpose);
    differences
}

/// Appends audit-log entries (names only) for secrets that resolved, when auditing is on.
fn audit_reads(
    config: &Config,
    profile: &[String],
    purpose: &str,
    config_path: &Path,
    secrets: &IndexMap<String, SecretConfig>,
    resolved: &IndexMap<String, Option<String>>,
    cached: &HashSet<String>,
) {
    if !fnox_core::audit::is_enabled(config) {
        return;
    }
    let read: IndexMap<String, SecretConfig> = secrets
        .iter()
        .filter(|(key, _)| resolved.contains_key(*key))
        .map(|(key, secret)| (key.clone(), secret.clone()))
        .collect();
    let read = crate::secret_resolver::with_read_dependencies(config, profile, &read, &|key| {
        cached.contains(key)
    });
    fnox_core::audit::record_reads(config, profile, purpose, config_path, &read, &|key| {
        cached.contains(key)
    });
}

pub async fn resolve_batch(
    cli: &Cli,
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    purpose: Purpose,
    include_all_modes: bool,
) -> Result<IndexMap<String, Option<String>>> {
    resolve_batch_with_context(
        &ResolveContext::from_cli(cli),
        config,
        profile,
        secrets,
        purpose,
        include_all_modes,
    )
    .await
}

/// The secrets this process has read from a `default` that covered a failed
/// read. A credential among them may be in the environment, so every request to
/// the daemon names those it isn't reading again.
static FALLBACKS_READ: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// The fallbacks put into this process's environment. Reading one again does
/// not take the backup value out of it, so these marks stay.
static FALLBACKS_IN_ENV: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Call when setting the value of `key` in this process's environment.
pub(crate) fn note_loaded_into_env(key: &str) {
    let marks = FALLBACKS_READ.lock().unwrap_or_else(|e| e.into_inner());
    if marks.contains(key) {
        let mut in_env = FALLBACKS_IN_ENV.lock().unwrap_or_else(|e| e.into_inner());
        in_env.insert(key.to_string());
    }
}

/// The fallbacks a read starts from: those in the environment, and those among
/// secrets other than the ones about to be `read`, whose marks it decides
/// afresh. A provider may have recovered since.
fn fallbacks_besides<'a>(read: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut fallbacks = FALLBACKS_READ
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    for key in read {
        fallbacks.remove(key);
    }
    let in_env = FALLBACKS_IN_ENV.lock().unwrap_or_else(|e| e.into_inner());
    fallbacks.extend(in_env.iter().cloned());
    fallbacks.into_iter().collect()
}

/// Updates the marks after a read: a secret that now has a value loses its old
/// mark, unless it is among the `fallbacks` of this read.
fn note_fallbacks_read<'a>(
    with_value: impl IntoIterator<Item = &'a str>,
    fallbacks: impl IntoIterator<Item = String>,
) {
    let mut marks = FALLBACKS_READ.lock().unwrap_or_else(|e| e.into_inner());
    for key in with_value {
        marks.remove(key);
    }
    marks.extend(fallbacks);
}

fn keys_with_value(values: &IndexMap<String, Option<String>>) -> impl Iterator<Item = &str> {
    values
        .iter()
        .filter(|(_, value)| value.is_some())
        .map(|(key, _)| key.as_str())
}

/// Resolve in this process, without the daemon.
async fn resolve_batch_here(
    ctx: &ResolveContext,
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    purpose: Purpose,
    include_all_modes: bool,
) -> Result<IndexMap<String, Option<String>>> {
    let secrets = if include_all_modes {
        secrets.clone()
    } else {
        secrets
            .iter()
            .filter(|(_, secret)| secret.env_mode().in_shell())
            .map(|(key, secret)| (key.clone(), secret.clone()))
            .collect()
    };
    let resolved = resolve_secrets_batch(config, profile, &secrets).await?;
    audit_reads(
        config,
        profile,
        purpose.as_str(),
        &ctx.config,
        &secrets,
        &resolved,
        &HashSet::new(),
    );
    Ok(resolved)
}

/// Resolve one secret in this process, without the daemon.
async fn resolve_one_here(
    ctx: &ResolveContext,
    config: &Config,
    profile: &[String],
    key: &str,
    secret_config: &SecretConfig,
    purpose: Purpose,
) -> Result<Option<String>> {
    let value = crate::secret_resolver::resolve_secret(config, profile, key, secret_config).await?;
    audit_one(
        config,
        profile,
        purpose,
        &ctx.config,
        key,
        secret_config,
        false,
    );
    Ok(value)
}

/// The daemon did not answer by the `--timeout` deadline (an older daemon
/// ignores it, or another request held it up). The caller resolves here
/// instead with no time left: each secret then gets the timeout's usual
/// handling (`if_missing`, `default`), and only values that need no waiting,
/// such as plain or age-encrypted ones, still resolve.
fn warn_daemon_timed_out(error: &FnoxError) {
    tracing::warn!("{error}; resolving without it");
}

pub async fn resolve_batch_with_context(
    ctx: &ResolveContext,
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    purpose: Purpose,
    include_all_modes: bool,
) -> Result<IndexMap<String, Option<String>>> {
    if !should_use_daemon(ctx, config) {
        return resolve_batch_here(ctx, config, profile, secrets, purpose, include_all_modes).await;
    }

    let keys = secrets.keys().cloned().collect();
    let batch_request = ResolveBatchRequest {
        cwd: std::env::current_dir()
            .map_err(|e| FnoxError::Config(format!("Failed to get current directory: {e}")))?,
        config: ctx.config.clone(),
        profile: profile.to_vec(),
        age_key_file: ctx.age_key_file.clone(),
        if_missing: ctx.if_missing.clone(),
        no_defaults: ctx.no_defaults,
        non_interactive: ctx.non_interactive,
        purpose: purpose.as_str().to_string(),
        keys,
        include_all_modes,
        env: crate::env::utf8_vars().collect(),
        timeout_ms: timeout_ms(),
        lenient: crate::secret_resolver::collecting_leniently(),
        fallbacks: fallbacks_besides(secrets.keys().map(String::as_str)),
    };

    // The daemon applies the deadline to the reads it makes itself, which
    // happens in non-interactive mode. Waiting a little longer lets it answer
    // with per-secret results; past that, stop waiting on it (an older daemon
    // ignores the deadline, and another request may hold it up).
    let response = match fnox_core::read_timeout::bounded_with_grace(
        DAEMON_TIMEOUT_GRACE,
        || "the fnox daemon".to_string(),
        call_or_start(ctx, config, Request::ResolveBatch(batch_request.clone())),
    )
    .await
    {
        Err(error @ FnoxError::TimedOut { .. }) => {
            warn_daemon_timed_out(&error);
            return resolve_batch_here(ctx, config, profile, secrets, purpose, include_all_modes)
                .await;
        }
        response => response?,
    };
    match response {
        Response::Resolved {
            values,
            warnings,
            cache_misses,
            default_inputs,
            fallbacks,
        } => {
            log_cache_misses(&cache_misses);
            relay_warnings(warnings);
            crate::secret_resolver::note_default_inputs(default_inputs);
            note_fallbacks_read(keys_with_value(&values), fallbacks);
            Ok(values)
        }
        Response::ResolveInForeground {
            fingerprint,
            mut cached_values,
            keys,
            epoch,
            cache_misses,
        } => {
            log_cache_misses(&cache_misses);
            let secrets = if include_all_modes {
                secrets.clone()
            } else {
                secrets
                    .iter()
                    .filter(|(_, secret)| secret.env_mode().in_shell())
                    .map(|(key, secret)| (key.clone(), secret.clone()))
                    .collect()
            };
            let cached_keys = cached_values.keys().cloned().collect::<HashSet<_>>();
            let foreground_keys = keys.into_iter().collect::<HashSet<_>>();
            let foreground_secrets = secrets
                .iter()
                .filter(|(key, _)| foreground_keys.contains(*key))
                .map(|(key, secret)| (key.clone(), secret.clone()))
                .collect();
            let fatal_before = crate::secret_resolver::fatal_problem_count();
            let resolve = resolve_secrets_batch_with_pre_resolved(
                config,
                profile,
                &foreground_secrets,
                &cached_values,
            );
            let ((foreground_values, incomplete), fallbacks) =
                crate::secret_resolver::collect_fallbacks_after(
                    fallbacks_besides(secrets.keys().map(String::as_str))
                        .into_iter()
                        .collect(),
                    crate::secret_resolver::collect_incomplete_defaults(resolve),
                )
                .await;
            // Before the `?`, so a failed batch keeps the marks it added
            note_fallbacks_read([], fallbacks.iter().cloned());
            let mut foreground_values = foreground_values?;
            let mut values = IndexMap::new();
            for key in secrets.keys() {
                if let Some(value) = cached_values.swap_remove(key) {
                    values.insert(key.clone(), value);
                } else if let Some(value) = foreground_values.swap_remove(key) {
                    values.insert(key.clone(), value);
                }
            }
            note_fallbacks_read(keys_with_value(&values), fallbacks.iter().cloned());
            audit_reads(
                config,
                profile,
                purpose.as_str(),
                &ctx.config,
                &secrets,
                &values,
                &cached_keys,
            );
            // A caller that signs in later resolves again, and must not then be
            // served the fallbacks this resolution used
            // Nor fallbacks used because a read timed out
            // Nor anything from a batch that got past a fatal failure
            if crate::secret_resolver::fatal_problem_count() == fatal_before
                && !fnox_core::auth_prompt::auth_failure_collected()
                && !fnox_core::read_timeout::fired()
                && let Err(error) = store_foreground_values(
                    ctx,
                    config,
                    batch_request,
                    fingerprint,
                    epoch,
                    // Cache hits keep their stored entry, and with it their
                    // `max_cache_ttl` window; only fresh values are written back.
                    values
                        .iter()
                        .filter(|(key, _)| {
                            !cached_keys.contains(*key)
                                && !incomplete.contains(*key)
                                && !fallbacks.contains(*key)
                        })
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect(),
                )
                .await
            {
                tracing::warn!("failed to fill daemon cache after foreground resolution: {error}");
            }
            Ok(values)
        }
        Response::Error { message } => Err(FnoxError::Daemon(message)),
        _ => Err(FnoxError::Config(
            "Invalid daemon response for ResolveBatch".to_string(),
        )),
    }
}

fn audit_one(
    config: &Config,
    profile: &[String],
    purpose: Purpose,
    config_path: &Path,
    key: &str,
    secret_config: &SecretConfig,
    cached: bool,
) {
    let secrets = [(key.to_string(), secret_config.clone())]
        .into_iter()
        .collect();
    let resolved = [(key.to_string(), None)].into_iter().collect();
    let cached = if cached {
        HashSet::from([key.to_string()])
    } else {
        HashSet::new()
    };
    audit_reads(
        config,
        profile,
        purpose.as_str(),
        config_path,
        &secrets,
        &resolved,
        &cached,
    );
}

pub async fn resolve_one(
    cli: &Cli,
    config: &Config,
    profile: &[String],
    key: &str,
    secret_config: &SecretConfig,
    purpose: Purpose,
) -> Result<Option<String>> {
    resolve_one_with_context(
        &ResolveContext::from_cli(cli),
        config,
        profile,
        key,
        secret_config,
        purpose,
    )
    .await
}

pub async fn resolve_one_with_context(
    ctx: &ResolveContext,
    config: &Config,
    profile: &[String],
    key: &str,
    secret_config: &SecretConfig,
    purpose: Purpose,
) -> Result<Option<String>> {
    if !should_use_daemon(ctx, config) {
        return resolve_one_here(ctx, config, profile, key, secret_config, purpose).await;
    }

    let one_request = ResolveOneRequest {
        cwd: std::env::current_dir()
            .map_err(|e| FnoxError::Config(format!("Failed to get current directory: {e}")))?,
        config: ctx.config.clone(),
        profile: profile.to_vec(),
        age_key_file: ctx.age_key_file.clone(),
        if_missing: ctx.if_missing.clone(),
        no_defaults: ctx.no_defaults,
        non_interactive: ctx.non_interactive,
        purpose: purpose.as_str().to_string(),
        key: key.to_string(),
        env: crate::env::utf8_vars().collect(),
        timeout_ms: timeout_ms(),
        fallbacks: fallbacks_besides([key]),
    };

    // The daemon applies the deadline to the reads it makes itself, which
    // happens in non-interactive mode. Waiting a little longer lets it answer
    // with per-secret results; past that, stop waiting on it (an older daemon
    // ignores the deadline, and another request may hold it up).
    let response = match fnox_core::read_timeout::bounded_with_grace(
        DAEMON_TIMEOUT_GRACE,
        || "the fnox daemon".to_string(),
        call_or_start(ctx, config, Request::ResolveOne(one_request.clone())),
    )
    .await
    {
        Err(error @ FnoxError::TimedOut { .. }) => {
            warn_daemon_timed_out(&error);
            return resolve_one_here(ctx, config, profile, key, secret_config, purpose).await;
        }
        response => response?,
    };
    match response {
        Response::Resolved {
            mut values,
            warnings,
            cache_misses,
            default_inputs,
            fallbacks,
        } => {
            log_cache_misses(&cache_misses);
            relay_warnings(warnings);
            crate::secret_resolver::note_default_inputs(default_inputs);
            note_fallbacks_read(keys_with_value(&values), fallbacks);
            Ok(values.swap_remove(key).flatten())
        }
        Response::ResolveInForeground {
            fingerprint,
            epoch,
            cache_misses,
            ..
        } => {
            log_cache_misses(&cache_misses);
            let resolve =
                crate::secret_resolver::resolve_secret(config, profile, key, secret_config);
            let ((value, incomplete), fallbacks) = crate::secret_resolver::collect_fallbacks_after(
                fallbacks_besides([key]).into_iter().collect(),
                crate::secret_resolver::collect_incomplete_defaults(resolve),
            )
            .await;
            let read = matches!(value, Ok(Some(_))).then_some(key);
            note_fallbacks_read(read, fallbacks.iter().cloned());
            let value = value?;
            audit_one(
                config,
                profile,
                purpose,
                &ctx.config,
                key,
                secret_config,
                false,
            );
            let values = [(key.to_string(), value.clone())].into_iter().collect();
            let batch_request = ResolveBatchRequest {
                cwd: one_request.cwd,
                config: one_request.config,
                profile: one_request.profile,
                age_key_file: one_request.age_key_file,
                if_missing: one_request.if_missing,
                no_defaults: one_request.no_defaults,
                non_interactive: one_request.non_interactive,
                purpose: one_request.purpose,
                keys: vec![key.to_string()],
                include_all_modes: true,
                env: one_request.env,
                timeout_ms: one_request.timeout_ms,
                lenient: false,
                fallbacks: one_request.fallbacks,
            };
            // A `default` that covered a failed read, or a timed-out one, is
            // not cached
            if !fnox_core::read_timeout::fired()
                && !fallbacks.contains(key)
                && !incomplete.contains(key)
                && let Err(error) =
                    store_foreground_values(ctx, config, batch_request, fingerprint, epoch, values)
                        .await
            {
                tracing::warn!("failed to fill daemon cache after foreground resolution: {error}");
            }
            Ok(value)
        }
        Response::Error { message } => Err(FnoxError::Daemon(message)),
        _ => Err(FnoxError::Config(
            "Invalid daemon response for ResolveOne".to_string(),
        )),
    }
}

fn log_cache_misses(cache_misses: &[String]) {
    for miss in cache_misses {
        tracing::debug!("{miss}");
    }
}

/// How long past the `--timeout` deadline a client waits for the daemon.
const DAEMON_TIMEOUT_GRACE: Duration = Duration::from_secs(2);

/// What is left of this command's `--timeout`, for the daemon to apply.
fn timeout_ms() -> Option<u64> {
    fnox_core::read_timeout::remaining()
        .map(|left| u64::try_from(left.as_millis()).unwrap_or(u64::MAX))
}

async fn store_foreground_values(
    ctx: &ResolveContext,
    config: &Config,
    request: ResolveBatchRequest,
    fingerprint: String,
    epoch: Option<u64>,
    values: IndexMap<String, Option<String>>,
) -> Result<()> {
    // The values were resolved with `config`. The daemon checks that its
    // config files haven't changed since it handed the read over, but they may
    // have changed before that, after this command loaded them.
    let resolved_with = request_fingerprint(
        config,
        &request.env,
        request.age_key_file.as_deref(),
        request.if_missing.as_deref(),
    )?;
    if resolved_with != fingerprint {
        tracing::debug!(
            "config changed before the daemon handed over resolution; skipping daemon cache fill"
        );
        return Ok(());
    }
    // Under `--timeout`, a daemon kept busy by another request must not hold
    // up a value already resolved, so stop waiting for it. The daemon may
    // still store the values once it gets to the request. That is harmless:
    // nothing is sent here after a read timed out, so they are never fallbacks.
    let stored = fnox_core::read_timeout::waited_with_grace(
        DAEMON_TIMEOUT_GRACE,
        || "the fnox daemon".to_string(),
        call_or_start(
            ctx,
            config,
            Request::StoreResolved(StoreResolvedRequest {
                request,
                fingerprint,
                values,
                epoch,
            }),
        ),
    )
    .await;
    let response = match stored {
        Err(error @ FnoxError::TimedOut { .. }) => {
            tracing::debug!("{error}; not waiting for it to cache the values resolved here");
            return Ok(());
        }
        stored => stored?,
    };
    match response {
        Response::Ok => Ok(()),
        Response::Error { message } => Err(FnoxError::Config(message)),
        _ => Err(FnoxError::Config(
            "Invalid daemon response for StoreResolved".to_string(),
        )),
    }
}

/// A running daemon's state, as reported by `fnox daemon status`.
#[derive(Debug, Clone)]
pub struct DaemonStatus {
    pub pid: u32,
    pub cached_entries: usize,
    pub entries: Vec<CacheEntryInfo>,
}

fn format_secs(secs: u64) -> String {
    match secs {
        0..60 => format!("{secs}s"),
        60..3600 => format!("{}m", secs / 60),
        3600..86400 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86400),
    }
}

/// The `status --verbose` table. `-` means that timer is not set.
pub fn format_entries(entries: &[CacheEntryInfo]) -> String {
    let timer = |secs: Option<u64>| secs.map_or_else(|| "-".to_string(), format_secs);
    let dash = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".to_string());
    let mut header = vec![
        "KEY",
        "PROFILE",
        "PURPOSE",
        "AGE",
        "IDLE LEFT",
        "MAX LEFT",
        "IF MISSING",
    ];
    // The rest of the cache key, shown only when an entry has it. The working
    // directory goes last, being the longest.
    let no_defaults = entries.iter().any(|e| e.no_defaults);
    let age_key_file = entries.iter().any(|e| e.age_key_file.is_some());
    let cwd = entries.iter().any(|e| e.cwd.is_some());
    header.extend(no_defaults.then_some("NO DEFAULTS"));
    header.extend(age_key_file.then_some("AGE KEY FILE"));
    header.extend(cwd.then_some("CWD"));
    let rows = entries
        .iter()
        .map(|e| {
            let mut row = vec![
                e.key.clone(),
                e.profile.join(","),
                e.purpose.clone(),
                format_secs(e.age_secs),
                timer(e.idle_left_secs),
                timer(e.max_left_secs),
                dash(&e.if_missing),
            ];
            row.extend(no_defaults.then(|| if e.no_defaults { "yes" } else { "-" }.to_string()));
            row.extend(age_key_file.then(|| dash(&e.age_key_file)));
            row.extend(cwd.then(|| dash(&e.cwd)));
            row
        })
        .collect::<Vec<_>>();
    let mut widths = header.iter().map(|cell| cell.len()).collect::<Vec<_>>();
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.len());
        }
    }
    let mut out = String::new();
    let header = header.into_iter().map(str::to_string).collect();
    for row in std::iter::once(header).chain(rows) {
        let line = row
            .iter()
            .zip(&widths)
            .map(|(cell, &width)| format!("{cell:<width$}"))
            .collect::<Vec<_>>()
            .join("  ");
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

pub async fn status(cli: &Cli) -> Result<Option<DaemonStatus>> {
    let (primary, fallback) = management_socket_paths(cli);
    match (status_at(primary).await?, fallback) {
        (None, Some(path)) => status_at(path).await,
        (status, _) => Ok(status),
    }
}

async fn status_at(path: PathBuf) -> Result<Option<DaemonStatus>> {
    match call(path, Request::Status).await {
        Ok(Response::Status {
            pid,
            cached_entries,
            entries,
        }) => Ok(Some(DaemonStatus {
            pid,
            cached_entries,
            entries,
        })),
        Ok(Response::Error { message }) => Err(FnoxError::Config(message)),
        Ok(_) => Err(FnoxError::Config(
            "Invalid daemon response for Status".to_string(),
        )),
        Err(e) if e.is_socket_missing() => Ok(None),
        Err(e) => Err(into_fnox_error(e)),
    }
}

/// Clear the caches of all running daemons. When `keys` is non-empty, only
/// entries for those secret keys are evicted.
pub async fn clear(cli: &Cli, keys: &[String]) -> Result<()> {
    let paths = daemon_socket_paths()?;
    if paths.is_empty() {
        clear_socket(socket_path(cli), keys, false, false).await?;
        return Ok(());
    }

    let mut cleared = false;
    for path in paths {
        cleared |= clear_socket(path, keys, true, false).await?;
    }

    if !cleared {
        clear_socket(socket_path(cli), keys, false, false).await?;
    }
    Ok(())
}

/// Evict `keys` from the cache of the daemon this invocation would use, so the
/// next resolve fetches them from their providers and caches the new values.
/// Does nothing when the daemon is disabled or not running.
pub async fn refresh(cli: &Cli, config: &Config, keys: &[String]) -> Result<()> {
    let ctx = ResolveContext::from_cli(cli);
    if keys.is_empty() || !should_use_daemon(&ctx, config) {
        return Ok(());
    }
    clear_socket(
        socket_path_for_context(&ctx, uses_user_socket(config)),
        keys,
        true,
        false,
    )
    .await?;
    Ok(())
}

/// As [`refresh`], for the daemon that `ctx` resolves through. A daemon too
/// old to evict single keys has its whole cache cleared instead, so a caller
/// that reads the keys back next never gets an old value.
pub async fn refresh_with_context(
    ctx: &ResolveContext,
    config: &Config,
    keys: &[String],
) -> Result<()> {
    if keys.is_empty() || !should_use_daemon(ctx, config) {
        return Ok(());
    }
    clear_socket(
        socket_path_for_context(ctx, uses_user_socket(config)),
        keys,
        true,
        true,
    )
    .await?;
    Ok(())
}

/// Clear the cache of every running daemon, if `config` enables the daemon.
/// `--no-daemon` on `ctx` does not skip this, since other invocations still
/// read through the daemons. Daemons are
/// picked by profile and other settings, so after a value changes, others than
/// the one `ctx` resolves through may hold the old one. Everything is cleared,
/// not only the changed key: cached secrets may be built from it, through a
/// `default` reference or a provider's credentials.
pub async fn clear_everywhere(ctx: &ResolveContext, config: &Config) -> Result<()> {
    if !config_enables_daemon(config) {
        return Ok(());
    }
    let mut paths = daemon_socket_paths()?;
    let own = socket_path_for_context(ctx, uses_user_socket(config));
    if !paths.contains(&own) {
        paths.push(own);
    }
    let mut result = Ok(());
    for path in paths {
        // Clear the rest even if one daemon fails
        let cleared = clear_socket_within(CLEAR_TIMEOUT, path).await;
        result = result.and(cleared);
    }
    result
}

/// How long [`clear_everywhere`] waits for each daemon. A hung one, or one busy
/// with a slow resolution, must not leave the caller waiting.
const CLEAR_TIMEOUT: Duration = Duration::from_secs(10);

async fn clear_socket_within(limit: Duration, path: PathBuf) -> Result<()> {
    let name = path.display().to_string();
    match tokio::time::timeout(limit, clear_socket(path, &[], true, false)).await {
        Ok(cleared) => cleared.map(|_| ()),
        Err(_) => Err(FnoxError::Config(format!(
            "The daemon at {name} did not answer in time"
        ))),
    }
}

/// Returns whether a daemon was listening on `path`. With `clear_all_fallback`,
/// a daemon that doesn't accept a keyed clear has its whole cache cleared.
async fn clear_socket(
    path: PathBuf,
    keys: &[String],
    ignore_missing: bool,
    clear_all_fallback: bool,
) -> Result<bool> {
    let request = if keys.is_empty() {
        Request::Clear
    } else {
        Request::ClearKeys {
            keys: keys.to_vec(),
        }
    };
    match call(path.clone(), request).await {
        Ok(Response::Ok) => Ok(true),
        Ok(Response::Error { message }) => Err(FnoxError::Config(message)),
        Ok(_) => Err(FnoxError::Config(
            "Invalid daemon response for Clear".to_string(),
        )),
        Err(e) if ignore_missing && e.is_socket_missing() => Ok(false),
        // A daemon from an older fnox drops the connection on a request it
        // cannot decode. Clear its whole cache if the caller needs the keys
        // gone, since it understands that request.
        Err(CallError::EmptyResponse) if clear_all_fallback && !keys.is_empty() => {
            match call(path.clone(), Request::Clear).await {
                Ok(Response::Ok) => Ok(true),
                Ok(Response::Error { message }) => Err(FnoxError::Config(message)),
                Ok(_) => Err(FnoxError::Config(
                    "Invalid daemon response for Clear".to_string(),
                )),
                Err(e) => Err(into_fnox_error(e)),
            }
        }
        // Otherwise leave its cache alone rather than failing the clear.
        Err(CallError::EmptyResponse) if ignore_missing && !keys.is_empty() => {
            tracing::warn!(
                "fnox daemon at {} did not accept a keyed clear; it may be from an older fnox. Run `fnox daemon clear` to clear it fully",
                path.display()
            );
            // A daemon was running there, so don't fall back to failing on
            // the current version's (possibly absent) socket.
            Ok(true)
        }
        Err(e) => Err(into_fnox_error(e)),
    }
}

fn daemon_socket_paths() -> Result<Vec<PathBuf>> {
    fnox_client::path::daemon_socket_paths(&RuntimeEnv::from_process())
        .map_err(|e| FnoxError::Config(e.to_string()))
}

pub async fn shutdown(cli: &Cli) -> Result<()> {
    let (primary, fallback) = management_socket_paths(cli);
    let result = shutdown_at(primary).await;
    if let Some(path) = fallback {
        result.and(shutdown_at(path).await)
    } else {
        result
    }
}

async fn shutdown_at(path: PathBuf) -> Result<()> {
    match call(path, Request::Shutdown).await {
        Ok(Response::Ok) => Ok(()),
        Ok(Response::Error { message }) => Err(FnoxError::Config(message)),
        Ok(_) => Err(FnoxError::Config(
            "Invalid daemon response for Shutdown".to_string(),
        )),
        Err(e) if e.is_socket_missing() => Ok(()),
        Err(e) => Err(into_fnox_error(e)),
    }
}

pub async fn start_background(cli: &Cli, config: Option<&Config>) -> Result<bool> {
    start_background_for_context(&ResolveContext::from_cli(cli), config).await
}

async fn start_background_for_context(
    ctx: &ResolveContext,
    config: Option<&Config>,
) -> Result<bool> {
    let user_socket = config.is_some_and(uses_user_socket);
    let path = socket_path_for_context(ctx, user_socket);
    if status_at(path.clone()).await?.is_some() {
        return Ok(false);
    }

    let exe = std::env::current_exe()
        .map_err(|e| FnoxError::Config(format!("Failed to locate fnox executable: {e}")))?;
    let mut cmd = std::process::Command::new(exe);
    for p in &ctx.profile {
        cmd.arg("--profile").arg(p);
    }
    if ctx.no_defaults {
        cmd.arg("--no-defaults");
    }
    if ctx.non_interactive {
        cmd.arg("--non-interactive");
    }
    if let Some(if_missing) = &ctx.if_missing {
        cmd.arg("--if-missing").arg(if_missing);
    }
    if let Some(age_key_file) = &ctx.age_key_file {
        cmd.arg("--age-key-file").arg(age_key_file);
    }
    // The detached process starts outside the caller's project.
    cmd.args(["daemon", "serve", "--socket-scope"])
        .arg(if user_socket { "user" } else { "context" });
    if user_socket {
        // Keep the daemon's config directory aligned with its socket namespace.
        cmd.env("FNOX_CONFIG_DIR", &*crate::env::FNOX_CONFIG_DIR);
    }
    if let Some(config) = config
        && let Some(daemon) = &config.daemon
    {
        cmd.env("FNOX_DAEMON_IDLE_TIMEOUT", daemon.idle_timeout());
    }
    #[cfg(unix)]
    cmd.current_dir("/");
    #[cfg(windows)]
    cmd.current_dir(std::env::temp_dir());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        // Detach the daemon from the caller's console, as setsid does on Unix.
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: pre_exec runs in the child after fork and before exec. setsid is
        // async-signal-safe and detaches the daemon from the caller's terminal session.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd.spawn()
        .map_err(|e| FnoxError::Config(format!("Failed to start fnox daemon: {e}")))?;

    for _ in 0..50 {
        // A named pipe is no file, so on Windows only a status call can tell.
        if (cfg!(windows) || path.exists()) && status_at(path.clone()).await?.is_some() {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    Err(FnoxError::Config(
        "fnox daemon did not become ready".to_string(),
    ))
}

pub async fn serve(cli: &Cli, idle_timeout: Duration, user_socket: Option<bool>) -> Result<()> {
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        windows
    )))]
    let _ = user_socket;
    #[cfg(not(any(unix, windows)))]
    {
        let _ = cli;
        let _ = idle_timeout;
        return Err(FnoxError::Config(
            "fnox daemon is not supported on this platform".to_string(),
        ));
    }

    #[cfg(all(
        unix,
        not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd"
        ))
    ))]
    {
        let _ = cli;
        let _ = idle_timeout;
        return Err(FnoxError::Config(
            "fnox daemon peer verification is not supported on this Unix platform".to_string(),
        ));
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        windows
    ))]
    {
        let path = match user_socket {
            Some(user_socket) => {
                socket_path_for_context(&ResolveContext::from_cli(cli), user_socket)
            }
            None => socket_path(cli),
        };
        let mut listener = Listener::bind(&path).await?;

        let state = std::sync::Arc::new(Mutex::new(DaemonState::default()));
        let request_lock = std::sync::Arc::new(Mutex::new(()));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
        let mut tasks = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                _ = shutdown_rx.recv() => break,
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(e)) = joined {
                        tracing::warn!("daemon request task failed: {e}");
                    }
                    continue;
                }
                accepted = tokio::time::timeout(idle_timeout, listener.accept()) => accepted,
            };
            let stream = match accepted {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    tracing::warn!("daemon accept failed: {e}");
                    if listener.is_exhausted() {
                        tracing::error!(
                            "daemon listener cannot accept more clients; shutting down"
                        );
                        break;
                    }
                    // A persistent failure must not spin; idle shutdown only runs while accept waits.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
                Err(_) => break,
            };
            match verify_peer(&stream) {
                Ok(()) => {
                    let state = state.clone();
                    let request_lock = request_lock.clone();
                    let shutdown_tx = shutdown_tx.clone();
                    tasks.spawn(async move {
                        if let Err(e) =
                            handle_connection(stream, state, request_lock, shutdown_tx).await
                        {
                            tracing::warn!("daemon request failed: {e}");
                        }
                    });
                }
                Err(e) => tracing::warn!("rejected daemon client: {e}"),
            }
            if listener.is_exhausted() {
                // Serve the client on the line, then exit rather than leave the name free for another daemon.
                tracing::error!("daemon listener cannot accept more clients; shutting down");
                break;
            }
        }

        if !tasks.is_empty() {
            let drained = tokio::time::timeout(SHUTDOWN_GRACE_PERIOD, async {
                while let Some(result) = tasks.join_next().await {
                    if let Err(e) = result {
                        tracing::warn!("daemon request task failed: {e}");
                    }
                }
            })
            .await;
            if drained.is_err() {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
            }
        }

        // The named pipe on Windows disappears with its last handle.
        #[cfg(unix)]
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        Ok(())
    }
}

/// Where the daemon accepts connections: a Unix socket.
#[cfg(unix)]
struct Listener(UnixListener);

#[cfg(unix)]
impl Listener {
    async fn bind(path: &Path) -> Result<Self> {
        prepare_socket_path(path)?;
        if path.exists() {
            match UnixStream::connect(path).await {
                Ok(_) => {
                    return Err(FnoxError::Config(format!(
                        "fnox daemon is already running at {}",
                        path.display()
                    )));
                }
                Err(_) => {
                    std::fs::remove_file(path).map_err(|e| {
                        FnoxError::Config(format!(
                            "Failed to remove stale daemon socket {}: {e}",
                            path.display()
                        ))
                    })?;
                }
            }
        }

        let listener = UnixListener::bind(path).map_err(|e| {
            FnoxError::Config(format!(
                "Failed to bind daemon socket {}: {e}",
                path.display()
            ))
        })?;
        set_socket_permissions(path)?;
        Ok(Self(listener))
    }

    async fn accept(&mut self) -> std::io::Result<UnixStream> {
        self.0.accept().await.map(|(stream, _)| stream)
    }

    fn is_exhausted(&self) -> bool {
        false
    }
}

/// Where the daemon accepts connections: a named pipe that only the current
/// user may open. One idle instance always waits for the next client, which
/// keeps the name taken.
#[cfg(windows)]
struct Listener {
    name: PathBuf,
    security: fnox_client::peer::PipeSecurity,
    next: Option<NamedPipeServer>,
    /// Creating the waiting instance failed, so the name is held only by the
    /// client being served.
    exhausted: bool,
}

#[cfg(windows)]
impl Listener {
    async fn bind(name: &Path) -> Result<Self> {
        let mut security = fnox_client::peer::PipeSecurity::current_user_only()
            .map_err(|e| FnoxError::Config(format!("Failed to secure daemon pipe: {e}")))?;
        // The first instance must be new, so a pipe of the same name made by
        // another process is never adopted.
        let next = create_pipe_instance(name, &mut security, true).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                FnoxError::Config(format!(
                    "fnox daemon is already running at {}",
                    name.display()
                ))
            } else {
                FnoxError::Config(format!(
                    "Failed to create daemon pipe {}: {e}",
                    name.display()
                ))
            }
        })?;
        Ok(Self {
            name: name.to_path_buf(),
            security,
            next: Some(next),
            exhausted: false,
        })
    }

    /// Cancel safe: the waiting instance stays in `self` until a client is on it.
    async fn accept(&mut self) -> std::io::Result<NamedPipeServer> {
        let Some(waiting) = &self.next else {
            return Err(std::io::Error::other("no waiting daemon pipe instance"));
        };
        if let Err(e) = waiting.connect().await {
            // A client that left before connecting can leave the instance unusable.
            match create_pipe_instance(&self.name, &mut self.security, false) {
                Ok(fresh) => self.next = Some(fresh),
                Err(_) => self.exhausted = true,
            }
            return Err(e);
        }
        let connected = self.next.take().expect("checked above");
        match create_pipe_instance(&self.name, &mut self.security, false) {
            Ok(fresh) => self.next = Some(fresh),
            Err(e) => {
                // The connected client is still served. Recreating the pipe later
                // could attach to one a second daemon made once this one let go
                // of the name, so the daemon exits instead.
                tracing::warn!("failed to create the next daemon pipe instance: {e}");
                self.exhausted = true;
            }
        }
        Ok(connected)
    }

    fn is_exhausted(&self) -> bool {
        self.exhausted
    }
}

#[cfg(windows)]
fn create_pipe_instance(
    name: &Path,
    security: &mut fnox_client::peer::PipeSecurity,
    first: bool,
) -> std::io::Result<NamedPipeServer> {
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    // SAFETY: the attributes point at a descriptor that `security` keeps alive,
    // and CreateNamedPipe copies it.
    unsafe { options.create_with_security_attributes_raw(name, security.as_raw_attributes()) }
}

fn should_use_daemon(ctx: &ResolveContext, config: &Config) -> bool {
    !ctx.no_daemon && config_enables_daemon(config)
}

/// Whether fnox would use its daemon for `config`, before any per-invocation
/// `--no-daemon`: the platform supports it, and `FNOX_DAEMON` or `[daemon] enabled` says so.
pub(crate) fn config_enables_daemon(config: &Config) -> bool {
    platform_supported()
        // A value read from a forwarding host must not outlive the connection
        && !fnox_core::forward::is_active(config)
        && daemon_enabled(config, daemon_env_override(&|k| crate::env::var(k).ok()))
}

/// Whether `config` enables the daemon, unless `env_override` (`FNOX_DAEMON`) says.
fn daemon_enabled(config: &Config, env_override: Option<bool>) -> bool {
    env_override.unwrap_or_else(|| config.daemon.as_ref().is_some_and(|d| d.enabled()))
}

fn uses_user_socket(config: &Config) -> bool {
    config
        .daemon
        .as_ref()
        .and_then(|daemon| daemon.socket_scope)
        == Some(crate::config::DaemonSocketScope::User)
}

pub(crate) fn described_socket(config: &Config) -> Option<String> {
    if !uses_user_socket(config) {
        return None;
    }
    user_socket_path(&RuntimeEnv::from_process())
        .to_str()
        .map(str::to_owned)
}

/// `request` with its `timeout_ms` set to what is left of `--timeout` now,
/// so time spent before sending it (such as starting the daemon) counts.
#[cfg(any(unix, windows))]
fn with_time_left(mut request: Request) -> Request {
    match &mut request {
        Request::ResolveBatch(req) if req.timeout_ms.is_some() => req.timeout_ms = timeout_ms(),
        Request::ResolveOne(req) if req.timeout_ms.is_some() => req.timeout_ms = timeout_ms(),
        _ => {}
    }
    request
}

async fn call_or_start(
    ctx: &ResolveContext,
    config: &Config,
    request: Request,
) -> Result<Response> {
    #[cfg(not(any(unix, windows)))]
    {
        let _ = ctx;
        let _ = config;
        let _ = request;
        return Err(FnoxError::Config(
            "fnox daemon is not supported on this platform".to_string(),
        ));
    }

    #[cfg(any(unix, windows))]
    {
        let path = socket_path_for_context(ctx, uses_user_socket(config));
        match call(path.clone(), with_time_left(request.clone())).await {
            Ok(response) => Ok(response),
            Err(e) if e.is_socket_missing() => {
                start_background_for_context(ctx, Some(config)).await?;
                // Starting the daemon used some of the `--timeout`
                call(path, with_time_left(request))
                    .await
                    .map_err(into_fnox_error)
            }
            Err(e) => Err(into_fnox_error(e)),
        }
    }
}

/// Sends `request` to the daemon at `path`. fnox's own calls wait as long as
/// the daemon takes. This mirrors `fnox_client::wire::call` on tokio I/O, so
/// dropping the future cancels the call instead of leaving a blocked thread.
#[cfg(any(unix, windows))]
async fn call(path: PathBuf, request: Request) -> std::result::Result<Response, CallError> {
    fn io_error(context: &str, e: std::io::Error) -> CallError {
        CallError::Io(std::io::Error::new(e.kind(), format!("{context}: {e}")))
    }

    let stream = connect(&path).await?;
    let mut line = serde_json::to_vec(&request).map_err(|e| {
        CallError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Failed to encode daemon request: {e}"),
        ))
    })?;
    if line.len() > MAX_LINE_BYTES {
        return Err(CallError::Oversize);
    }
    line.push(b'\n');
    let mut reader = BufReader::new(stream);
    reader
        .write_all(&line)
        .await
        .map_err(|e| io_error("Failed to write daemon request", e))?;

    let mut response = Vec::new();
    let read = (&mut reader)
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut response)
        .await
        .map_err(|e| io_error("Failed to read daemon response", e))?;
    if read == 0 {
        return Err(CallError::EmptyResponse);
    }
    if response.last() == Some(&b'\n') {
        response.pop();
    }
    if response.len() > MAX_LINE_BYTES {
        return Err(CallError::Oversize);
    }
    serde_json::from_slice(&response).map_err(CallError::Decode)
}

/// Connects to the daemon's socket and checks that the user on the other end
/// is the current one, before anything is sent.
#[cfg(unix)]
async fn connect(path: &Path) -> std::result::Result<UnixStream, CallError> {
    let stream =
        UnixStream::connect(path)
            .await
            .map_err(|source| CallError::SocketUnavailable {
                path: path.to_path_buf(),
                source,
            })?;
    fnox_client::peer::verify_peer(stream.as_raw_fd()).map_err(CallError::PeerRejected)?;
    Ok(stream)
}

/// Connects to the daemon's named pipe and checks that its server runs as the
/// current user, before anything is sent.
#[cfg(windows)]
async fn connect(
    path: &Path,
) -> std::result::Result<tokio::net::windows::named_pipe::NamedPipeClient, CallError> {
    /// `ERROR_PIPE_BUSY`: every instance of the pipe has a client; one frees up soon.
    const ERROR_PIPE_BUSY: i32 = 231;

    let mut busy_retries = 0;
    let client = loop {
        match ClientOptions::new().open(path) {
            Ok(client) => break client,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && busy_retries < 500 => {
                busy_retries += 1;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(source) => {
                return Err(CallError::SocketUnavailable {
                    path: path.to_path_buf(),
                    source,
                });
            }
        }
    };
    fnox_client::peer::verify_pipe_server(client.as_raw_handle())
        .map_err(CallError::PeerRejected)?;
    Ok(client)
}

#[cfg(not(any(unix, windows)))]
async fn call(_path: PathBuf, _request: Request) -> std::result::Result<Response, CallError> {
    Err(CallError::Unsupported)
}

#[cfg(any(unix, windows))]
async fn handle_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    state: std::sync::Arc<Mutex<DaemonState>>,
    request_lock: std::sync::Arc<Mutex<()>>,
    shutdown_tx: tokio::sync::mpsc::UnboundedSender<()>,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    // Read at most one byte more than the limit, so an oversize request is
    // noticed without buffering all of it.
    let mut line = Vec::new();
    (&mut reader)
        .take(MAX_LINE_BYTES as u64 + 1)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|e| FnoxError::Config(format!("Failed to read daemon request: {e}")))?;
    if line.last() == Some(&b'\n') {
        line.pop();
    }
    if line.len() > MAX_LINE_BYTES {
        return Err(FnoxError::Config(format!(
            "Dropped a daemon request over {MAX_LINE_BYTES} bytes"
        )));
    }
    let request: Request = serde_json::from_slice(&line)
        .map_err(|e| FnoxError::Config(format!("Failed to decode daemon request: {e}")))?;

    let shutdown = matches!(request, Request::Shutdown);
    let response = match process_request(request, state, request_lock).await {
        Ok(response) => response,
        Err(e) => Response::Error {
            message: e.to_string(),
        },
    };
    let mut stream = reader.into_inner();
    let response_line = serde_json::to_string(&response)
        .map_err(|e| FnoxError::Config(format!("Failed to encode daemon response: {e}")))?;
    stream
        .write_all(response_line.as_bytes())
        .await
        .map_err(|e| FnoxError::Config(format!("Failed to write daemon response: {e}")))?;
    stream
        .write_all(b"\n")
        .await
        .map_err(|e| FnoxError::Config(format!("Failed to write daemon response: {e}")))?;
    if shutdown {
        let _ = shutdown_tx.send(());
    }
    Ok(())
}

async fn process_request(
    request: Request,
    state: std::sync::Arc<Mutex<DaemonState>>,
    request_lock: std::sync::Arc<Mutex<()>>,
) -> Result<Response> {
    match request {
        Request::Hello { protocol } => {
            if !protocol_supported(protocol) {
                return Ok(unsupported_protocol());
            }
            Ok(Response::Hello {
                protocol: u32::from(WIRE_VERSION),
                min_protocol: MIN_PROTOCOL,
                fnox_version: env!("CARGO_PKG_VERSION").to_string(),
                pid: std::process::id(),
            })
        }
        Request::ResolveEnv(req) => {
            if !protocol_supported(req.protocol) {
                return Ok(unsupported_protocol());
            }
            let _guard = request_lock.lock().await;
            let _env = EnvOverlay::apply(&req.env)?;
            let _cwd = CwdGuard::change_to(&req.cwd)?;
            apply_request_settings(
                req.age_key_file.clone(),
                req.profile.clone(),
                req.if_missing.clone(),
                req.no_defaults,
                false,
            );
            let config = Config::load_smart(&req.config)?;
            // As `fnox env` does, so an unknown profile is an error here and
            // the CLI fallback reports it, rather than an empty hit.
            config.validate_profiles(&req.profile, None)?;
            let env_override = daemon_env_override(&|k| crate::env::var(k).ok());
            resolve_env_response(&config, &req, env_override, &state).await
        }
        Request::Status => {
            let mut state = state.lock().await;
            let entries = state.entries();
            Ok(Response::Status {
                pid: std::process::id(),
                cached_entries: entries.len(),
                entries,
            })
        }
        Request::Clear => {
            let _guard = request_lock.lock().await;
            state.lock().await.clear(Vec::new());
            Ok(Response::Ok)
        }
        Request::ClearKeys { keys } => {
            let _guard = request_lock.lock().await;
            if !keys.is_empty() {
                state.lock().await.clear(keys);
            }
            Ok(Response::Ok)
        }
        Request::Shutdown => {
            let _guard = request_lock.lock().await;
            Ok(Response::Ok)
        }
        Request::StoreResolved(req) => {
            let _guard = request_lock.lock().await;
            let _env = EnvOverlay::apply(&req.request.env)?;
            let _cwd = CwdGuard::change_to(&req.request.cwd)?;
            apply_request_settings(
                req.request.age_key_file.clone(),
                req.request.profile.clone(),
                req.request.if_missing.clone(),
                req.request.no_defaults,
                req.request.non_interactive,
            );
            let config = Config::load_smart(&req.request.config)?;
            let all_secrets = config.get_secrets(&req.request.profile)?;
            let requested = req.request.keys.iter().cloned().collect::<HashSet<_>>();
            let secrets: IndexMap<String, SecretConfig> = all_secrets
                .into_iter()
                .filter(|(key, sc)| {
                    requested.contains(key)
                        && (req.request.include_all_modes || sc.env_mode().in_shell())
                })
                .collect();
            store_resolved_values(
                &config,
                &req.request.profile,
                &secrets,
                &req.request,
                &req.fingerprint,
                req.epoch,
                req.values,
                state,
            )
            .await?;
            Ok(Response::Ok)
        }
        Request::ResolveBatch(req) => {
            // The deadline starts now, so waiting for the lock counts against it
            let timeout = req.timeout_ms.map(Duration::from_millis);
            fnox_core::read_timeout::scope(timeout, async move {
                let _guard = request_lock.lock().await;
                let _env = EnvOverlay::apply(&req.env)?;
                let _cwd = CwdGuard::change_to(&req.cwd)?;
                apply_request_settings(
                    req.age_key_file.clone(),
                    req.profile.clone(),
                    req.if_missing.clone(),
                    req.no_defaults,
                    req.non_interactive,
                );
                let config = Config::load_smart(&req.config)?;
                let all_secrets = config.get_secrets(&req.profile)?;
                let requested = req.keys.iter().cloned().collect::<HashSet<_>>();
                let secrets: IndexMap<String, SecretConfig> = all_secrets
                    .into_iter()
                    .filter(|(key, sc)| {
                        requested.contains(key)
                            && (req.include_all_modes || sc.env_mode().in_shell())
                    })
                    .collect();
                if let Some(foreground) =
                    foreground_resolution_if_needed(&config, &req.profile, &secrets, &req, &state)
                        .await?
                {
                    return Ok(Response::ResolveInForeground {
                        fingerprint: foreground.fingerprint,
                        cached_values: foreground.cached_values,
                        keys: foreground.keys,
                        epoch: Some(foreground.epoch),
                        cache_misses: foreground.cache_misses,
                    });
                }
                let ((values, cached, warnings, cache_misses, fallbacks), default_inputs) =
                    resolve_with_default_inputs(
                        &config,
                        &req.profile,
                        secrets.clone(),
                        &req,
                        state,
                        ReadKind::Batch,
                    )
                    .await?;
                audit_reads(
                    &config,
                    &req.profile,
                    &req.purpose,
                    &req.config,
                    &secrets,
                    &values,
                    &cached,
                );
                Ok(Response::Resolved {
                    values,
                    warnings,
                    cache_misses,
                    default_inputs,
                    fallbacks,
                })
            })
            .await
        }
        Request::ResolveOne(req) => {
            // The deadline starts now, so waiting for the lock counts against it
            let timeout = req.timeout_ms.map(Duration::from_millis);
            fnox_core::read_timeout::scope(timeout, async move {
                let _guard = request_lock.lock().await;
                let _env = EnvOverlay::apply(&req.env)?;
                let _cwd = CwdGuard::change_to(&req.cwd)?;
                apply_request_settings(
                    req.age_key_file.clone(),
                    req.profile.clone(),
                    req.if_missing.clone(),
                    req.no_defaults,
                    req.non_interactive,
                );
                let config = Config::load_smart(&req.config)?;
                let Some(mut secret_config) = config.get_secret(&req.profile, &req.key)?.cloned()
                else {
                    return Ok(Response::Resolved {
                        values: [(req.key, None)].into_iter().collect(),
                        warnings: Vec::new(),
                        cache_misses: Vec::new(),
                        default_inputs: Vec::new(),
                        fallbacks: Vec::new(),
                    });
                };
                // StoreResolved keys the cache on `get_secrets()`, which applies the
                // top-level `env` default. Do the same here so the keys match.
                config.apply_env_default(&mut secret_config);
                let batch_req = ResolveBatchRequest {
                    cwd: req.cwd,
                    config: req.config,
                    profile: req.profile,
                    age_key_file: req.age_key_file,
                    if_missing: req.if_missing,
                    no_defaults: req.no_defaults,
                    non_interactive: req.non_interactive,
                    purpose: req.purpose,
                    keys: vec![req.key.clone()],
                    include_all_modes: true,
                    env: req.env,
                    timeout_ms: req.timeout_ms,
                    lenient: false,
                    fallbacks: req.fallbacks,
                };
                let secrets = [(req.key, secret_config)].into_iter().collect();
                if let Some(foreground) = foreground_resolution_if_needed(
                    &config,
                    &batch_req.profile,
                    &secrets,
                    &batch_req,
                    &state,
                )
                .await?
                {
                    return Ok(Response::ResolveInForeground {
                        fingerprint: foreground.fingerprint,
                        cached_values: foreground.cached_values,
                        keys: foreground.keys,
                        epoch: Some(foreground.epoch),
                        cache_misses: foreground.cache_misses,
                    });
                }
                let ((values, cached, warnings, cache_misses, fallbacks), default_inputs) =
                    resolve_with_default_inputs(
                        &config,
                        &batch_req.profile,
                        secrets.clone(),
                        &batch_req,
                        state,
                        ReadKind::Single,
                    )
                    .await?;
                audit_reads(
                    &config,
                    &batch_req.profile,
                    &batch_req.purpose,
                    &batch_req.config,
                    &secrets,
                    &values,
                    &cached,
                );
                Ok(Response::Resolved {
                    values,
                    warnings,
                    cache_misses,
                    default_inputs,
                    fallbacks,
                })
            })
            .await
        }
    }
}

fn protocol_supported(protocol: u32) -> bool {
    (MIN_PROTOCOL..=u32::from(WIRE_VERSION)).contains(&protocol)
}

fn unsupported_protocol() -> Response {
    Response::UnsupportedProtocol {
        min: MIN_PROTOCOL,
        max: u32::from(WIRE_VERSION),
    }
}

/// Answers a `resolve_env` request from the cache alone. Never calls a provider.
///
/// - `Disabled` unless the config, or `env_override` (`FNOX_DAEMON`), enables
///   the daemon.
/// - `EnvRejected` for keys that `fnox env` would reject.
/// - `EnvMiss` when a lease is selected (leases never go through the daemon)
///   or any root is not cached. A secret that resolved to nothing is never
///   cached, so it always misses.
/// - Otherwise `Env`, the document `fnox env --json` would print.
async fn resolve_env_response(
    config: &Config,
    req: &ResolveEnvRequest,
    env_override: Option<bool>,
    state: &std::sync::Arc<Mutex<DaemonState>>,
) -> Result<Response> {
    if !daemon_enabled(config, env_override) {
        return Ok(Response::Disabled);
    }
    let secrets = config.get_secrets(&req.profile)?;
    let leases = config.get_leases(&req.profile)?;
    let roots = match &req.keys {
        Some(keys) => child_env::Roots::Keys(keys),
        None => child_env::Roots::Scope,
    };
    let sel = match child_env::select(&secrets, &leases, req.scope, roots) {
        Ok(sel) => sel,
        Err(rejection) => return Ok(Response::EnvRejected(rejection)),
    };
    if !sel.leases.is_empty() {
        let mut keys: Vec<String> = Vec::new();
        match &sel.requested {
            Some(requested) => keys.extend(
                requested
                    .iter()
                    .filter(|key| !sel.roots.contains(key))
                    .cloned(),
            ),
            None => {
                for lease in sel.leases.iter().filter_map(|name| leases.get(name)) {
                    for key in lease.produced_env_vars() {
                        if !keys.iter().any(|existing| existing == key) {
                            keys.push(key.to_string());
                        }
                    }
                }
            }
        }
        return Ok(Response::EnvMiss { keys });
    }

    let purpose = child_env::scope_purpose(req.scope).as_str();
    let fingerprints = lookup_fingerprints(
        config,
        &req.env,
        req.age_key_file.as_deref(),
        req.if_missing.as_deref(),
    )?;
    let providers = config.get_providers(&req.profile)?;
    let default_provider = cache_policy_default_provider(config, &req.profile, &providers);
    let mut resolved = IndexMap::new();
    let mut misses = Vec::new();
    {
        let mut state = state.lock().await;
        for key in &sel.roots {
            let cached = secrets.get(key).and_then(|secret| {
                if !secret_is_cacheable(&providers, default_provider, secret, purpose) {
                    return None;
                }
                state.get_first(fingerprints.iter().map(|fingerprint| {
                    cache_key(
                        fingerprint,
                        &req.profile,
                        key,
                        secret,
                        req.no_defaults,
                        cache_purpose(config, purpose),
                    )
                }))
            });
            match cached {
                Some(value) => {
                    resolved.insert(key.clone(), Some(value));
                }
                None => misses.push(key.clone()),
            }
        }
    }
    if !misses.is_empty() {
        return Ok(Response::EnvMiss { keys: misses });
    }

    let read: IndexMap<String, SecretConfig> = sel
        .roots
        .iter()
        .filter_map(|key| secrets.get(key).map(|s| (key.clone(), s.clone())))
        .collect();
    let cached: HashSet<String> = sel.roots.iter().cloned().collect();
    audit_reads(
        config,
        &req.profile,
        purpose,
        &req.config,
        &read,
        &resolved,
        &cached,
    );

    let env = child_env::assemble(
        req.scope,
        &secrets,
        &leases,
        &sel,
        &resolved,
        &IndexMap::new(),
        Vec::new(),
    );
    Ok(Response::Env {
        document: child_env::env_document(req.scope, req.profile.clone(), env),
    })
}

fn secret_is_cacheable(
    providers: &IndexMap<String, ProviderConfig>,
    default_provider: Option<&str>,
    secret: &SecretConfig,
    purpose: &str,
) -> bool {
    purpose != Purpose::Check.as_str()
        && secret.daemon_cache.unwrap_or(true)
        && provider_daemon_cache_enabled(providers, default_provider, secret)
}

struct ForegroundResolution {
    fingerprint: String,
    cached_values: IndexMap<String, Option<String>>,
    keys: Vec<String>,
    epoch: u64,
    cache_misses: Vec<String>,
}

async fn foreground_resolution_if_needed(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    req: &ResolveBatchRequest,
    state: &std::sync::Arc<Mutex<DaemonState>>,
) -> Result<Option<ForegroundResolution>> {
    if req.non_interactive || secrets.is_empty() {
        return Ok(None);
    }

    let fingerprints = lookup_fingerprints(
        config,
        &req.env,
        req.age_key_file.as_deref(),
        req.if_missing.as_deref(),
    )?;
    let parts = key_parts(
        config,
        req.age_key_file.as_deref(),
        req.if_missing.as_deref(),
        req.no_defaults,
        &req.purpose,
    )?;
    let providers = config.get_providers(profile)?;
    let default_provider = cache_policy_default_provider(config, profile, &providers);
    let mut state = state.lock().await;
    let mut cached_values = IndexMap::new();
    let mut keys = Vec::new();
    let mut missed = Vec::new();
    for (key, secret) in secrets {
        if secret_is_cacheable(&providers, default_provider, secret, &req.purpose) {
            // Reject a bad TTL now, not after the user has already been prompted.
            cache_ttls(config, &providers, default_provider, secret)?;
        }
        if secret_is_cacheable(&providers, default_provider, secret, &req.purpose)
            && let Some(value) = state.get_first(fingerprints.iter().map(|fingerprint| {
                cache_key(
                    fingerprint,
                    profile,
                    key,
                    secret,
                    req.no_defaults,
                    cache_purpose(config, &req.purpose),
                )
            }))
        {
            cached_values.insert(key.clone(), Some(value));
        } else {
            if secret_is_cacheable(&providers, default_provider, secret, &req.purpose) {
                missed.push(key.clone());
            }
            keys.push(key.clone());
        }
    }
    if keys.is_empty() {
        Ok(None)
    } else {
        let cache_misses = state.explain_misses(&missed, profile, &parts);
        // What the client checks its own view of the config against
        let fingerprint = request_fingerprint(
            config,
            &req.env,
            req.age_key_file.as_deref(),
            req.if_missing.as_deref(),
        )?;
        Ok(Some(ForegroundResolution {
            fingerprint,
            cached_values,
            keys,
            epoch: state.epoch,
            cache_misses,
        }))
    }
}

#[allow(clippy::too_many_arguments)]
async fn store_resolved_values(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    req: &ResolveBatchRequest,
    expected_fingerprint: &str,
    epoch: Option<u64>,
    mut values: IndexMap<String, Option<String>>,
    state: std::sync::Arc<Mutex<DaemonState>>,
) -> Result<()> {
    let fingerprint = request_fingerprint(
        config,
        &req.env,
        req.age_key_file.as_deref(),
        req.if_missing.as_deref(),
    )?;
    if fingerprint != expected_fingerprint {
        tracing::debug!("config changed during foreground resolution; skipping daemon cache fill");
        return Ok(());
    }
    let Some(own) = lookup_fingerprints(
        config,
        &req.env,
        req.age_key_file.as_deref(),
        req.if_missing.as_deref(),
    )?
    .into_iter()
    .next() else {
        return Ok(());
    };

    let parts = key_parts(
        config,
        req.age_key_file.as_deref(),
        req.if_missing.as_deref(),
        req.no_defaults,
        &req.purpose,
    )?;
    let providers = config.get_providers(profile)?;
    let default_provider = cache_policy_default_provider(config, profile, &providers);
    let mut state = state.lock().await;
    for (key, secret) in secrets {
        if epoch.is_some_and(|epoch| state.cleared_since(key, epoch)) {
            tracing::debug!("{key} was cleared during foreground resolution; not caching it");
            continue;
        }
        if secret_is_cacheable(&providers, default_provider, secret, &req.purpose)
            && let Some(Some(value)) = values.swap_remove(key)
        {
            let cache_key = cache_key(
                &own,
                profile,
                key,
                secret,
                req.no_defaults,
                cache_purpose(config, &req.purpose),
            );
            let ttls = cache_ttls(config, &providers, default_provider, secret)?;
            state.insert(cache_key, value, profile, &req.purpose, parts.clone(), ttls);
        }
    }
    Ok(())
}

fn apply_request_settings(
    age_key_file: Option<PathBuf>,
    profile: Vec<String>,
    if_missing: Option<String>,
    no_defaults: bool,
    non_interactive: bool,
) {
    crate::settings::Settings::set_cli_snapshot(crate::settings::CliSnapshot {
        age_key_file,
        profile,
        if_missing,
        no_defaults,
    });
    crate::env::set_non_interactive(non_interactive);
}

/// Resolve cache misses while making cached dependency values available to providers.
#[cfg(test)]
async fn resolve_with_cache(
    config: &Config,
    profile: &[String],
    secrets: IndexMap<String, SecretConfig>,
    req: &ResolveBatchRequest,
    state: std::sync::Arc<Mutex<DaemonState>>,
) -> Result<IndexMap<String, Option<String>>> {
    Ok(
        resolve_with_cache_tracking(config, profile, secrets, req, state, ReadKind::Batch)
            .await?
            .0,
    )
}

/// How the daemon resolves what its cache does not hold.
#[derive(Clone, Copy)]
enum ReadKind {
    /// Many secrets, where `if_missing` covers a provider failure.
    Batch,
    /// One secret, where a provider failure is an error whatever its
    /// `if_missing`, as in a read without the daemon.
    Single,
}

/// [`resolve_with_cache_tracking`], also returning the names the client needs to
/// know a `default` read.
async fn resolve_with_default_inputs(
    config: &Config,
    profile: &[String],
    secrets: IndexMap<String, SecretConfig>,
    req: &ResolveBatchRequest,
    state: std::sync::Arc<Mutex<DaemonState>>,
    kind: ReadKind,
) -> Result<(CacheTrackedValues, Vec<String>)> {
    let resolve = resolve_with_cache_tracking(config, profile, secrets, req, state, kind);
    let (resolved, inputs) = crate::secret_resolver::collect_default_inputs(resolve).await;
    Ok((resolved?, inputs.into_iter().collect()))
}

/// Values, the names served from the cache, warnings and cache misses.
type CacheTrackedValues = (
    IndexMap<String, Option<String>>,
    HashSet<String>,
    Vec<ResolveWarning>,
    Vec<String>,
    Vec<String>,
);

/// As [`resolve_with_cache`], also returning the names served from the cache.
async fn resolve_with_cache_tracking(
    config: &Config,
    profile: &[String],
    secrets: IndexMap<String, SecretConfig>,
    req: &ResolveBatchRequest,
    state: std::sync::Arc<Mutex<DaemonState>>,
    kind: ReadKind,
) -> Result<CacheTrackedValues> {
    let fingerprints = lookup_fingerprints(
        config,
        &req.env,
        req.age_key_file.as_deref(),
        req.if_missing.as_deref(),
    )?;
    let parts = key_parts(
        config,
        req.age_key_file.as_deref(),
        req.if_missing.as_deref(),
        req.no_defaults,
        &req.purpose,
    )?;
    let providers = config.get_providers(profile)?;
    let default_provider = cache_policy_default_provider(config, profile, &providers);
    let mut results = IndexMap::new();
    let mut misses = IndexMap::new();
    let mut miss_keys = HashMap::new();
    let mut cached_keys = HashSet::new();
    let mut missed = Vec::new();
    let cache_misses;

    {
        let mut state = state.lock().await;
        for (key, secret) in &secrets {
            let cacheable = secret_is_cacheable(&providers, default_provider, secret, &req.purpose);
            if cacheable {
                let lookup = |fingerprint: &String| {
                    cache_key(
                        fingerprint,
                        profile,
                        key,
                        secret,
                        req.no_defaults,
                        cache_purpose(config, &req.purpose),
                    )
                };
                if let Some(value) = state.get_first(fingerprints.iter().map(lookup)) {
                    results.insert(key.clone(), Some(value));
                    cached_keys.insert(key.clone());
                    continue;
                }
                missed.push(key.clone());
                // The first is the request's own, where its value is stored
                miss_keys.extend(fingerprints.first().map(|own| (key.clone(), lookup(own))));
            }
            misses.insert(key.clone(), secret.clone());
        }
        cache_misses = state.explain_misses(&missed, profile, &parts);
    }

    let mut warnings = Vec::new();
    let mut fell_back = Vec::new();
    if !misses.is_empty() {
        // The daemon's stderr is not the user's, so the warnings resolution
        // would print go back to the client instead.
        let resolve = async {
            match kind {
                ReadKind::Batch => {
                    resolve_secrets_batch_with_pre_resolved(config, profile, &misses, &results)
                        .await
                }
                ReadKind::Single => {
                    let mut resolved = IndexMap::new();
                    for (key, secret) in &misses {
                        let value = Box::pin(crate::secret_resolver::resolve_secret(
                            config, profile, key, secret,
                        ))
                        .await?;
                        resolved.insert(key.clone(), value);
                    }
                    Ok(resolved)
                }
            }
        };
        // Boxed to keep it off the stack of the task that runs the request
        let collected = crate::secret_resolver::collect_problems(req.lenient, Box::pin(resolve));
        let (((resolved, problems), incomplete), fallbacks) =
            crate::secret_resolver::collect_fallbacks_after(
                req.fallbacks.iter().cloned().collect(),
                crate::secret_resolver::collect_incomplete_defaults(collected),
            )
            .await;
        fell_back = fallbacks.iter().cloned().collect();
        let resolved = match resolved {
            Ok(resolved) => resolved,
            // The client gets only the error's text, so it carries the
            // warnings for the other secrets too.
            Err(error) if !problems.is_empty() => {
                let mut message = error.to_string();
                for problem in &problems {
                    message.push_str("\nWarning: ");
                    message.push_str(&problem.message);
                }
                return Err(FnoxError::Daemon(message));
            }
            Err(error) => return Err(error),
        };
        // A lenient batch carries on past a failure that would reject any
        // other. Nothing from it is cached, as nothing would be then: a value
        // may have been read without what failed
        let rejected_unless_lenient = problems.iter().any(|problem| problem.fatal);
        warnings = problems
            .into_iter()
            .map(|problem| ResolveWarning {
                key: problem.key,
                detail: problem.detail,
                message: problem.message,
            })
            .collect();
        let mut state = state.lock().await;
        for (key, value) in resolved {
            // A `default` that covered a failed read is not cached, nor is one
            // built from it. A fallback used because a read timed out neither
            if let Some(cache_key) = miss_keys.remove(&key)
                && !fallbacks.contains(&key)
                && !incomplete.contains(&key)
                && !rejected_unless_lenient
                && !fnox_core::read_timeout::fired()
                && let Some(value) = &value
                && let Some(secret) = secrets.get(&key)
            {
                let ttls = cache_ttls(config, &providers, default_provider, secret)?;
                state.insert(
                    cache_key,
                    value.clone(),
                    profile,
                    &req.purpose,
                    parts.clone(),
                    ttls,
                );
            }
            results.insert(key, value);
        }
    }

    let mut ordered = IndexMap::new();
    for key in secrets.keys() {
        if let Some(value) = results.swap_remove(key) {
            ordered.insert(key.clone(), value);
        }
    }
    Ok((ordered, cached_keys, warnings, cache_misses, fell_back))
}

/// Prints, on the client, the warnings the daemon hit while resolving.
fn relay_warnings(warnings: Vec<ResolveWarning>) {
    for warning in warnings {
        crate::secret_resolver::relay_problem(crate::secret_resolver::ResolutionProblem {
            key: warning.key,
            detail: warning.detail,
            message: warning.message,
            // The daemon answered, so this did not fail the resolution
            fatal: false,
        });
    }
}

fn cache_policy_default_provider<'a>(
    config: &'a Config,
    profile: &[String],
    providers: &'a IndexMap<String, ProviderConfig>,
) -> Option<&'a str> {
    let profile = config
        .resolve_profiles(profile)
        .unwrap_or_else(|_| profile.to_vec());
    for p in profile.iter().filter(|p| *p != "default").rev() {
        if let Some(profile_config) = config.profiles.get(p)
            && let Some(default_provider) = profile_config.default_provider()
        {
            return Some(default_provider);
        }
    }

    config.default_provider().or_else(|| {
        if providers.len() == 1 {
            providers.keys().next().map(String::as_str)
        } else {
            None
        }
    })
}

fn secret_provider_name<'a>(
    default_provider: Option<&'a str>,
    secret: &'a SecretConfig,
) -> Option<&'a str> {
    if let Some(provider_name) = secret.provider() {
        Some(provider_name)
    } else if secret.value().is_some() {
        default_provider
    } else {
        None
    }
}

/// The TTLs for one secret's cache entry. Each timer comes from the secret,
/// else its provider, else `[daemon]`.
fn cache_ttls(
    config: &Config,
    providers: &IndexMap<String, ProviderConfig>,
    default_provider: Option<&str>,
    secret: &SecretConfig,
) -> Result<CacheTtls> {
    // A synced secret is read through its sync provider, so that provider's
    // timers come before the source provider's.
    let ttls_of = |name: Option<&str>| {
        name.and_then(|name| providers.get(name))
            .map_or((None, None), |provider| provider.daemon_cache_ttls())
    };
    let (sync_ttl, sync_max) = ttls_of(secret.sync.as_ref().map(|sync| sync.provider.as_str()));
    let (source_ttl, source_max) = ttls_of(secret_provider_name(default_provider, secret));
    let provider_ttl = sync_ttl.or(source_ttl);
    let provider_max = sync_max.or(source_max);
    let daemon = config.daemon.as_ref();
    let pick = |name: &str, own: Option<&str>, provider: Option<&str>, global: Option<&str>| {
        own.or(provider)
            .or(global)
            .map(|value| {
                parse_duration(value)
                    .map_err(|e| FnoxError::Config(format!("invalid {name} \"{value}\": {e}")))
            })
            .transpose()
    };
    Ok(CacheTtls {
        ttl: pick(
            "cache_ttl",
            secret.cache_ttl.as_deref(),
            provider_ttl,
            daemon.and_then(|d| d.cache_ttl.as_deref()),
        )?,
        max_ttl: pick(
            "max_cache_ttl",
            secret.max_cache_ttl.as_deref(),
            provider_max,
            daemon.and_then(|d| d.max_cache_ttl.as_deref()),
        )?,
    })
}

fn provider_daemon_cache_enabled(
    providers: &IndexMap<String, ProviderConfig>,
    default_provider: Option<&str>,
    secret: &SecretConfig,
) -> bool {
    let provider_name = secret_provider_name(default_provider, secret);

    let source_allows_cache = provider_name
        .and_then(|provider_name| providers.get(provider_name))
        .is_none_or(|provider| provider.daemon_cache_enabled());
    let sync_allows_cache = secret.sync.as_ref().is_none_or(|sync| {
        providers
            .get(&sync.provider)
            .is_none_or(|provider| provider.daemon_cache_enabled())
    });
    source_allows_cache && sync_allows_cache
}

fn shares_cache_across_commands(config: &Config) -> bool {
    config
        .daemon
        .as_ref()
        .and_then(|daemon| daemon.share_across_commands)
        .unwrap_or(false)
}

/// Whether a provider may read files that differ between worktrees, which the
/// cache key cannot see.
fn provider_reads_local_files(provider: &ProviderConfig) -> bool {
    let Ok(value) = serde_json::to_value(provider) else {
        return true;
    };
    let set = |field: &str| value.get(field).is_some_and(|v| !v.is_null());
    match value.get("type").and_then(|t| t.as_str()) {
        Some("plain") => set("file"),
        // Identity files named relative to the declaring config differ per worktree
        // Identity files and references resolve against the declaring config,
        // and merged layers may already have made them absolute, so any of
        // them can name a different file per worktree.
        Some("age") => set("key_file") || set("identities") || set("identity"),
        // The CLI falls back to the directory's `doppler setup` scope
        Some("doppler") => !(set("project") && set("config")),
        Some(
            "keepass" | "enpass" | "passage" | "password-store" | "foks" | "keeper-sm" | "lua",
        ) => true,
        _ => false,
    }
}

fn shares_cache_across_worktrees(config: &Config) -> bool {
    config
        .daemon
        .as_ref()
        .and_then(|daemon| daemon.share_across_worktrees)
        .unwrap_or(false)
        && !config
            .providers
            .values()
            .chain(config.profiles.values().flat_map(|p| p.providers.values()))
            .any(provider_reads_local_files)
}

/// `path` relative to the project directory when that is enabled and the path
/// lies inside it, so checkouts of one project spell it alike.
fn worktree_relative(config: &Config, path: &Path) -> PathBuf {
    if shares_cache_across_worktrees(config)
        && let Some(root) = &config.project_dir
    {
        let canonical = root.canonicalize().ok();
        for root in std::iter::once(root).chain(canonical.as_ref()) {
            if let Ok(rel) = path.strip_prefix(root) {
                return PathBuf::from("<project>").join(rel);
            }
        }
    }
    path.to_path_buf()
}

fn cache_purpose<'a>(config: &Config, purpose: &'a str) -> &'a str {
    if shares_cache_across_commands(config) {
        ""
    } else {
        purpose
    }
}

fn cache_key(
    fingerprint: &str,
    profile: &[String],
    key: &str,
    secret: &SecretConfig,
    no_defaults: bool,
    purpose: &str,
) -> CacheKey {
    let mut hasher = blake3::Hasher::new();
    let profile_str = profile.join(",");
    hasher.update(fingerprint.as_bytes());
    hasher.update(profile_str.as_bytes());
    hasher.update(no_defaults.to_string().as_bytes());
    hasher.update(key.as_bytes());
    hasher.update(purpose.as_bytes());
    hasher.update(serde_json::to_string(secret).unwrap_or_default().as_bytes());
    // Ciphertext loaded from a `source` file is not serialized, so hash it
    // separately: rotating the file must invalidate the cached value.
    if secret.source.is_some() {
        hasher.update(b"\0source\0");
        hasher.update(secret.value().unwrap_or_default().as_bytes());
    }
    CacheKey {
        secret: key.to_string(),
        hash: hasher.finalize().to_hex().to_string(),
    }
}

/// An `--if-missing` override as resolution reads it: any case, and anything
/// unrecognized means `warn`.
fn normalize_if_missing(if_missing: Option<&str>) -> Option<&'static str> {
    if_missing.map(|value| match value.to_lowercase().as_str() {
        "error" => "error",
        "ignore" => "ignore",
        _ => "warn",
    })
}

/// The policies whose cached values may serve a read under `if_missing`, its
/// own first. A value stored under a stricter override was resolved with every
/// dependency present, so a laxer read gets nothing it could not have resolved
/// itself. No override leaves each secret its own setting, which may be
/// `error`, so only an `error` entry is at least as strict.
fn accepted_if_missing(if_missing: Option<&'static str>) -> Vec<Option<&'static str>> {
    match if_missing {
        None => vec![None, Some("error")],
        Some("ignore") => vec![Some("ignore"), Some("warn"), Some("error")],
        Some("warn") => vec![Some("warn"), Some("error")],
        Some(own) => vec![Some(own)],
    }
}

/// The working directory and age key file path as the cache key holds them.
fn key_paths(
    config: &Config,
    age_key_file: Option<&Path>,
) -> Result<(Option<PathBuf>, Option<PathBuf>)> {
    let shared = shares_cache_across_commands(config) || uses_user_socket(config);
    if !shared && age_key_file.is_none() {
        return Ok((None, None));
    }
    // CwdGuard has already entered the caller's directory. Resolve its
    // physical path so that a symlinked spelling shares the same cache.
    let cwd = Path::new(".").canonicalize().map_err(|e| {
        FnoxError::Config(format!("Failed to resolve request working directory: {e}"))
    })?;
    let age_key_file = age_key_file.map(|path| cwd.join(path));
    let cwd = worktree_relative(config, &cwd);
    Ok((shared.then_some(cwd), age_key_file))
}

fn key_parts(
    config: &Config,
    age_key_file: Option<&Path>,
    if_missing: Option<&str>,
    no_defaults: bool,
    purpose: &str,
) -> Result<KeyParts> {
    let (cwd, age_key_file) = key_paths(config, age_key_file)?;
    let display = |path: PathBuf| path.display().to_string();
    Ok(KeyParts {
        cwd: cwd.map(display),
        if_missing: normalize_if_missing(if_missing),
        age_key_file: age_key_file.map(display),
        no_defaults,
        purpose: cache_purpose(config, purpose).to_string(),
    })
}

/// The fingerprints in the cache keys a read may be served from: its own, which
/// is also where its value is stored, then those of stricter `--if-missing`
/// overrides. Only the daemon sees these.
fn lookup_fingerprints(
    config: &Config,
    env: &[(String, String)],
    age_key_file: Option<&Path>,
    if_missing: Option<&str>,
) -> Result<Vec<String>> {
    // `FNOX_IF_MISSING` reaches the key as `if_missing`, the override the
    // client resolved from it and the flag.
    let env = env
        .iter()
        .filter(|(key, _)| key != "FNOX_IF_MISSING")
        .cloned()
        .collect::<Vec<_>>();
    let base = config_fingerprint(config, &env)?;
    let (cwd, age_key_file) = key_paths(config, age_key_file)?;
    Ok(accepted_if_missing(normalize_if_missing(if_missing))
        .into_iter()
        .map(|if_missing| {
            fingerprint_with(&base, cwd.as_deref(), age_key_file.as_deref(), if_missing)
        })
        .collect())
}

/// Tells a client and the daemon whether they resolve with the same config and
/// environment. It crosses the socket, and a daemon from an earlier release may
/// still be running after an upgrade, so its format must not change without a
/// new protocol version.
fn request_fingerprint(
    config: &Config,
    env: &[(String, String)],
    age_key_file: Option<&Path>,
    if_missing: Option<&str>,
) -> Result<String> {
    let base = config_fingerprint(config, env)?;
    let (cwd, age_key_file) = key_paths(config, age_key_file)?;
    Ok(fingerprint_with(
        &base,
        cwd.as_deref(),
        age_key_file.as_deref(),
        if_missing,
    ))
}

fn fingerprint_with(
    base: &str,
    cwd: Option<&Path>,
    age_key_file: Option<&Path>,
    if_missing: Option<&str>,
) -> String {
    if cwd.is_none() && age_key_file.is_none() && if_missing.is_none() {
        return base.to_string();
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(base.as_bytes());
    if let Some(cwd) = cwd {
        hasher.update(b"\0cwd\0");
        hasher.update(cwd.as_os_str().as_encoded_bytes());
    }
    if let Some(age_key_file) = age_key_file {
        hasher.update(b"\0age-key-file\0");
        hasher.update(age_key_file.as_os_str().as_encoded_bytes());
    }
    if let Some(if_missing) = if_missing {
        // A permissive request may have cached a value with missing dependencies.
        hasher.update(b"\0if-missing\0");
        hasher.update(if_missing.as_bytes());
    }
    hasher.finalize().to_hex().to_string()
}

/// A relative credentials path resolves against the working directory, so
/// checkouts holding different files there must not share entries: the
/// directory stays in the key when sharing across worktrees is on.
fn relative_credentials_cwd(config: &Config, env: &[(String, String)]) -> Option<PathBuf> {
    if !shares_cache_across_worktrees(config) {
        return None;
    }
    env.iter()
        // `FNOX_X` names the same path as `X`
        .any(
            |(key, value)| match key.strip_prefix("FNOX_").unwrap_or(key) {
                // A list of files
                "KUBECONFIG" => std::env::split_paths(value)
                    .any(|path| !path.as_os_str().is_empty() && path.is_relative()),
                "GOOGLE_APPLICATION_CREDENTIALS"
                | "AZURE_FEDERATED_TOKEN_FILE"
                | "AWS_SHARED_CREDENTIALS_FILE"
                | "AWS_CONFIG_FILE"
                | "AWS_WEB_IDENTITY_TOKEN_FILE"
                | "GNUPGHOME"
                | "GOPASS_HOMEDIR"
                | "PROTON_PASS_PASSWORD_FILE"
                | "PROTON_PASS_TOTP_FILE"
                | "PROTON_PASS_EXTRA_PASSWORD_FILE"
                | "PROTON_PASS_SESSION_DIR" => !Path::new(value).is_absolute(),
                _ => false,
            },
        )
        .then(|| Path::new(".").canonicalize().ok())
        .flatten()
}

fn config_fingerprint(config: &Config, env: &[(String, String)]) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    let mut paths = HashSet::new();
    for path in config.provider_sources.values() {
        paths.insert(path.clone());
    }
    for layer in config.provider_layers.values().chain(
        config
            .profiles
            .values()
            .flat_map(|p| p.provider_layers.values()),
    ) {
        paths.extend(layer.sources().cloned());
    }
    for path in config.secret_sources.values() {
        paths.insert(path.clone());
    }
    if let Some(path) = &config.default_provider_source {
        paths.insert(path.clone());
    }
    for profile in config.profiles.values() {
        paths.extend(profile.provider_sources.values().cloned());
        paths.extend(profile.secret_sources.values().cloned());
        if let Some(path) = &profile.default_provider_source {
            paths.insert(path.clone());
        }
    }
    if let Some(project_dir) = &config.project_dir {
        for name in crate::config::all_config_filenames(&[]) {
            let path = project_dir.join(name);
            if path.exists() {
                paths.insert(path);
            }
        }
    }
    // Order by the spelling that is hashed, so checkouts at different
    // locations hash the same files in the same order.
    let mut paths: Vec<_> = paths
        .into_iter()
        .map(|path| (worktree_relative(config, &path), path))
        .collect();
    paths.sort();
    // The content each file had when this config parsed it, not as it is
    // now: a client that resolves with this config must not store its values
    // under the fingerprint of an edit it never saw.
    for (spelled, path) in paths {
        hasher.update(spelled.to_string_lossy().as_bytes());
        match config.loaded_file_digest(&path) {
            Some(digest) => hasher.update(digest.as_bytes()),
            // A file this config didn't parse counts only by being there
            None => hasher.update(b"\0not loaded\0"),
        };
    }
    // Ciphertext kept in `source` files is not part of any config file hashed
    // above, so a rotation must change the fingerprint too.
    let mut sourced: Vec<(&str, &str)> = Vec::new();
    for (key, secret) in config
        .secrets
        .iter()
        .chain(config.profiles.values().flat_map(|p| p.secrets.iter()))
    {
        if secret.source.is_some() {
            sourced.push((key.as_str(), secret.value().unwrap_or_default()));
        }
    }
    sourced.sort();
    for (key, value) in sourced {
        hasher.update(b"source\0");
        hasher.update(key.as_bytes());
        hasher.update(b"\0");
        hasher.update(value.as_bytes());
    }
    // Entries copy their TTLs when stored, and `[daemon]` may live in a file the
    // sources above do not cover, such as the global config. Changing a
    // timer must not leave older entries on the old limits.
    if let Some(daemon) = &config.daemon {
        hasher.update(b"cache_ttl");
        hasher.update(daemon.cache_ttl.as_deref().unwrap_or("").as_bytes());
        hasher.update(b"max_cache_ttl");
        hasher.update(daemon.max_cache_ttl.as_deref().unwrap_or("").as_bytes());
    }
    if let Some(cwd) = relative_credentials_cwd(config, env) {
        hasher.update(b"\0credentials-cwd\0");
        hasher.update(cwd.as_os_str().as_encoded_bytes());
    }
    let mut env = env.to_vec();
    env.sort_by(|a, b| a.0.cmp(&b.0));
    for (key, value) in env {
        if key.starts_with("FNOX_") || provider_env_key(&key) {
            hasher.update(key.as_bytes());
            hasher.update(value.as_bytes());
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn provider_env_key(key: &str) -> bool {
    matches!(
        key,
        "AWS_ACCESS_KEY_ID"
            | "AWS_SECRET_ACCESS_KEY"
            | "AWS_SESSION_TOKEN"
            | "AWS_PROFILE"
            | "AWS_SHARED_CREDENTIALS_FILE"
            | "AWS_CONFIG_FILE"
            | "AWS_WEB_IDENTITY_TOKEN_FILE"
            | "AWS_ROLE_ARN"
            | "AWS_REGION"
            | "AWS_DEFAULT_REGION"
            | "OP_SERVICE_ACCOUNT_TOKEN"
            | "BW_SESSION"
            | "BWS_ACCESS_TOKEN"
            | "VAULT_TOKEN"
            | "VAULT_ADDR"
            | "GOOGLE_APPLICATION_CREDENTIALS"
            | "AZURE_CLIENT_ID"
            | "AZURE_CLIENT_SECRET"
            | "AZURE_TENANT_ID"
            | "AZURE_FEDERATED_TOKEN_FILE"
            | "ENPASS_PASSWORD"
            | "INFISICAL_TOKEN"
            | "INFISICAL_CLIENT_ID"
            | "INFISICAL_CLIENT_SECRET"
            | "INFISICAL_API_URL"
            | "KEEPASS_PASSWORD"
            | "PASSWORDSTATE_API_KEY"
            | "PROTON_PASS_PASSWORD"
            | "PROTON_PASS_TOTP"
            | "PROTON_PASS_EXTRA_PASSWORD"
            | "PROTON_PASS_PASSWORD_FILE"
            | "PROTON_PASS_TOTP_FILE"
            | "PROTON_PASS_EXTRA_PASSWORD_FILE"
            | "PROTON_PASS_PERSONAL_ACCESS_TOKEN"
            | "PROTON_PASS_AGENT_REASON"
            | "PROTON_PASS_SESSION_DIR"
            | "PROTON_PASS_KEY_PROVIDER"
            | "PROTON_PASS_ENCRYPTION_KEY"
            | "PROTON_PASS_LINUX_KEYRING"
            | "DOPPLER_TOKEN"
            | "FOKS_BOT_TOKEN"
            | "FOKS_HOME"
            | "FOKS_HOST"
            | "GNUPGHOME"
            | "GOPASS_CONFIG_NOWRAP"
            | "GOPASS_HOMEDIR"
            | "KSM_CONFIG"
            | "KSM_TOKEN"
            | "KUBECONFIG"
            | "PASSAGE_DIR"
            | "PASSAGE_IDENTITIES_FILE"
            | "PASSWORD_STORE_DIR"
            | "PASSWORD_STORE_GPG_OPTS"
            | "VAULT_NAMESPACE"
    )
}

fn socket_path(cli: &Cli) -> PathBuf {
    management_socket_paths(cli).0
}

fn management_socket_paths(cli: &Cli) -> (PathBuf, Option<PathBuf>) {
    let ctx = ResolveContext::from_cli(cli);
    match Config::load_smart(&cli.config) {
        Ok(config) => (
            socket_path_for_context(&ctx, uses_user_socket(&config)),
            None,
        ),
        Err(_) => (
            socket_path_for_context(&ctx, false),
            Some(socket_path_for_context(&ctx, true)),
        ),
    }
}

fn socket_path_for_context(ctx: &ResolveContext, user_socket: bool) -> PathBuf {
    let runtime = RuntimeEnv::from_process();
    if user_socket {
        user_socket_path(&runtime)
    } else {
        ctx.socket_key().socket_path(&runtime)
    }
}

fn user_socket_path(runtime: &RuntimeEnv) -> PathBuf {
    SocketKey::user_socket_path(runtime, &crate::env::FNOX_CONFIG_DIR)
}

#[cfg(unix)]
pub(crate) fn prepare_socket_path(path: &Path) -> Result<()> {
    let Some(parent) = path.parent() else {
        return Err(FnoxError::Config("Invalid daemon socket path".to_string()));
    };
    // The default fallback lives under the temp dir; the hashed fallback for
    // an overlong path always lives under `/tmp`, which is not the temp dir on macOS.
    let uid = current_uid();
    let user_dirs = [
        RuntimeEnv::from_process()
            .tmpdir
            .join(format!("fnox-{uid}")),
        PathBuf::from("/tmp").join(format!("fnox-{uid}")),
    ];
    let create_error =
        |e: std::io::Error| FnoxError::Config(format!("Failed to create daemon runtime dir: {e}"));
    if let Some(temp_user_dir) = user_dirs.iter().find(|dir| parent.starts_with(dir)) {
        // /tmp is world-writable: make and vet the per-user directory itself
        // (not a symlink, ours, 0700) before creating anything beneath it.
        use std::os::unix::fs::DirBuilderExt;
        if let Some(root) = temp_user_dir.parent() {
            std::fs::create_dir_all(root).map_err(create_error)?;
        }
        match std::fs::DirBuilder::new().mode(0o700).create(temp_user_dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(create_error(e)),
        }
        reject_symlink(temp_user_dir)?;
        secure_runtime_component(temp_user_dir)?;
        std::fs::create_dir_all(parent).map_err(create_error)?;
        if let Some(hash_dir) = parent.parent()
            && hash_dir != temp_user_dir
            && hash_dir.starts_with(temp_user_dir)
        {
            reject_symlink(hash_dir)?;
            secure_runtime_component(hash_dir)?;
        }
    } else {
        std::fs::create_dir_all(parent).map_err(create_error)?;
    }
    secure_runtime_component(parent)
}

/// Refuse a symlink where a directory we own should be: `metadata` and
/// `set_permissions` would follow it to somewhere else.
#[cfg(unix)]
fn reject_symlink(path: &Path) -> Result<()> {
    let metadata = std::fs::symlink_metadata(path).map_err(|e| {
        FnoxError::Config(format!(
            "Failed to inspect daemon runtime dir {}: {e}",
            path.display()
        ))
    })?;
    if metadata.file_type().is_symlink() {
        return Err(FnoxError::Config(format!(
            "Daemon runtime dir {} is a symlink",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
fn secure_runtime_component(path: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let metadata = std::fs::metadata(path).map_err(|e| {
        FnoxError::Config(format!(
            "Failed to inspect daemon runtime dir {}: {e}",
            path.display()
        ))
    })?;
    if !metadata.is_dir() {
        return Err(FnoxError::Config(format!(
            "Daemon runtime path {} is not a directory",
            path.display()
        )));
    }
    if metadata.uid() != current_uid() {
        return Err(FnoxError::Config(format!(
            "Daemon runtime dir {} is not owned by the current user",
            path.display()
        )));
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
        FnoxError::Config(format!(
            "Failed to secure daemon runtime dir {}: {e}",
            path.display()
        ))
    })
}

#[cfg(unix)]
pub(crate) fn set_socket_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(|e| {
        FnoxError::Config(format!(
            "Failed to secure daemon socket {}: {e}",
            path.display()
        ))
    })
}

#[cfg(unix)]
fn verify_peer(stream: &UnixStream) -> Result<()> {
    fnox_client::peer::verify_peer(stream.as_raw_fd()).map_err(|e| FnoxError::Config(e.to_string()))
}

#[cfg(windows)]
fn verify_peer(stream: &NamedPipeServer) -> Result<()> {
    fnox_client::peer::verify_pipe_client(stream.as_raw_handle())
        .map_err(|e| FnoxError::Config(e.to_string()))
}

#[cfg(unix)]
fn current_uid() -> u32 {
    fnox_client::peer::current_euid()
}

/// The daemon's environment while it serves one request: the client's, with
/// the daemon's own restored on drop.
///
/// Names and values are `OsString` because the daemon may have inherited a
/// variable that is not valid UTF-8; the client leaves those out of its
/// request, so the overlay removes them and puts them back byte for byte.
struct EnvOverlay {
    previous: Vec<(OsString, Option<OsString>)>,
}

impl EnvOverlay {
    fn apply(env: &[(String, String)]) -> Result<Self> {
        let incoming = env
            .iter()
            .map(|(key, _)| OsStr::new(key.as_str()))
            .collect::<HashSet<_>>();
        let mut touched = env
            .iter()
            .map(|(key, _)| OsString::from(key))
            .collect::<HashSet<_>>();
        for (key, _) in std::env::vars_os() {
            if !incoming.contains(key.as_os_str()) {
                touched.insert(key);
            }
        }
        let previous = touched
            .iter()
            .map(|key| (key.clone(), std::env::var_os(key)))
            .collect::<Vec<_>>();
        for key in touched {
            if !incoming.contains(key.as_os_str()) {
                crate::env::remove_var(key);
            }
        }
        for (key, value) in env {
            crate::env::set_var(key, value);
        }
        Ok(Self { previous })
    }
}

impl Drop for EnvOverlay {
    fn drop(&mut self) {
        for (key, value) in self.previous.drain(..).rev() {
            match value {
                Some(value) => crate::env::set_var(key, value),
                None => crate::env::remove_var(key),
            }
        }
    }
}

struct CwdGuard {
    previous: PathBuf,
}

impl CwdGuard {
    fn change_to(path: &Path) -> Result<Self> {
        let previous = std::env::current_dir()
            .map_err(|e| FnoxError::Config(format!("Failed to get current directory: {e}")))?;
        std::env::set_current_dir(path).map_err(|e| {
            FnoxError::Config(format!(
                "Failed to switch daemon request cwd to {}: {e}",
                path.display()
            ))
        })?;
        Ok(Self { previous })
    }
}

impl Drop for CwdGuard {
    fn drop(&mut self) {
        let _ = std::env::set_current_dir(&self.previous);
    }
}

pub fn parse_duration(value: &str) -> Result<Duration> {
    let value = value.trim();
    if value.is_empty() {
        return Err(FnoxError::Config("duration must not be empty".to_string()));
    }

    let mut total_secs = 0_u64;
    let mut current_num = String::new();
    for c in value.chars() {
        if c.is_ascii_digit() {
            current_num.push(c);
            continue;
        }
        let amount = current_num
            .parse::<u64>()
            .map_err(|_| FnoxError::Config(format!("Invalid duration: {value}")))?;
        current_num.clear();
        let multiplier = match c {
            's' => 1,
            'm' => 60,
            'h' => 60 * 60,
            'd' => 60 * 60 * 24,
            _ => {
                return Err(FnoxError::Config(format!(
                    "Invalid duration unit '{c}' in '{value}'. Use s, m, h, or d"
                )));
            }
        };
        let seconds = amount
            .checked_mul(multiplier)
            .ok_or_else(|| FnoxError::Config(format!("Duration is too large: {value}")))?;
        total_secs = total_secs
            .checked_add(seconds)
            .ok_or_else(|| FnoxError::Config(format!("Duration is too large: {value}")))?;
    }

    if !current_num.is_empty() {
        let seconds = current_num
            .parse::<u64>()
            .map_err(|_| FnoxError::Config(format!("Invalid duration: {value}")))?;
        total_secs = total_secs
            .checked_add(seconds)
            .ok_or_else(|| FnoxError::Config(format!("Duration is too large: {value}")))?;
    }

    if total_secs == 0 {
        return Err(FnoxError::Config(
            "Duration must be greater than 0".to_string(),
        ));
    }
    Ok(Duration::from_secs(total_secs))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_later_read_decides_a_fallback_mark_afresh() {
        use super::{fallbacks_besides, note_fallbacks_read, note_loaded_into_env};
        // The marks are process-wide, so look only at names no other test uses
        let marked = || {
            let mut marks = fallbacks_besides([]);
            marks.retain(|key| key.starts_with("MARK_"));
            marks
        };
        note_fallbacks_read([], ["MARK_A".to_string(), "MARK_B".to_string()]);
        // A request leaves out what it is about to read, and no more
        assert!(!fallbacks_besides(["MARK_A"]).contains(&"MARK_A".to_string()));
        assert!(fallbacks_besides(["MARK_A"]).contains(&"MARK_B".to_string()));
        // Still a fallback, then recovered. A read with no value changes nothing
        note_fallbacks_read(["MARK_A"], ["MARK_A".to_string()]);
        assert_eq!(marked(), ["MARK_A", "MARK_B"]);
        note_fallbacks_read(["MARK_A"], []);
        note_fallbacks_read([], []);
        assert_eq!(marked(), ["MARK_B"]);
        // Once in the environment, the backup outlasts a successful read
        note_loaded_into_env("MARK_B");
        note_fallbacks_read(["MARK_B"], []);
        assert!(fallbacks_besides(["MARK_B"]).contains(&"MARK_B".to_string()));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn clearing_gives_up_on_a_daemon_that_never_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hung.sock");
        // Connections queue on the listener and are never answered
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();

        let error = super::clear_socket_within(std::time::Duration::from_millis(100), path)
            .await
            .unwrap_err();

        assert!(error.to_string().contains("did not answer"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlink_refuses_links_but_not_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("real");
        std::fs::create_dir(&dir).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(super::reject_symlink(&dir).is_ok());
        assert!(super::reject_symlink(&link).is_err());
    }

    use super::{
        CacheEntry, CacheEntryInfo, CacheKey, CacheTtls, DaemonState, KeyParts, Purpose, Request,
        ResolveBatchRequest, ResolveContext, ResolveEnvRequest, Response, accepted_if_missing,
        cache_key, cache_ttls, config_fingerprint, foreground_resolution_if_needed, format_entries,
        lookup_fingerprints, normalize_if_missing, parse_duration, process_request,
        provider_reads_local_files, relative_credentials_cwd, request_fingerprint,
        resolve_env_response, resolve_with_cache, store_resolved_values,
    };
    use fnox_client::document::EnvScope;
    use fnox_client::path::RuntimeEnv;
    use fnox_client::{MIN_PROTOCOL, WIRE_VERSION};
    use fnox_core::config::{Config, ProviderConfig, SecretConfig};
    use indexmap::IndexMap;
    use std::time::{Duration, Instant};
    use std::{path::PathBuf, sync::Arc};
    use tokio::sync::Mutex;

    #[test]
    fn parse_duration_accepts_combined_values() {
        assert_eq!(parse_duration("2h30m").unwrap().as_secs(), 9000);
        assert_eq!(parse_duration("1d2h3m4s").unwrap().as_secs(), 93784);
    }

    fn test_entry(value: &str) -> CacheEntry {
        CacheEntry::new(
            value.to_string(),
            &["default".to_string()],
            "exec",
            KeyParts::default(),
            CacheTtls::default(),
        )
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn entry_with(ttl: Option<u64>, max: Option<u64>, now: Instant) -> CacheEntry {
        let mut entry = test_entry("v");
        entry.stored_at = now;
        entry.last_used = now;
        entry.ttls = CacheTtls {
            ttl: ttl.map(secs),
            max_ttl: max.map(secs),
        };
        entry
    }

    #[test]
    fn entry_without_ttls_never_expires() {
        let now = Instant::now();
        let entry = entry_with(None, None, now);
        assert!(!entry.expired(now + secs(10 * 365 * 86400)));
        assert_eq!(entry.idle_left(now), None);
        assert_eq!(entry.max_left(now), None);
    }

    #[test]
    fn sliding_ttl_expires_after_idle_and_restarts_on_use() {
        let now = Instant::now();
        let mut entry = entry_with(Some(60), None, now);
        assert!(!entry.expired(now + secs(59)));
        assert_eq!(entry.idle_left(now + secs(20)), Some(secs(40)));
        assert!(entry.expired(now + secs(60)));
        entry.last_used = now + secs(50);
        assert!(!entry.expired(now + secs(100)));
        assert!(entry.expired(now + secs(110)));
    }

    #[test]
    fn max_ttl_expires_even_when_the_entry_is_in_use() {
        let now = Instant::now();
        let mut entry = entry_with(Some(60), Some(100), now);
        entry.last_used = now + secs(95);
        assert!(!entry.expired(now + secs(99)));
        assert!(entry.expired(now + secs(100)));
        assert_eq!(entry.max_left(now + secs(40)), Some(secs(60)));
    }

    #[test]
    fn state_get_evicts_expired_entries_and_keeps_live_ones() {
        let config = Config::new();
        let secret = plain_secret("value");
        let req = test_batch_request();
        let fingerprint = config_fingerprint(&config, &req.env).unwrap();
        let key_for = |name: &str| {
            cache_key(
                &fingerprint,
                &req.profile,
                name,
                &secret,
                req.no_defaults,
                &req.purpose,
            )
        };
        let mut state = DaemonState::default();
        let ttls = CacheTtls {
            ttl: Some(secs(3600)),
            max_ttl: None,
        };
        state.insert(
            key_for("LIVE"),
            "a".into(),
            &req.profile,
            "exec",
            KeyParts::default(),
            ttls,
        );
        state.insert(
            key_for("DEAD"),
            "b".into(),
            &req.profile,
            "exec",
            KeyParts::default(),
            ttls,
        );
        state.cache.get_mut(&key_for("DEAD")).unwrap().last_used =
            Instant::now().checked_sub(secs(7200)).unwrap();

        assert_eq!(state.get(&key_for("LIVE")).as_deref(), Some("a"));
        assert_eq!(state.get(&key_for("DEAD")), None);
        assert!(!state.cache.contains_key(&key_for("DEAD")));
    }

    #[test]
    fn status_entries_skip_expired_and_omit_values() {
        let config = Config::new();
        let secret = plain_secret("value");
        let req = test_batch_request();
        let fingerprint = config_fingerprint(&config, &req.env).unwrap();
        let key = |name: &str| {
            cache_key(
                &fingerprint,
                &req.profile,
                name,
                &secret,
                req.no_defaults,
                &req.purpose,
            )
        };
        let mut state = DaemonState::default();
        let ttls = CacheTtls {
            ttl: Some(secs(1800)),
            max_ttl: Some(secs(14400)),
        };
        state.insert(
            key("B"),
            "secret-b".into(),
            &req.profile,
            "exec",
            KeyParts::default(),
            ttls,
        );
        state.insert(
            key("A"),
            "secret-a".into(),
            &req.profile,
            "get",
            KeyParts::default(),
            ttls,
        );
        state.insert(
            key("GONE"),
            "x".into(),
            &req.profile,
            "get",
            KeyParts::default(),
            CacheTtls {
                ttl: Some(secs(1)),
                max_ttl: None,
            },
        );
        state.cache.get_mut(&key("GONE")).unwrap().last_used =
            Instant::now().checked_sub(secs(60)).unwrap();

        let entries = state.entries();
        assert_eq!(
            entries.iter().map(|e| e.key.as_str()).collect::<Vec<_>>(),
            ["A", "B"]
        );
        assert_eq!(entries[0].purpose, "get");
        assert!(entries[0].idle_left_secs.unwrap() <= 1800);
        assert!(entries[0].max_left_secs.unwrap() <= 14400);
        assert!(!serde_json::to_string(&entries).unwrap().contains("secret-"));
    }

    #[test]
    fn cache_ttls_prefer_secret_then_provider_then_daemon() {
        let config = env_config(
            r#"
[daemon]
cache_ttl = "30m"
max_cache_ttl = "4h"

[providers.plain]
type = "plain"
cache_ttl = "10m"

[secrets]
GLOBAL = { provider = "other", value = "a" }
PROVIDER = { provider = "plain", value = "b" }
OWN = { provider = "plain", value = "c", cache_ttl = "5m", max_cache_ttl = "15m" }
"#,
        );
        let profile = ["default".to_string()];
        let secrets = config.get_secrets(&profile).unwrap();
        let providers = config.get_providers(&profile).unwrap();
        let ttls = |name: &str| cache_ttls(&config, &providers, None, &secrets[name]).unwrap();

        assert_eq!(
            ttls("GLOBAL"),
            CacheTtls {
                ttl: Some(secs(1800)),
                max_ttl: Some(secs(14400)),
            }
        );
        assert_eq!(
            ttls("PROVIDER"),
            CacheTtls {
                ttl: Some(secs(600)),
                max_ttl: Some(secs(14400)),
            }
        );
        assert_eq!(
            ttls("OWN"),
            CacheTtls {
                ttl: Some(secs(300)),
                max_ttl: Some(secs(900)),
            }
        );
    }

    #[test]
    fn cache_ttls_prefer_the_sync_provider_over_the_source_provider() {
        let config = env_config(
            r#"
[providers.remote]
type = "plain"
cache_ttl = "1h"
max_cache_ttl = "8h"

[providers.local]
type = "plain"
cache_ttl = "5m"

[secrets]
SYNCED = { provider = "remote", value = "a", sync = { provider = "local", value = "b" } }
"#,
        );
        let profile = ["default".to_string()];
        let secrets = config.get_secrets(&profile).unwrap();
        let providers = config.get_providers(&profile).unwrap();
        let ttls = cache_ttls(&config, &providers, None, &secrets["SYNCED"]).unwrap();
        assert_eq!(
            ttls,
            CacheTtls {
                ttl: Some(secs(300)),
                max_ttl: Some(secs(28800)),
            }
        );
    }

    #[test]
    fn cache_ttls_reject_zero_and_garbage() {
        let config = Config::new();
        let providers = IndexMap::new();
        let mut secret = plain_secret("v");
        for bad in ["0s", "soon", ""] {
            secret.cache_ttl = Some(bad.to_string());
            assert!(
                cache_ttls(&config, &providers, None, &secret).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn format_entries_renders_a_table_with_unset_timers_as_dashes() {
        let table = format_entries(&[
            CacheEntryInfo {
                key: "PROD_DB".into(),
                profile: vec!["default".into()],
                purpose: "get".into(),
                cwd: None,
                if_missing: None,
                age_key_file: None,
                no_defaults: false,
                age_secs: 720,
                idle_left_secs: Some(120),
                max_left_secs: Some(180),
            },
            CacheEntryInfo {
                key: "FOO".into(),
                profile: vec!["default".into()],
                purpose: "exec".into(),
                cwd: None,
                if_missing: None,
                age_key_file: None,
                no_defaults: false,
                age_secs: 7200,
                idle_left_secs: None,
                max_left_secs: None,
            },
        ]);
        assert_eq!(
            table,
            "KEY      PROFILE  PURPOSE  AGE  IDLE LEFT  MAX LEFT  IF MISSING\n\
             PROD_DB  default  get      12m  2m         3m        -\n\
             FOO      default  exec     2h   -          -         -\n"
        );
    }

    #[tokio::test]
    async fn clear_with_keys_evicts_only_matching_entries() {
        let config = Config::new();
        let secret = plain_secret("value");
        let req = test_batch_request();
        let fingerprint = config_fingerprint(&config, &req.env).unwrap();
        let mut cache = std::collections::HashMap::<CacheKey, CacheEntry>::new();
        for key in ["API_KEY", "OTHER_KEY"] {
            cache.insert(
                cache_key(
                    &fingerprint,
                    &req.profile,
                    key,
                    &secret,
                    req.no_defaults,
                    &req.purpose,
                ),
                test_entry("cached"),
            );
        }
        let state = Arc::new(Mutex::new(DaemonState {
            cache,
            ..Default::default()
        }));

        let response = process_request(
            Request::ClearKeys {
                keys: vec!["API_KEY".to_string()],
            },
            state.clone(),
            Arc::new(Mutex::new(())),
        )
        .await
        .unwrap();
        assert!(matches!(response, Response::Ok));

        let state = state.lock().await;
        let remaining = state
            .cache
            .keys()
            .map(|key| key.secret.as_str())
            .collect::<Vec<_>>();
        assert_eq!(remaining, vec!["OTHER_KEY"]);
    }

    #[test]
    fn a_read_accepts_entries_from_its_own_or_a_stricter_override() {
        let accepted = |value| accepted_if_missing(normalize_if_missing(value));
        assert_eq!(accepted(None), [None, Some("error")]);
        assert_eq!(accepted(Some("error")), [Some("error")]);
        assert_eq!(accepted(Some("Warn")), [Some("warn"), Some("error")]);
        assert_eq!(accepted(Some("bogus")), [Some("warn"), Some("error")]);
        assert_eq!(
            accepted(Some("ignore")),
            [Some("ignore"), Some("warn"), Some("error")]
        );
    }

    #[test]
    fn only_cache_keys_normalize_the_if_missing_override() {
        let config = Config::new();
        let env = |value: &str| vec![("FNOX_IF_MISSING".to_string(), value.to_string())];
        let exchanged =
            |value: &str| request_fingerprint(&config, &env(value), None, Some(value)).unwrap();
        let cached =
            |value: &str| lookup_fingerprints(&config, &env(value), None, Some(value)).unwrap();
        // A running daemon from an earlier release hashes both as sent
        assert_ne!(exchanged("error"), exchanged("Error"));
        assert_eq!(cached("error"), cached("Error"));
        assert_eq!(
            cached("error"),
            lookup_fingerprints(&config, &[], None, Some("error")).unwrap()
        );
    }

    #[test]
    fn a_miss_names_the_key_parts_that_differ() {
        let profile = vec!["default".to_string()];
        let parts = |if_missing, cwd: &str| KeyParts {
            cwd: Some(cwd.to_string()),
            if_missing,
            purpose: String::new(),
            ..Default::default()
        };
        let mut state = DaemonState::default();
        let explain = |state: &DaemonState, request: &KeyParts| {
            let missed = ["FOO".to_string(), "UNCACHED".to_string()];
            let mut lines = state.explain_misses(&missed, &profile, request);
            assert!(lines.len() <= 1, "{lines:?}");
            lines.pop()
        };
        assert_eq!(explain(&state, &parts(None, "/a")), None);

        state.insert(
            CacheKey {
                secret: "FOO".to_string(),
                hash: "one".to_string(),
            },
            "value".to_string(),
            &profile,
            "export",
            parts(None, "/a"),
            CacheTtls::default(),
        );
        assert_eq!(
            explain(&state, &parts(Some("error"), "/a")).unwrap(),
            "cache miss for FOO: if_missing differs (entry=default, request=error)"
        );
        assert_eq!(
            explain(&state, &parts(None, "/b")).unwrap(),
            "cache miss for FOO: working directory differs (entry=/a, request=/b)"
        );
        assert_eq!(
            explain(&state, &parts(None, "/a")).unwrap(),
            "cache miss for FOO: the config, secret definition or environment differs"
        );
    }

    #[test]
    fn parse_duration_rejects_zero_and_overflow() {
        assert!(parse_duration("0s").is_err());
        assert!(parse_duration("18446744073709551615d").is_err());
    }

    #[test]
    fn config_fingerprint_tracks_proton_pass_native_pat() {
        let config = Config::default();
        let first = config_fingerprint(
            &config,
            &[(
                "PROTON_PASS_PERSONAL_ACCESS_TOKEN".to_string(),
                "pst_first".to_string(),
            )],
        )
        .unwrap();
        let second = config_fingerprint(
            &config,
            &[(
                "PROTON_PASS_PERSONAL_ACCESS_TOKEN".to_string(),
                "pst_second".to_string(),
            )],
        )
        .unwrap();

        assert_ne!(first, second);
    }

    #[test]
    fn config_fingerprint_tracks_age_identity() {
        let config = Config::default();
        let with = |name: &str| {
            config_fingerprint(
                &config,
                &[("FNOX_AGE_IDENTITY".to_string(), name.to_string())],
            )
            .unwrap()
        };
        assert_ne!(with("yk1"), with("recovery"));
        assert_ne!(with("yk1"), config_fingerprint(&config, &[]).unwrap());
    }

    #[test]
    fn config_fingerprint_shares_identical_worktrees_when_enabled() {
        let make = |name: &str, share: bool| {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join(name);
            std::fs::create_dir(&root).unwrap();
            let path = root.join("fnox.toml");
            let daemon = if share {
                "[daemon]\nshare_across_worktrees = true\n"
            } else {
                ""
            };
            std::fs::write(&path, format!(
                    "root = true\ndefault_provider = \"p\"\n{daemon}[providers.p]\ntype = \"plain\"\n[secrets]\nS = {{ value = \"x\" }}\n"
                )).unwrap();
            let config = Config::load_discovered_from(&root, false).unwrap();
            (dir, config)
        };
        let (_a, a) = make("a", true);
        let (_b, b) = make("b", true);
        assert_eq!(
            config_fingerprint(&a, &[]).unwrap(),
            config_fingerprint(&b, &[]).unwrap()
        );
        let (_c, c) = make("a", false);
        let (_d, d) = make("b", false);
        assert_ne!(
            config_fingerprint(&c, &[]).unwrap(),
            config_fingerprint(&d, &[]).unwrap()
        );
    }

    #[test]
    fn config_fingerprint_keeps_worktrees_apart_for_local_file_providers() {
        let make = |name: &str| {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join(name);
            std::fs::create_dir(&root).unwrap();
            std::fs::write(root.join("s.env"), format!("S={name}\n")).unwrap();
            std::fs::write(
                root.join("fnox.toml"),
                "root = true\ndefault_provider = \"p\"\n[daemon]\nshare_across_worktrees = true\n[providers.p]\ntype = \"plain\"\nfile = \"s.env\"\nformat = \"dotenv\"\n[secrets]\nS = { value = \"S\" }\n",
            )
            .unwrap();
            let config = Config::load_discovered_from(&root, false).unwrap();
            (dir, config)
        };
        let (_a, a) = make("a");
        let (_b, b) = make("b");
        assert_ne!(
            config_fingerprint(&a, &[]).unwrap(),
            config_fingerprint(&b, &[]).unwrap()
        );
    }

    #[test]
    fn local_scope_providers_disable_worktree_sharing() {
        let provider =
            |json: serde_json::Value| -> ProviderConfig { serde_json::from_value(json).unwrap() };
        assert!(provider_reads_local_files(&provider(serde_json::json!({
            "type": "age", "recipients": ["x"], "key_file": "keys.txt"
        }))));
        assert!(provider_reads_local_files(&provider(serde_json::json!({
            "type": "age", "recipients": ["x"], "key_file": {"secret": "KEY_PATH"}
        }))));
        assert!(provider_reads_local_files(&provider(serde_json::json!({
            "type": "age", "recipients": ["x"], "key_file": "/abs/age.txt"
        }))));
        assert!(provider_reads_local_files(&provider(serde_json::json!({
            "type": "age", "recipients": ["x"], "identity": {"provider": "k", "value": "v"}
        }))));
        assert!(provider_reads_local_files(&provider(serde_json::json!({
            "type": "age", "recipients": ["x"], "identities": {"a": "keys/a.txt"}
        }))));
        assert!(provider_reads_local_files(&provider(
            serde_json::json!({"type": "doppler"})
        )));
        assert!(!provider_reads_local_files(&provider(serde_json::json!({
            "type": "doppler", "project": "p", "config": "c"
        }))));
    }

    #[test]
    fn relative_google_credentials_keep_the_working_directory() {
        let mut config = Config::default();
        let env = |value: &str| {
            vec![(
                "GOOGLE_APPLICATION_CREDENTIALS".to_string(),
                value.to_string(),
            )]
        };
        assert!(relative_credentials_cwd(&config, &env("cred.json")).is_none());
        config.daemon = Some(crate::config::DaemonConfig {
            share_across_worktrees: Some(true),
            ..Default::default()
        });
        assert!(relative_credentials_cwd(&config, &env("cred.json")).is_some());
        let absolute = std::env::temp_dir().join("cred.json");
        assert!(relative_credentials_cwd(&config, &env(absolute.to_str().unwrap())).is_none());
        for key in [
            "AZURE_FEDERATED_TOKEN_FILE",
            "AWS_SHARED_CREDENTIALS_FILE",
            "AWS_CONFIG_FILE",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
            "GNUPGHOME",
            "GOPASS_HOMEDIR",
            "KUBECONFIG",
            "PROTON_PASS_PASSWORD_FILE",
            "PROTON_PASS_TOTP_FILE",
            "PROTON_PASS_EXTRA_PASSWORD_FILE",
            "PROTON_PASS_SESSION_DIR",
        ] {
            let relative = vec![(key.to_string(), "cred".to_string())];
            assert!(relative_credentials_cwd(&config, &relative).is_some());
        }
        // KUBECONFIG is a list, and any entry in it may be relative
        let list = std::env::join_paths([absolute.clone(), "other".into()]).unwrap();
        let list = vec![("KUBECONFIG".to_string(), list.into_string().unwrap())];
        assert!(relative_credentials_cwd(&config, &list).is_some());
        for key in [
            "FNOX_PROTON_PASS_PASSWORD_FILE",
            "FNOX_PROTON_PASS_SESSION_DIR",
        ] {
            let relative = vec![(key.to_string(), "cred".to_string())];
            assert!(relative_credentials_cwd(&config, &relative).is_some());
        }
        assert!(relative_credentials_cwd(&config, &[]).is_none());
    }

    #[test]
    fn config_fingerprint_tracks_aws_web_identity_role() {
        let fingerprint = |role: &str, share: bool| {
            let mut config = Config::default();
            config.daemon = share.then(|| crate::config::DaemonConfig {
                share_across_worktrees: Some(true),
                ..Default::default()
            });
            let token = std::env::temp_dir().join("token").display().to_string();
            config_fingerprint(
                &config,
                &[
                    ("AWS_WEB_IDENTITY_TOKEN_FILE".to_string(), token),
                    ("AWS_ROLE_ARN".to_string(), role.to_string()),
                ],
            )
            .unwrap()
        };
        for share in [false, true] {
            assert_ne!(fingerprint("role-a", share), fingerprint("role-b", share));
            assert_eq!(fingerprint("role-a", share), fingerprint("role-a", share));
        }
    }

    #[test]
    fn config_fingerprint_tracks_daemon_cache_ttls() {
        let mut config = Config::default();
        let none = config_fingerprint(&config, &[]).unwrap();
        config.daemon = Some(crate::config::DaemonConfig {
            cache_ttl: Some("30m".to_string()),
            ..Default::default()
        });
        let ttl = config_fingerprint(&config, &[]).unwrap();
        config.daemon.as_mut().unwrap().max_cache_ttl = Some("4h".to_string());
        let both = config_fingerprint(&config, &[]).unwrap();
        assert_ne!(none, ttl);
        assert_ne!(ttl, both);
    }

    #[test]
    fn config_fingerprint_tracks_proton_pass_session_env() {
        let config = Config::default();
        let first = config_fingerprint(
            &config,
            &[(
                "PROTON_PASS_SESSION_DIR".to_string(),
                "/tmp/proton-pass-first".to_string(),
            )],
        )
        .unwrap();
        let second = config_fingerprint(
            &config,
            &[(
                "PROTON_PASS_SESSION_DIR".to_string(),
                "/tmp/proton-pass-second".to_string(),
            )],
        )
        .unwrap();

        assert_ne!(first, second);
    }

    fn plain_provider_config(daemon_cache: Option<bool>) -> ProviderConfig {
        ProviderConfig::Plain {
            file: crate::providers::OptionStringOrSecretRef::none(),
            format: crate::providers::OptionStringOrSecretRef::none(),
            auth_command: None,
            daemon_cache,
            merge: None,
            cache_ttl: None,
            max_cache_ttl: None,
        }
    }

    fn plain_secret(value: &str) -> SecretConfig {
        let mut secret = SecretConfig::new();
        secret.set_provider(Some("plain".to_string()));
        secret.set_value(Some(value.to_string()));
        secret
    }

    fn default_provider_secret(value: &str) -> SecretConfig {
        let mut secret = SecretConfig::new();
        secret.set_value(Some(value.to_string()));
        secret
    }

    fn test_batch_request() -> ResolveBatchRequest {
        ResolveBatchRequest {
            cwd: PathBuf::from("."),
            config: PathBuf::from("fnox.toml"),
            profile: vec!["default".to_string()],
            age_key_file: None,
            if_missing: None,
            no_defaults: false,
            non_interactive: true,
            purpose: Purpose::Get.as_str().to_string(),
            keys: vec!["API_KEY".to_string()],
            include_all_modes: true,
            env: Vec::new(),
            timeout_ms: None,
            lenient: false,
            fallbacks: Vec::new(),
        }
    }

    fn state_with_cached_secret(
        config: &Config,
        secret: &SecretConfig,
        req: &ResolveBatchRequest,
    ) -> Arc<Mutex<DaemonState>> {
        let fingerprint = config_fingerprint(config, &req.env).unwrap();
        let key = cache_key(
            &fingerprint,
            &req.profile,
            "API_KEY",
            secret,
            req.no_defaults,
            &req.purpose,
        );
        let mut cache = std::collections::HashMap::<CacheKey, CacheEntry>::new();
        cache.insert(key, test_entry("cached"));
        Arc::new(Mutex::new(DaemonState {
            cache,
            ..Default::default()
        }))
    }

    #[tokio::test]
    async fn resolve_with_cache_skips_explicit_provider_when_provider_daemon_cache_disabled() {
        let mut config = Config::new();
        config
            .providers
            .insert("plain".to_string(), plain_provider_config(Some(false)));
        let secret = plain_secret("fresh");
        let req = test_batch_request();
        let state = state_with_cached_secret(&config, &secret, &req);

        let resolved = resolve_with_cache(
            &config,
            &req.profile,
            IndexMap::from([("API_KEY".to_string(), secret)]),
            &req,
            state,
        )
        .await
        .unwrap();

        assert_eq!(
            resolved.get("API_KEY").and_then(|value| value.as_deref()),
            Some("fresh")
        );
    }

    // A foreground client that read a value before it was cleared must not
    // write that stale value back afterwards.
    #[tokio::test]
    async fn foreground_resolution_rejects_invalid_ttls_before_prompting() {
        let mut config = Config::new();
        config
            .providers
            .insert("plain".to_string(), plain_provider_config(None));
        let mut secret = plain_secret("api");
        secret.cache_ttl = Some("0s".to_string());
        let secrets = IndexMap::from([("API_KEY".to_string(), secret)]);
        let mut req = test_batch_request();
        req.non_interactive = false;
        let state = Arc::new(Mutex::new(DaemonState::default()));

        let err =
            foreground_resolution_if_needed(&config, &req.profile, &secrets, &req, &state).await;
        assert!(err.is_err(), "an invalid cache_ttl must fail the request");
    }

    #[test]
    fn rewriting_a_live_entry_keeps_its_absolute_deadline() {
        let config = Config::new();
        let secret = plain_secret("value");
        let req = test_batch_request();
        let fingerprint = config_fingerprint(&config, &req.env).unwrap();
        let key = cache_key(
            &fingerprint,
            &req.profile,
            "API_KEY",
            &secret,
            req.no_defaults,
            &req.purpose,
        );
        let ttls = CacheTtls {
            ttl: None,
            max_ttl: Some(secs(100)),
        };
        let mut state = DaemonState::default();
        state.insert(
            key.clone(),
            "v".into(),
            &req.profile,
            "get",
            KeyParts::default(),
            ttls,
        );
        let stored_at = Instant::now().checked_sub(secs(90)).unwrap();
        state.cache.get_mut(&key).unwrap().stored_at = stored_at;

        // A foreground batch echoing the cached value must not restart the window.
        state.insert(
            key.clone(),
            "v".into(),
            &req.profile,
            "get",
            KeyParts::default(),
            ttls,
        );
        assert_eq!(state.cache[&key].stored_at, stored_at);

        // A different value is a fresh resolve and starts a new window.
        state.insert(
            key.clone(),
            "w".into(),
            &req.profile,
            "get",
            KeyParts::default(),
            ttls,
        );
        assert!(state.cache[&key].stored_at > stored_at);
    }

    #[tokio::test]
    async fn foreground_write_back_skips_keys_cleared_meanwhile() {
        let mut config = Config::new();
        config
            .providers
            .insert("plain".to_string(), plain_provider_config(None));
        let secrets = IndexMap::from([
            ("API_KEY".to_string(), plain_secret("api")),
            ("OTHER_KEY".to_string(), plain_secret("other")),
        ]);
        let mut req = test_batch_request();
        req.non_interactive = false;
        req.keys = vec!["API_KEY".to_string(), "OTHER_KEY".to_string()];
        let state = Arc::new(Mutex::new(DaemonState::default()));

        let foreground =
            foreground_resolution_if_needed(&config, &req.profile, &secrets, &req, &state)
                .await
                .unwrap()
                .expect("cache misses should be resolved by the foreground client");

        state.lock().await.clear(vec!["API_KEY".to_string()]);

        store_resolved_values(
            &config,
            &req.profile,
            &secrets,
            &req,
            &foreground.fingerprint,
            Some(foreground.epoch),
            IndexMap::from([
                ("API_KEY".to_string(), Some("stale".to_string())),
                ("OTHER_KEY".to_string(), Some("other".to_string())),
            ]),
            state.clone(),
        )
        .await
        .unwrap();

        let state = state.lock().await;
        let cached = state
            .cache
            .keys()
            .map(|key| key.secret.as_str())
            .collect::<Vec<_>>();
        assert_eq!(cached, vec!["OTHER_KEY"]);
    }

    /// A client that loaded the config before an edit, and a daemon that
    /// loaded it after, must not agree on the fingerprint: the client's values
    /// would be cached under a config it never resolved with.
    #[test]
    fn fingerprint_follows_the_config_as_parsed_not_the_file_now() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");
        let config = |value: &str| {
            format!(
                "[providers.plain]\ntype = \"plain\"\n\n[secrets]\nTOKEN = {{ provider = \"plain\", value = \"{value}\" }}\n"
            )
        };
        std::fs::write(&path, config("old")).unwrap();
        let client = Config::load(&path).unwrap();
        std::fs::write(&path, config("new")).unwrap();
        let daemon = Config::load(&path).unwrap();
        let again = Config::load(&path).unwrap();

        let fingerprint = |config: &Config| config_fingerprint(config, &[]).unwrap();
        assert_ne!(fingerprint(&client), fingerprint(&daemon));
        assert_eq!(fingerprint(&daemon), fingerprint(&again));
    }
    #[tokio::test]
    async fn foreground_client_resolves_cache_miss_and_populates_cache() {
        let mut config = Config::new();
        config
            .providers
            .insert("plain".to_string(), plain_provider_config(None));
        let secret = plain_secret("fresh");
        let secrets = IndexMap::from([("API_KEY".to_string(), secret.clone())]);
        let mut req = test_batch_request();
        req.non_interactive = false;
        let state = Arc::new(Mutex::new(DaemonState::default()));

        let foreground =
            foreground_resolution_if_needed(&config, &req.profile, &secrets, &req, &state)
                .await
                .unwrap()
                .expect("cache miss should be resolved by the foreground client");
        assert_eq!(foreground.keys, ["API_KEY"]);
        assert!(foreground.cached_values.is_empty());

        store_resolved_values(
            &config,
            &req.profile,
            &secrets,
            &req,
            &foreground.fingerprint,
            Some(foreground.epoch),
            IndexMap::from([("API_KEY".to_string(), Some("from-foreground".to_string()))]),
            state.clone(),
        )
        .await
        .unwrap();

        assert!(
            foreground_resolution_if_needed(&config, &req.profile, &secrets, &req, &state,)
                .await
                .unwrap()
                .is_none(),
            "cached requests should stay in the daemon"
        );
        let resolved = resolve_with_cache(&config, &req.profile, secrets, &req, state.clone())
            .await
            .unwrap();
        assert_eq!(
            resolved.get("API_KEY").and_then(|value| value.as_deref()),
            Some("from-foreground")
        );

        let secrets = IndexMap::from([
            ("API_KEY".to_string(), secret),
            ("OTHER_KEY".to_string(), plain_secret("other")),
        ]);
        let foreground =
            foreground_resolution_if_needed(&config, &req.profile, &secrets, &req, &state)
                .await
                .unwrap()
                .expect("the uncached entry should require foreground resolution");
        assert_eq!(foreground.keys, ["OTHER_KEY"]);
        assert_eq!(
            foreground
                .cached_values
                .get("API_KEY")
                .and_then(|value| value.as_deref()),
            Some("from-foreground")
        );
    }

    #[tokio::test]
    async fn non_interactive_client_leaves_cache_miss_for_daemon() {
        let mut config = Config::new();
        config
            .providers
            .insert("plain".to_string(), plain_provider_config(None));
        let secrets = IndexMap::from([("API_KEY".to_string(), plain_secret("fresh"))]);
        let req = test_batch_request();
        let state = Arc::new(Mutex::new(DaemonState::default()));

        assert!(
            foreground_resolution_if_needed(&config, &req.profile, &secrets, &req, &state,)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn resolve_with_cache_skips_default_provider_when_provider_daemon_cache_disabled() {
        let mut config = Config::new();
        config
            .providers
            .insert("plain".to_string(), plain_provider_config(Some(false)));
        config.set_default_provider(Some("plain".to_string()));
        let secret = default_provider_secret("fresh");
        let req = test_batch_request();
        let state = state_with_cached_secret(&config, &secret, &req);

        let resolved = resolve_with_cache(
            &config,
            &req.profile,
            IndexMap::from([("API_KEY".to_string(), secret)]),
            &req,
            state,
        )
        .await
        .unwrap();

        assert_eq!(
            resolved.get("API_KEY").and_then(|value| value.as_deref()),
            Some("fresh")
        );
    }

    #[tokio::test]
    async fn resolve_with_cache_skips_profile_default_provider_when_provider_daemon_cache_disabled()
    {
        let config: Config = toml_edit::de::from_str(
            r#"
root = true

[providers.global]
type = "plain"

[profiles.prod]
default_provider = "plain"

[profiles.prod.providers.plain]
type = "plain"
daemon_cache = false
"#,
        )
        .unwrap();
        let secret = default_provider_secret("fresh");
        let mut req = test_batch_request();
        req.profile = vec!["prod".to_string()];
        let state = state_with_cached_secret(&config, &secret, &req);

        let resolved = resolve_with_cache(
            &config,
            &req.profile,
            IndexMap::from([("API_KEY".to_string(), secret)]),
            &req,
            state,
        )
        .await
        .unwrap();

        assert_eq!(
            resolved.get("API_KEY").and_then(|value| value.as_deref()),
            Some("fresh")
        );
    }

    #[tokio::test]
    async fn resolve_with_cache_skips_auto_selected_provider_when_provider_daemon_cache_disabled() {
        let mut config = Config::new();
        config
            .providers
            .insert("plain".to_string(), plain_provider_config(Some(false)));
        let secret = default_provider_secret("fresh");
        let req = test_batch_request();
        let state = state_with_cached_secret(&config, &secret, &req);

        let resolved = resolve_with_cache(
            &config,
            &req.profile,
            IndexMap::from([("API_KEY".to_string(), secret)]),
            &req,
            state,
        )
        .await
        .unwrap();

        assert_eq!(
            resolved.get("API_KEY").and_then(|value| value.as_deref()),
            Some("fresh")
        );
    }

    #[tokio::test]
    async fn resolve_with_cache_uses_cache_for_default_provider_when_daemon_cache_is_default() {
        let mut config = Config::new();
        config
            .providers
            .insert("plain".to_string(), plain_provider_config(None));
        config.set_default_provider(Some("plain".to_string()));
        let secret = default_provider_secret("fresh");
        let req = test_batch_request();
        let state = state_with_cached_secret(&config, &secret, &req);

        let resolved = resolve_with_cache(
            &config,
            &req.profile,
            IndexMap::from([("API_KEY".to_string(), secret)]),
            &req,
            state,
        )
        .await
        .unwrap();

        assert_eq!(
            resolved.get("API_KEY").and_then(|value| value.as_deref()),
            Some("cached")
        );
    }

    #[tokio::test]
    async fn resolve_with_cache_uses_cache_when_default_provider_config_is_invalid() {
        let mut config = Config::new();
        config
            .providers
            .insert("plain".to_string(), plain_provider_config(None));
        config.set_default_provider(Some("missing".to_string()));
        let secret = default_provider_secret("fresh");
        let req = test_batch_request();
        let state = state_with_cached_secret(&config, &secret, &req);

        let resolved = resolve_with_cache(
            &config,
            &req.profile,
            IndexMap::from([("API_KEY".to_string(), secret)]),
            &req,
            state,
        )
        .await
        .unwrap();

        assert_eq!(
            resolved.get("API_KEY").and_then(|value| value.as_deref()),
            Some("cached")
        );
    }

    // ---- resolve_env ----

    const ENV_CONFIG: &str = r#"
root = true

[daemon]
enabled = true

[providers.plain]
type = "plain"

[secrets]
FOO = { provider = "plain", value = "foo" }
BAR = { provider = "plain", value = "bar", env = "exec" }
HID = { provider = "plain", value = "hid", env = false }
NOCACHE = { provider = "plain", value = "nc", daemon_cache = false }
"#;

    fn env_config(toml: &str) -> Config {
        toml_edit::de::from_str(toml).unwrap()
    }

    fn env_request(scope: EnvScope, keys: Option<&[&str]>) -> ResolveEnvRequest {
        ResolveEnvRequest {
            protocol: u32::from(WIRE_VERSION),
            cwd: PathBuf::from("."),
            config: PathBuf::from("fnox.toml"),
            profile: vec!["default".to_string()],
            age_key_file: None,
            if_missing: None,
            no_defaults: false,
            scope,
            keys: keys.map(|keys| keys.iter().map(|k| k.to_string()).collect()),
            env: Vec::new(),
        }
    }

    /// Seeds the cache the way a foreground resolution does.
    async fn seed(
        config: &Config,
        purpose: &str,
        values: &[(&str, &str)],
    ) -> Arc<Mutex<DaemonState>> {
        let state = Arc::new(Mutex::new(DaemonState::default()));
        seed_into(&state, config, purpose, values).await;
        state
    }

    async fn seed_into(
        state: &Arc<Mutex<DaemonState>>,
        config: &Config,
        purpose: &str,
        values: &[(&str, &str)],
    ) {
        let profile = vec!["default".to_string()];
        let mut req = test_batch_request();
        req.purpose = purpose.to_string();
        req.keys = values.iter().map(|(k, _)| k.to_string()).collect();
        let secrets = config.get_secrets(&profile).unwrap();
        let fingerprint = config_fingerprint(config, &req.env).unwrap();
        store_resolved_values(
            config,
            &profile,
            &secrets,
            &req,
            &fingerprint,
            None,
            values
                .iter()
                .map(|(k, v)| (k.to_string(), Some(v.to_string())))
                .collect(),
            state.clone(),
        )
        .await
        .unwrap();
    }

    async fn respond(
        config: &Config,
        req: &ResolveEnvRequest,
        env_override: Option<bool>,
        state: &Arc<Mutex<DaemonState>>,
    ) -> Response {
        resolve_env_response(config, req, env_override, state)
            .await
            .unwrap()
    }

    fn empty_state() -> Arc<Mutex<DaemonState>> {
        Arc::new(Mutex::new(DaemonState::default()))
    }

    #[tokio::test]
    async fn resolve_env_is_disabled_when_the_config_does_not_enable_the_daemon() {
        let config = env_config("root = true\n[providers.plain]\ntype = \"plain\"\n");
        let req = env_request(EnvScope::Exec, None);
        assert!(matches!(
            respond(&config, &req, None, &empty_state()).await,
            Response::Disabled
        ));
        let config = env_config("root = true\n[daemon]\nenabled = false\n");
        assert!(matches!(
            respond(&config, &req, None, &empty_state()).await,
            Response::Disabled
        ));
    }

    #[tokio::test]
    async fn resolve_env_follows_the_fnox_daemon_override() {
        let req = env_request(EnvScope::Exec, None);
        // `FNOX_DAEMON=off` beats `enabled = true`.
        let enabled = env_config(ENV_CONFIG);
        assert!(matches!(
            respond(&enabled, &req, Some(false), &empty_state()).await,
            Response::Disabled
        ));
        // `FNOX_DAEMON=on` serves a project whose config is silent.
        let silent = env_config(
            "root = true\n[providers.plain]\ntype = \"plain\"\n[secrets]\nFOO = { provider = \"plain\", value = \"foo\" }\n",
        );
        let state = seed(&silent, "exec", &[("FOO", "foo")]).await;
        assert!(matches!(
            respond(&silent, &req, Some(true), &state).await,
            Response::Env { .. }
        ));
    }

    #[tokio::test]
    async fn resolve_env_rejects_unknown_and_env_false_keys() {
        let config = env_config(ENV_CONFIG);
        let req = env_request(EnvScope::Exec, Some(&["FO", "HID"]));
        let Response::EnvRejected(rejection) = respond(&config, &req, None, &empty_state()).await
        else {
            panic!("expected a rejection");
        };
        assert_eq!(rejection.unknown, ["FO"]);
        assert_eq!(rejection.suggestions["FO"], ["FOO"]);
        assert_eq!(rejection.not_injectable.len(), 1);
        assert_eq!(rejection.not_injectable[0].key, "HID");
    }

    #[tokio::test]
    async fn resolve_env_misses_on_an_empty_cache() {
        let config = env_config(ENV_CONFIG);
        let req = env_request(EnvScope::Exec, Some(&["FOO", "BAR"]));
        let Response::EnvMiss { keys } = respond(&config, &req, None, &empty_state()).await else {
            panic!("expected a miss");
        };
        assert_eq!(keys, ["FOO", "BAR"]);
    }

    #[tokio::test]
    async fn resolve_env_hits_after_a_foreground_store() {
        let config = env_config(ENV_CONFIG);
        let state = seed(&config, "exec", &[("FOO", "foo"), ("BAR", "bar")]).await;
        let req = env_request(EnvScope::Exec, Some(&["BAR", "FOO"]));
        let Response::Env { document } = respond(&config, &req, None, &state).await else {
            panic!("expected a hit");
        };
        assert_eq!(document.schema, 1);
        assert_eq!(document.scope, EnvScope::Exec);
        assert_eq!(document.profile, ["default"]);
        // Config order, not request order.
        let set: Vec<_> = document
            .set
            .iter()
            .map(|(k, v)| (k.as_str(), v.expose()))
            .collect();
        assert_eq!(set, [("FOO", "foo"), ("BAR", "bar")]);
        assert!(document.files.is_empty());
        assert!(document.missing.is_empty());
        assert!(document.leases.is_empty());

        // `remove` is what assemble builds: the ambient scrub, then out-of-scope secrets.
        let profile = vec!["default".to_string()];
        let secrets = config.get_secrets(&profile).unwrap();
        let leases = config.get_leases(&profile).unwrap();
        let requested = ["BAR".to_string(), "FOO".to_string()];
        let sel = crate::child_env::select(
            &secrets,
            &leases,
            EnvScope::Exec,
            crate::child_env::Roots::Keys(&requested),
        )
        .unwrap();
        let resolved = IndexMap::from([
            ("FOO".to_string(), Some("foo".to_string())),
            ("BAR".to_string(), Some("bar".to_string())),
        ]);
        let expected = crate::child_env::assemble(
            EnvScope::Exec,
            &secrets,
            &leases,
            &sel,
            &resolved,
            &IndexMap::new(),
            Vec::new(),
        );
        assert_eq!(document.remove, expected.remove);
        assert!(document.remove.contains(&"HID".to_string()));
        assert!(document.remove.contains(&"FNOX_AGE_KEY".to_string()));
    }

    #[tokio::test]
    async fn resolve_env_hit_matches_the_cli_document() {
        let config = env_config(ENV_CONFIG);
        let state = seed(&config, "exec", &[("FOO", "foo"), ("BAR", "bar")]).await;
        // Every key in scope, minus the root that is never cached.
        let req = env_request(EnvScope::Exec, Some(&["FOO", "BAR"]));
        let Response::Env { document } = respond(&config, &req, None, &state).await else {
            panic!("expected a hit");
        };
        let profile = vec!["default".to_string()];
        let secrets = config.get_secrets(&profile).unwrap();
        let leases = config.get_leases(&profile).unwrap();
        let requested = ["FOO".to_string(), "BAR".to_string()];
        let sel = crate::child_env::select(
            &secrets,
            &leases,
            EnvScope::Exec,
            crate::child_env::Roots::Keys(&requested),
        )
        .unwrap();
        let resolved = IndexMap::from([
            ("FOO".to_string(), Some("foo".to_string())),
            ("BAR".to_string(), Some("bar".to_string())),
        ]);
        let cli_document = crate::child_env::env_document(
            EnvScope::Exec,
            profile,
            crate::child_env::assemble(
                EnvScope::Exec,
                &secrets,
                &leases,
                &sel,
                &resolved,
                &IndexMap::new(),
                Vec::new(),
            ),
        );
        assert_eq!(document, cli_document);
        assert_eq!(
            serde_json::to_string(&document).unwrap(),
            serde_json::to_string(&cli_document).unwrap()
        );
    }

    #[tokio::test]
    async fn resolve_env_reports_only_the_uncached_roots() {
        let config = env_config(ENV_CONFIG);
        let state = seed(&config, "exec", &[("FOO", "foo")]).await;
        let req = env_request(EnvScope::Exec, Some(&["FOO", "BAR"]));
        let Response::EnvMiss { keys } = respond(&config, &req, None, &state).await else {
            panic!("expected a miss");
        };
        assert_eq!(keys, ["BAR"]);
    }

    #[tokio::test]
    async fn resolve_env_never_serves_a_root_that_opts_out_of_the_cache() {
        let config = env_config(ENV_CONFIG);
        let state = seed(&config, "exec", &[("NOCACHE", "nc")]).await;
        // Even an entry placed in the cache by hand is ignored.
        let secrets = config.get_secrets(&["default".to_string()]).unwrap();
        let fingerprint = config_fingerprint(&config, &[]).unwrap();
        state.lock().await.cache.insert(
            cache_key(
                &fingerprint,
                &["default".to_string()],
                "NOCACHE",
                &secrets["NOCACHE"],
                false,
                "exec",
            ),
            test_entry("nc"),
        );
        let req = env_request(EnvScope::Exec, Some(&["NOCACHE"]));
        let Response::EnvMiss { keys } = respond(&config, &req, None, &state).await else {
            panic!("expected a miss");
        };
        assert_eq!(keys, ["NOCACHE"]);
    }

    #[tokio::test]
    async fn resolve_env_misses_when_a_lease_produces_a_requested_key() {
        let config = env_config(&format!(
            "{ENV_CONFIG}\n[leases.gh]\ntype = \"github-app\"\napp_id = \"1\"\ninstallation_id = \"2\"\nenv_var = \"GH_TOKEN\"\n"
        ));
        let state = seed(&config, "exec", &[("FOO", "foo")]).await;
        let req = env_request(EnvScope::Exec, Some(&["FOO", "GH_TOKEN"]));
        let Response::EnvMiss { keys } = respond(&config, &req, None, &state).await else {
            panic!("expected a miss");
        };
        assert_eq!(keys, ["GH_TOKEN"]);
        // Without --keys, the statically known keys of the selected lease.
        let req = env_request(EnvScope::Exec, None);
        let Response::EnvMiss { keys } = respond(&config, &req, None, &state).await else {
            panic!("expected a miss");
        };
        assert_eq!(keys, ["GH_TOKEN"]);
    }

    #[tokio::test]
    async fn resolve_env_without_keys_serves_every_cached_root_in_scope() {
        let config = env_config(ENV_CONFIG);
        let state = seed(
            &config,
            "exec",
            &[("FOO", "foo"), ("BAR", "bar"), ("NOCACHE", "nc")],
        )
        .await;
        // NOCACHE is in scope and never cached, so everything misses.
        let req = env_request(EnvScope::Exec, None);
        let Response::EnvMiss { keys } = respond(&config, &req, None, &state).await else {
            panic!("expected a miss");
        };
        assert_eq!(keys, ["NOCACHE"]);

        let config = env_config(&ENV_CONFIG.replace(
            "NOCACHE = { provider = \"plain\", value = \"nc\", daemon_cache = false }\n",
            "",
        ));
        let state = seed(&config, "exec", &[("FOO", "foo"), ("BAR", "bar")]).await;
        let Response::Env { document } = respond(&config, &req, None, &state).await else {
            panic!("expected a hit");
        };
        assert_eq!(document.set.len(), 2);
    }

    #[tokio::test]
    async fn resolve_env_derives_the_cache_purpose_from_the_scope() {
        let config = env_config(ENV_CONFIG);
        let state = seed(&config, "exec", &[("FOO", "foo")]).await;
        let shell = env_request(EnvScope::Shell, Some(&["FOO"]));
        assert!(matches!(
            respond(&config, &shell, None, &state).await,
            Response::EnvMiss { .. }
        ));
        seed_into(&state, &config, "hook-env", &[("FOO", "foo")]).await;
        assert!(matches!(
            respond(&config, &shell, None, &state).await,
            Response::Env { .. }
        ));
        // `env = "exec"` is not injectable into a shell.
        let bar = env_request(EnvScope::Shell, Some(&["BAR"]));
        assert!(matches!(
            respond(&config, &bar, None, &state).await,
            Response::EnvRejected(_)
        ));
    }

    #[tokio::test]
    async fn resolve_env_checks_the_protocol_before_anything_else() {
        let current_protocol = u32::from(WIRE_VERSION);
        for protocol in [MIN_PROTOCOL - 1, current_protocol + 1] {
            let mut req = env_request(EnvScope::Exec, None);
            req.protocol = protocol;
            // The request's cwd and config do not exist; the protocol check comes first.
            req.cwd = PathBuf::from("/nonexistent/fnox-test");
            let response = process_request(
                Request::ResolveEnv(req),
                empty_state(),
                Arc::new(Mutex::new(())),
            )
            .await
            .unwrap();
            assert!(
                matches!(response, Response::UnsupportedProtocol { min: MIN_PROTOCOL, max } if max == current_protocol),
                "{response:?}"
            );
            let response = process_request(
                Request::Hello { protocol },
                empty_state(),
                Arc::new(Mutex::new(())),
            )
            .await
            .unwrap();
            assert!(matches!(
                response,
                Response::UnsupportedProtocol { min: MIN_PROTOCOL, max } if max == current_protocol
            ));
        }
    }

    #[tokio::test]
    async fn hello_reports_the_protocol_range_and_pid() {
        let response = process_request(
            Request::Hello {
                protocol: u32::from(WIRE_VERSION),
            },
            empty_state(),
            Arc::new(Mutex::new(())),
        )
        .await
        .unwrap();
        let Response::Hello {
            protocol,
            min_protocol,
            fnox_version,
            pid,
        } = response
        else {
            panic!("expected hello");
        };
        assert_eq!(
            (protocol, min_protocol),
            (u32::from(WIRE_VERSION), MIN_PROTOCOL)
        );
        assert_eq!(fnox_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(pid, std::process::id());
    }

    // ---- socket key parity ----

    fn parity_cli() -> crate::commands::Cli {
        crate::commands::Cli {
            config: PathBuf::from("fnox.toml"),
            profile: Vec::new(),
            verbose: false,
            age_key_file: None,
            if_missing: None,
            no_color: false,
            no_daemon: false,
            no_defaults: false,
            non_interactive: false,
            write_profile: None,
            walk_up: false,
            command: crate::commands::Commands::Version(crate::commands::version::VersionCommand),
        }
    }

    /// What the fnox CLI builds its settings from, for these environment variables.
    fn cli_socket_key(
        env: &[(&str, &str)],
    ) -> Result<fnox_client::SocketKey, impl std::fmt::Debug> {
        let layer = usage_rs::config::EnvLayer::new(
            env.iter().map(|(k, v)| (k.to_string(), v.to_string())),
        );
        let settings = crate::settings::Settings::from_layers(None, &layer)?;
        Ok::<_, jdx_err::Report>(
            ResolveContext::from_cli_and_settings(&parity_cli(), Some(&settings)).socket_key(),
        )
    }

    // V3: the boolean words usage-rs accepts, and everything else the client must agree on.
    #[test]
    fn socket_key_matches_what_the_cli_resolves() {
        use fnox_client::{CliFlags, SocketKey};
        let home = std::env::var("HOME").expect("HOME is set for tests");
        let mut cases: Vec<Vec<(&str, String)>> = vec![Vec::new()];
        for profile in ["staging, prod", "../bad", "", "dev", "a,,b", "ok,../bad"] {
            cases.push(vec![("FNOX_PROFILE", profile.to_string())]);
        }
        for word in [
            "1", "true", "TRUE", "True", "yes", "Yes", "y", "Y", "on", "ON", "0", "false", "no",
            "n", "off", "OFF", "",
        ] {
            cases.push(vec![("FNOX_NO_DEFAULTS", word.to_string())]);
        }
        for value in ["warn", "error", ""] {
            cases.push(vec![("FNOX_IF_MISSING", value.to_string())]);
        }
        for value in ["~/k", "/abs/k", "~", "~other/k", "rel/k", ""] {
            cases.push(vec![("FNOX_AGE_KEY_FILE", value.to_string())]);
        }
        cases.push(vec![
            ("FNOX_PROFILE", "staging, prod".to_string()),
            ("FNOX_NO_DEFAULTS", "on".to_string()),
            ("FNOX_IF_MISSING", "ignore".to_string()),
            ("FNOX_AGE_KEY_FILE", "~/k".to_string()),
        ]);

        for case in cases {
            let env: Vec<(&str, &str)> = case.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let cli = cli_socket_key(&env).expect("these inputs resolve");
            // The client reads HOME from the environment it is given.
            let get = |name: &str| {
                if name == "HOME" {
                    return Some(home.clone());
                }
                env.iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.to_string())
            };
            let client = SocketKey::from_cli_env(&CliFlags::default(), &get);
            assert_eq!(client, cli, "environment: {env:?}");
            // SocketKey's component-wise equality hides byte differences the hash sees.
            let rt = RuntimeEnv {
                xdg_runtime_dir: Some(PathBuf::from("/run/user/1000")),
                socket_dir: None,
                tmpdir: PathBuf::from("/tmp"),
                euid: 1000,
            };
            assert_eq!(client.socket_path(&rt), cli.socket_path(&rt), "{env:?}");
        }
    }

    // `maybe` is not a boolean word. fnox resolves its settings without it
    // (the default stands), and the client reads it as false: the same key.
    #[test]
    fn an_unrecognized_boolean_word_is_false_for_the_client() {
        use fnox_client::{CliFlags, SocketKey};
        let cli = cli_socket_key(&[("FNOX_NO_DEFAULTS", "maybe")]).expect("resolves");
        let get = |name: &str| (name == "FNOX_NO_DEFAULTS").then(|| "maybe".to_string());
        let client = SocketKey::from_cli_env(&CliFlags::default(), &get);
        assert_eq!(client, cli);
        assert_eq!(client, SocketKey::new(&[], false, None, None));
    }

    #[test]
    fn the_settings_registry_is_reachable_from_tests() {
        // V8
        assert!(
            crate::settings::SettingsData::SETTINGS_REGISTRY
                .lookup("no_defaults")
                .is_some()
        );
    }

    #[test]
    fn cli_flags_override_the_environment_in_the_context() {
        let mut cli = parity_cli();
        cli.profile = vec!["cli".to_string()];
        cli.no_defaults = true;
        cli.if_missing = Some("error".to_string());
        let layer = usage_rs::config::EnvLayer::new([
            ("FNOX_PROFILE".to_string(), "env".to_string()),
            ("FNOX_IF_MISSING".to_string(), "ignore".to_string()),
        ]);
        let settings = crate::settings::Settings::from_layers(None, &layer).unwrap();
        let key = ResolveContext::from_cli_and_settings(&cli, Some(&settings)).socket_key();
        let flags = fnox_client::CliFlags {
            profile: vec!["cli".to_string()],
            no_defaults: true,
            if_missing: Some("error".to_string()),
        };
        let get = |name: &str| match name {
            "FNOX_PROFILE" => Some("env".to_string()),
            "FNOX_IF_MISSING" => Some("ignore".to_string()),
            _ => None,
        };
        assert_eq!(fnox_client::SocketKey::from_cli_env(&flags, &get), key);
    }

    // Dropping a call must not leave a thread blocked on the daemon's reply.
    #[cfg(unix)]
    #[test]
    fn dropping_a_call_does_not_wait_for_the_daemon() {
        use std::os::unix::net::UnixListener;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hang.sock");
        let listener = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            std::thread::sleep(std::time::Duration::from_secs(30));
        });
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            tokio::spawn(super::call(path.clone(), Request::Status));
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        });
        let start = std::time::Instant::now();
        drop(rt);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(2),
            "dropping the runtime waited {:?}",
            start.elapsed()
        );
    }

    // The daemon's named pipe serves both the async and the blocking client, and
    // names no pipe of another user.
    #[cfg(windows)]
    #[tokio::test]
    async fn named_pipe_round_trip() {
        use fnox_client::wire::{CallOptions, Response};
        let key = fnox_client::SocketKey::new(&["pipe-test".to_string()], false, None, None);
        let name = key.socket_path(&RuntimeEnv::from_process());
        let mut listener = super::Listener::bind(&name).await.unwrap();
        assert!(
            super::Listener::bind(&name).await.is_err(),
            "a second daemon must not adopt the pipe"
        );
        let state = Arc::new(Mutex::new(DaemonState::default()));
        let lock = Arc::new(Mutex::new(()));
        let (shutdown_tx, _shutdown_rx) = tokio::sync::mpsc::unbounded_channel();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let stream = listener.accept().await.unwrap();
                super::verify_peer(&stream).unwrap();
                super::handle_connection(stream, state.clone(), lock.clone(), shutdown_tx.clone())
                    .await
                    .unwrap();
            }
        });

        let response = super::call(name.clone(), Request::Status).await.unwrap();
        assert!(matches!(response, Response::Status { .. }), "{response:?}");
        let blocking_name = name.clone();
        let response = tokio::task::spawn_blocking(move || {
            fnox_client::wire::call(
                &blocking_name,
                &Request::Status,
                &CallOptions::with_timeout(std::time::Duration::from_secs(5)),
            )
        })
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(response, Response::Status { .. }), "{response:?}");
        server.await.unwrap();

        assert!(
            super::call(name, Request::Status)
                .await
                .unwrap_err()
                .is_socket_missing()
        );
    }
}
