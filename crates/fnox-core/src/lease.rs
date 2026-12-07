use crate::config::Config;
use crate::env;
use crate::error::{FnoxError, Result};
use crate::providers::{self, ProviderCapability};
use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Default lease duration when none is specified
pub const DEFAULT_LEASE_DURATION: &str = "15m";

/// Buffer in seconds before expiry when a cached lease is no longer considered reusable
pub const LEASE_REUSE_BUFFER_SECS: i64 = 300;

/// A record of an issued lease, stored in the lease ledger
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseRecord {
    pub lease_id: String,
    pub backend_name: String,
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_credentials: Option<IndexMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption_provider: Option<String>,
    /// Credentials kept only so the lease can be revoked later, never handed
    /// to a command, encrypted with `encryption_provider`. The proxy records
    /// its leases this way: a backend such as GitHub App revokes a token by
    /// authenticating with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoke_credentials: Option<IndexMap<String, String>>,
    /// Hash of the backend config at lease creation time, used to invalidate
    /// cached credentials when the config changes (e.g., role ARN rotation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_hash: Option<String>,
    /// Non-secret details the backend reported when it minted the lease
    /// (see [`crate::lease_backends::Lease::metadata`])
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub metadata: IndexMap<String, serde_json::Value>,
}

/// The lease ledger, tracking all issued leases
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LeaseLedger {
    #[serde(default)]
    pub leases: Vec<LeaseRecord>,
}

/// RAII guard for the ledger file lock. The lock is released when dropped.
pub struct LedgerLockGuard {
    _lock: xx::fslock::LockFile,
}

/// Determine the project directory for scoping the lease ledger.
///
/// Uses `Config::project_dir` (the nearest directory to cwd containing a config
/// file, set during recursive loading) when available. Falls back to resolving
/// `config_path` against cwd for non-recursive loads (explicit `--config` flag).
pub fn project_dir_from_config(config: &crate::config::Config, config_path: &Path) -> PathBuf {
    if let Some(ref dir) = config.project_dir {
        return dir.clone();
    }
    // Fallback for explicit --config paths
    let resolved = if config_path.is_relative() {
        std::env::current_dir()
            .map(|cwd| cwd.join(config_path))
            .unwrap_or_else(|_| config_path.to_path_buf())
    } else {
        config_path.to_path_buf()
    };
    resolved
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

/// Hash a project directory path to produce a unique ledger filename.
/// Uses blake3 for stability across Rust toolchain upgrades (DefaultHasher
/// is explicitly not guaranteed to be stable across releases).
fn hash_project_dir(project_dir: &Path) -> String {
    let hash = blake3::hash(project_dir.to_string_lossy().as_bytes());
    hash.to_hex()[..16].to_string()
}

impl LeaseLedger {
    /// Path to the lease ledger file, scoped to a project directory.
    /// Uses `~/.local/state/fnox/leases/` (XDG state dir).
    fn ledger_path(project_dir: &Path) -> PathBuf {
        let hash = hash_project_dir(project_dir);
        env::FNOX_STATE_DIR
            .join("leases")
            .join(format!("{hash}.toml"))
    }

    /// Acquire an exclusive file lock for the ledger.
    /// Returns a guard that releases the lock on drop.
    ///
    /// Locks a separate `.lock` sentinel file rather than the data file itself,
    /// because `save()` uses atomic rename which replaces the data file's inode.
    /// Locking the data file directly would break mutual exclusion: after rename,
    /// new processes would lock the new inode while the old process holds the old one.
    pub fn lock(project_dir: &Path) -> Result<LedgerLockGuard> {
        let ledger_path = Self::ledger_path(project_dir);
        let lock_path = ledger_path.with_extension("lock");
        let lock = xx::fslock::FSLock::new(&lock_path)
            .lock()
            .map_err(|e| FnoxError::Config(format!("Failed to acquire ledger lock: {e}")))?;
        Ok(LedgerLockGuard { _lock: lock })
    }

    /// Load the lease ledger from disk, creating an empty one if it doesn't exist.
    /// The ledger is scoped to the project directory (parent of the config file).
    /// Caller should hold a `LedgerLockGuard` when performing load → mutate → save.
    pub fn load(project_dir: &Path) -> Result<Self> {
        let path = Self::ledger_path(project_dir);
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(&path).map_err(|e| FnoxError::ConfigReadFailed {
            path: path.clone(),
            source: e,
        })?;
        let ledger: Self = toml_edit::de::from_str(&content)
            .map_err(|e| FnoxError::ConfigParseError { source: e })?;
        Ok(ledger)
    }

    /// Save the lease ledger to disk, pruning stale entries first
    pub fn save(&self, project_dir: &Path) -> Result<()> {
        let path = Self::ledger_path(project_dir);
        // Ensure leases directory exists
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| FnoxError::CreateDirFailed {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        // Compact: drop entries that are revoked or expired more than 24h ago.
        // For records with no expiry (e.g., command backend with no expires_at),
        // use created_at + 24h as a staleness bound to prevent unbounded growth.
        let cutoff = Utc::now() - chrono::Duration::hours(24);
        let mut compacted = self.clone();
        compacted.leases.retain(|r| {
            if r.revoked {
                // Keep revoked records for audit visibility only if they have
                // an expiry within the window. Revoked records with no expiry
                // use created_at + 24h as the cutoff.
                return match r.expires_at {
                    Some(exp) => exp > cutoff,
                    None => r.created_at > cutoff,
                };
            }
            match r.expires_at {
                Some(exp) => exp > cutoff,
                // Kept for a later revocation, so a lease that never expires
                // isn't forgotten while still valid
                None if r.revoke_credentials.is_some() => true,
                // No expiry: prune if created more than 24h ago
                None => r.created_at > cutoff,
            }
        });
        let content = toml_edit::ser::to_string_pretty(&compacted)
            .map_err(|e| FnoxError::ConfigSerializeError { source: e })?;
        // Atomic write: write to a temp file then rename, so readers never see
        // a partially-written or truncated ledger (crash safety).
        let tmp_path = path.with_extension("toml.tmp");
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)
                .and_then(|mut f| std::io::Write::write_all(&mut f, content.as_bytes()))
                .map_err(|e| FnoxError::ConfigWriteFailed {
                    path: tmp_path.clone(),
                    source: e,
                })?;
        }
        #[cfg(not(unix))]
        fs::write(&tmp_path, &content).map_err(|e| FnoxError::ConfigWriteFailed {
            path: tmp_path.clone(),
            source: e,
        })?;
        fs::rename(&tmp_path, &path).map_err(|e| FnoxError::ConfigWriteFailed {
            path: path.clone(),
            source: e,
        })?;
        Ok(())
    }

    /// Add a new lease record to the ledger
    pub fn add(&mut self, record: LeaseRecord) {
        self.leases.push(record);
    }

    /// Mark a lease as revoked by ID, clearing any cached credentials
    pub fn mark_revoked(&mut self, lease_id: &str) -> bool {
        match self.leases.iter().position(|r| r.lease_id == lease_id) {
            Some(index) => {
                self.mark_revoked_at(index);
                true
            }
            None => false,
        }
    }

    /// Mark the record at `index` as revoked, clearing any cached credentials.
    /// Lease IDs are not guaranteed unique (the command backend takes them from
    /// its script), so bulk revocation addresses records by position.
    pub fn mark_revoked_at(&mut self, index: usize) {
        let record = &mut self.leases[index];
        record.revoked = true;
        record.cached_credentials = None;
        record.revoke_credentials = None;
        record.encryption_provider = None;
    }

    /// Get all active (non-revoked, non-expired) leases
    pub fn active_leases(&self) -> Vec<&LeaseRecord> {
        let now = Utc::now();
        self.leases
            .iter()
            .filter(|r| !r.revoked && r.expires_at.is_none_or(|exp| exp > now))
            .collect()
    }

    /// Get all expired (non-revoked) leases
    pub fn expired_leases(&self) -> Vec<&LeaseRecord> {
        let now = Utc::now();
        self.leases
            .iter()
            .filter(|r| !r.revoked && r.expires_at.is_some_and(|exp| exp <= now))
            .collect()
    }

    /// Find a lease by ID
    pub fn find(&self, lease_id: &str) -> Option<&LeaseRecord> {
        self.leases.iter().find(|r| r.lease_id == lease_id)
    }

    /// Find a reusable cached lease for the given backend name and config hash.
    /// Returns the lease with the latest expiry that is still valid (with buffer).
    /// Never-expiring leases (expires_at: None) are ranked highest.
    /// Leases with a mismatched config_hash are skipped to prevent returning
    /// stale credentials after backend config changes (e.g., role ARN rotation).
    pub fn find_reusable(&self, backend_name: &str, config_hash: &str) -> Option<&LeaseRecord> {
        self.leases
            .iter()
            .filter(|r| {
                r.backend_name == backend_name
                    && r.is_reusable()
                    && r.config_hash.as_deref().is_none_or(|h| h == config_hash)
            })
            .max_by_key(|r| match r.expires_at {
                None => DateTime::<Utc>::MAX_UTC,
                Some(exp) => exp,
            })
    }
}

impl LeaseRecord {
    /// Check if this lease can be reused: not revoked, has cached credentials,
    /// and expires_at minus buffer is still in the future.
    pub fn is_reusable(&self) -> bool {
        if self.revoked || self.cached_credentials.is_none() {
            return false;
        }
        match self.expires_at {
            Some(exp) => {
                let buffer = chrono::Duration::seconds(LEASE_REUSE_BUFFER_SECS);
                exp - buffer > Utc::now()
            }
            None => true, // No expiry means it's always valid
        }
    }
}

/// RAII guard that removes temporary process env vars on drop.
/// Ensures cleanup on all exit paths, including early returns from `?`.
#[derive(Default)]
pub struct TempEnvGuard {
    pub keys: Vec<String>,
}

impl Drop for TempEnvGuard {
    fn drop(&mut self) {
        for key in &self.keys {
            // TODO: unsafe remove_var on a multi-threaded Tokio runtime is
            // technically UB. Refactor to pass credentials explicitly.
            unsafe { std::env::remove_var(key) };
        }
    }
}

/// Parse a human-readable duration string (e.g., "15m", "1h", "2h30m")
pub fn parse_duration(s: &str) -> Result<std::time::Duration> {
    let s = s.trim();
    let mut total_secs: u64 = 0;
    let mut current_num = String::new();

    for c in s.chars() {
        if c.is_ascii_digit() {
            current_num.push(c);
        } else {
            let num: u64 = current_num
                .parse()
                .map_err(|_| FnoxError::Config(format!("Invalid duration: '{s}'")))?;
            current_num.clear();

            match c {
                's' => total_secs += num,
                'm' => total_secs += num * 60,
                'h' => total_secs += num * 3600,
                'd' => total_secs += num * 86400,
                _ => {
                    return Err(FnoxError::Config(format!(
                        "Invalid duration unit '{c}' in '{s}'. Use s, m, h, or d"
                    )));
                }
            }
        }
    }

    // If there's a trailing number with no unit, treat as seconds
    if !current_num.is_empty() {
        let num: u64 = current_num
            .parse()
            .map_err(|_| FnoxError::Config(format!("Invalid duration: '{s}'")))?;
        total_secs += num;
    }

    if total_secs == 0 {
        return Err(FnoxError::Config(
            "Duration must be greater than 0".to_string(),
        ));
    }

    Ok(std::time::Duration::from_secs(total_secs))
}

/// Result of searching for an encryption provider
pub enum EncryptionProviderResult {
    /// No encryption-capable default_provider is configured
    NotConfigured,
    /// An encryption provider was found and instantiated
    Available(String, Box<dyn providers::Provider>),
    /// An encryption provider is configured but failed to instantiate
    Unavailable(String, FnoxError),
}

/// Find an encryption provider if one is configured (default_provider with Encryption capability)
pub async fn find_encryption_provider(
    config: &Config,
    profile: &[String],
) -> EncryptionProviderResult {
    let provider_name = match config.get_default_provider(profile) {
        Ok(Some(name)) => name,
        _ => return EncryptionProviderResult::NotConfigured,
    };

    let providers_map = match config.get_providers(profile) {
        Ok(providers) => providers,
        Err(error) => return EncryptionProviderResult::Unavailable(provider_name, error),
    };
    let provider_config = match providers_map.get(&provider_name) {
        Some(c) => c,
        None => return EncryptionProviderResult::NotConfigured,
    };

    let provider =
        match providers::get_provider_resolved(config, profile, &provider_name, provider_config)
            .await
        {
            Ok(p) => p,
            Err(e) => {
                return EncryptionProviderResult::Unavailable(provider_name, e);
            }
        };

    if provider
        .capabilities()
        .contains(&ProviderCapability::Encryption)
    {
        EncryptionProviderResult::Available(provider_name, provider)
    } else {
        EncryptionProviderResult::NotConfigured
    }
}

/// Record a lease result in the ledger (add + save). No lock management —
/// the caller must hold the ledger lock. Shared by `create_and_record_lease`
/// and `resolve_lease` to avoid duplicating the add+save+warn pattern.
#[allow(clippy::too_many_arguments)]
fn record_lease(
    ledger: &mut LeaseLedger,
    result: &crate::lease_backends::Lease,
    backend_name: &str,
    label: &str,
    config_hash: String,
    cached_credentials: Option<IndexMap<String, String>>,
    encryption_provider: Option<String>,
    project_dir: &Path,
) {
    ledger.add(LeaseRecord {
        lease_id: result.lease_id.clone(),
        backend_name: backend_name.to_string(),
        label: label.to_string(),
        created_at: Utc::now(),
        expires_at: result.expires_at,
        revoked: false,
        cached_credentials,
        encryption_provider,
        revoke_credentials: None,
        config_hash: Some(config_hash),
        metadata: result.metadata.clone(),
    });
    if let Err(save_err) = ledger.save(project_dir) {
        tracing::warn!(
            "Lease '{}' created for backend '{}' but ledger save failed: {}. \
             This lease is untracked and must be revoked manually.",
            result.lease_id,
            backend_name,
            save_err
        );
    }
}

/// Create a lease, cache credentials, and record it in the ledger.
/// Used by `fnox lease create` where the caller manages its own lock.
#[allow(clippy::too_many_arguments)]
pub async fn create_and_record_lease(
    backend: &dyn crate::lease_backends::LeaseBackend,
    backend_name: &str,
    label: &str,
    duration: std::time::Duration,
    config_hash: String,
    config: &Config,
    profile: &[String],
    ledger: &mut LeaseLedger,
    project_dir: &Path,
) -> Result<crate::lease_backends::Lease> {
    let result = backend.create_lease(duration, label).await?;

    let (cached_credentials, encryption_provider) = if backend.cacheable() {
        cache_credentials(config, profile, &result.credentials, &result.lease_id).await
    } else {
        (None, None)
    };

    record_lease(
        ledger,
        &result,
        backend_name,
        label,
        config_hash,
        cached_credentials,
        encryption_provider,
        project_dir,
    );

    Ok(result)
}

/// Set resolved secrets as process env vars so lease backend SDKs can find
/// master credentials during lease creation. Returns temp files that must be
/// kept alive for the duration of the operation (for `as_file` secrets).
///
/// # Safety
/// Uses `unsafe { std::env::set_var }` which is technically UB on a
/// multi-threaded Tokio runtime. TODO: refactor to pass credentials explicitly.
pub fn set_secrets_as_env(
    resolved_secrets: &IndexMap<String, Option<String>>,
    profile_secrets: &IndexMap<String, crate::config::SecretConfig>,
    guard: &mut TempEnvGuard,
) -> Result<Vec<tempfile::NamedTempFile>> {
    let mut temp_files = Vec::new();
    for (key, value) in resolved_secrets {
        if let Some(value) = value {
            let env_value = if profile_secrets.get(key).is_some_and(|sc| sc.as_file) {
                let temp_file = crate::temp_file_secrets::create_ephemeral_secret_file(key, value)?;
                let path = temp_file.path().to_string_lossy().to_string();
                temp_files.push(temp_file);
                path
            } else {
                value.clone()
            };
            unsafe { std::env::set_var(key, &env_value) };
            guard.keys.push(key.clone());
        }
    }
    Ok(temp_files)
}

/// Load the secrets a lease backend reads from the environment (its parent
/// credentials) into the process environment, so revoking a lease can
/// authenticate the same way creating it did. Only the secrets the backend
/// consumes, plus the default encryption provider's own dependencies (needed to
/// decrypt cached credentials) and everything those secrets depend on, are
/// resolved. A backend with unknown inputs, such
/// as `command`, gets the whole profile.
///
/// Returns the temp files backing `as_file` secrets; keep them alive while the
/// backend runs.
pub async fn load_backend_secrets(
    lease_config: &crate::lease_backends::LeaseBackendConfig,
    config: &Config,
    profile: &[String],
    guard: &mut TempEnvGuard,
) -> Result<Vec<tempfile::NamedTempFile>> {
    let all_secrets = config.get_secrets(profile)?;
    let needed: IndexMap<_, _> = if lease_config.has_known_inputs() {
        let mut roots: Vec<String> = lease_config
            .consumed_env_vars()
            .iter()
            .map(|k| k.to_string())
            .collect();
        if let Ok(Some(default_provider)) = config.get_default_provider(profile)
            && let Some(provider_config) = config.get_providers(profile)?.get(&default_provider)
        {
            roots.extend(
                provider_config
                    .env_dependencies()
                    .iter()
                    .map(|d| d.to_string()),
            );
        }
        // A parent credential can live behind a provider that needs its own
        // secret (a 1Password token, an age key), or reference another secret,
        // so resolve everything those depend on too.
        crate::secret_resolver::dependency_closure(config, profile, &all_secrets, &roots)?
    } else {
        all_secrets
    };
    if needed.is_empty() {
        return Ok(Vec::new());
    }
    let resolved = crate::secret_resolver::resolve_secrets_batch(config, profile, &needed).await?;
    set_secrets_as_env(&resolved, &needed, guard)
}

/// Encrypt credential values using an encryption provider
pub async fn encrypt_credentials(
    provider: &dyn providers::Provider,
    credentials: &IndexMap<String, String>,
) -> Result<IndexMap<String, String>> {
    let mut encrypted = IndexMap::new();
    for (key, value) in credentials {
        let enc = provider.encrypt(value).await?;
        encrypted.insert(key.clone(), enc);
    }
    Ok(encrypted)
}

/// Decrypt cached credential values using an encryption provider
pub async fn decrypt_credentials(
    provider: &dyn providers::Provider,
    cached: &IndexMap<String, String>,
) -> Result<IndexMap<String, String>> {
    let mut decrypted = IndexMap::new();
    for (key, value) in cached {
        let dec = provider.get_secret(value).await?;
        decrypted.insert(key.clone(), dec);
    }
    Ok(decrypted)
}

/// Determine how to cache credentials: encrypt if a provider is available,
/// skip caching if the provider is configured but unavailable, or store
/// plaintext if no encryption provider is configured.
pub async fn cache_credentials(
    config: &Config,
    profile: &[String],
    credentials: &IndexMap<String, String>,
    lease_id: &str,
) -> (Option<IndexMap<String, String>>, Option<String>) {
    match find_encryption_provider(config, profile).await {
        EncryptionProviderResult::Available(enc_name, provider) => {
            match encrypt_credentials(provider.as_ref(), credentials).await {
                Ok(encrypted) => {
                    tracing::debug!("Caching encrypted credentials for lease '{}'", lease_id);
                    (Some(encrypted), Some(enc_name))
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to encrypt credentials for caching: {}, skipping cache",
                        e
                    );
                    (None, None)
                }
            }
        }
        EncryptionProviderResult::Unavailable(enc_name, e) => {
            tracing::warn!(
                "Encryption provider '{}' configured but unavailable: {}, skipping credential cache",
                enc_name,
                e
            );
            (None, None)
        }
        EncryptionProviderResult::NotConfigured => {
            tracing::debug!(
                "No encryption provider, caching plaintext credentials for lease '{}'",
                lease_id
            );
            (Some(credentials.clone()), None)
        }
    }
}

/// Data extracted from a cached lease entry. All fields are cloned so the
/// ledger (and its file lock) can be released before any async work.
pub struct CachedEntry {
    pub credentials: IndexMap<String, String>,
    pub encryption_provider: Option<String>,
    pub lease_id: String,
}

/// Synchronous ledger lookup: find a reusable cached entry and clone the
/// relevant fields. This is safe to call under a file lock since it performs
/// no I/O beyond the already-loaded ledger.
pub fn find_cached_entry(
    ledger: &LeaseLedger,
    name: &str,
    config_hash: &str,
) -> Option<CachedEntry> {
    let cached_lease = ledger.find_reusable(name, config_hash)?;
    let cached_creds = cached_lease.cached_credentials.as_ref()?;
    Some(CachedEntry {
        credentials: cached_creds.clone(),
        encryption_provider: cached_lease.encryption_provider.clone(),
        lease_id: cached_lease.lease_id.clone(),
    })
}

/// Fails with the missing Cargo feature when `lease_config`'s backend is left
/// out of this build and no cached credentials could stand in for it.
///
/// Callers run this before resolving the lease's inputs, so a backend that
/// could not use them reports the feature rather than a provider error.
pub fn ensure_lease_usable(
    name: &str,
    lease_config: &crate::lease_backends::LeaseBackendConfig,
    project_dir: &Path,
) -> Result<()> {
    let Err(error) = lease_config.ensure_in_build() else {
        return Ok(());
    };
    let cached = {
        let _lock = LeaseLedger::lock(project_dir)?;
        let ledger = LeaseLedger::load(project_dir)?;
        find_cached_entry(&ledger, name, &lease_config.config_hash()).is_some()
    };
    if cached { Ok(()) } else { Err(error) }
}

/// Resolve a [`CachedEntry`] into usable credentials, decrypting if needed.
/// Returns `None` if decryption fails (caller should create a fresh lease).
///
/// When called from `get.rs` the plaintext branch is unreachable because
/// `resolve_from_lease` returns early for plaintext entries before calling
/// this function. The plaintext path is exercised via `resolve_lease`'s
/// TOCTOU cache check (shared by both `fnox exec` and `fnox get`).
pub async fn resolve_cached_entry(
    entry: CachedEntry,
    config: &Config,
    profile: &[String],
    backend_name: &str,
) -> Option<IndexMap<String, String>> {
    if let Some(ref enc_provider_name) = entry.encryption_provider {
        try_decrypt_cached(
            config,
            profile,
            enc_provider_name,
            &entry.credentials,
            &entry.lease_id,
            backend_name,
        )
        .await
    } else {
        tracing::debug!(
            "Reusing cached plaintext lease '{}' for backend '{}'",
            entry.lease_id,
            backend_name
        );
        Some(entry.credentials)
    }
}

/// Attempt to decrypt cached credentials using the named encryption provider.
/// Returns `None` if the provider is unavailable or decryption fails.
pub async fn try_decrypt_cached(
    config: &Config,
    profile: &[String],
    enc_provider_name: &str,
    cached_creds: &IndexMap<String, String>,
    lease_id: &str,
    backend_name: &str,
) -> Option<IndexMap<String, String>> {
    match find_encryption_provider(config, profile).await {
        EncryptionProviderResult::Available(found_name, provider)
            if found_name == enc_provider_name =>
        {
            match decrypt_credentials(provider.as_ref(), cached_creds).await {
                Ok(decrypted) => {
                    tracing::debug!(
                        "Reusing cached encrypted lease '{}' for backend '{}'",
                        lease_id,
                        backend_name
                    );
                    Some(decrypted)
                }
                Err(e) => {
                    tracing::warn!(
                        "Failed to decrypt cached lease '{}': {}, creating fresh lease",
                        lease_id,
                        e
                    );
                    None
                }
            }
        }
        _ => {
            tracing::warn!(
                "Encryption provider '{}' not available for cached lease '{}', creating fresh lease",
                enc_provider_name,
                lease_id
            );
            None
        }
    }
}

/// Resolve a lease backend into credentials, reusing cached credentials when available.
/// Shared between `fnox exec` and `fnox get`.
///
/// Manages its own ledger locks with minimal scope: a short lock for the
/// cache check (sync read, release, async decrypt), the lease creation
/// network call and credential encryption run with no lock held, and a final
/// short lock for the ledger write. This prevents concurrent `fnox get`/`exec`
/// calls from serializing on a single lock for the duration of network I/O.
///
/// When `skip_cache` is true the initial cache check is skipped entirely. Use
/// this when the caller has already performed a cache lookup and decryption
/// attempt (e.g. `get.rs` does its own encrypted-cache check after injecting
/// encryption-provider credentials), avoiding a redundant network round-trip
/// to the encryption provider on cache-miss.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_lease(
    name: &str,
    lease_config: &crate::lease_backends::LeaseBackendConfig,
    config: &Config,
    profile: &[String],
    project_dir: &Path,
    prereq_missing: Option<&str>,
    label_prefix: &str,
    skip_cache: bool,
) -> Result<IndexMap<String, String>> {
    let config_hash = lease_config.config_hash();

    if !skip_cache {
        // Cache check: sync ledger read under a short lock, then release
        // before async decryption. Guards against a concurrent process writing
        // a valid cache entry between an earlier check and now.
        let cached_entry = {
            let _lock = LeaseLedger::lock(project_dir)?;
            let ledger = LeaseLedger::load(project_dir)?;
            find_cached_entry(&ledger, name, &config_hash)
        };
        if let Some(entry) = cached_entry
            && let Some(creds) = resolve_cached_entry(entry, config, profile, name).await
        {
            return Ok(creds);
        }
    }

    // Cached credentials need no backend, but anything past here does: name
    // a missing feature before asking for credentials it could not use.
    lease_config.ensure_in_build()?;
    if let Some(missing) = prereq_missing {
        return Err(FnoxError::Config(format!(
            "Lease '{}': no usable cached credentials and \
             prerequisites are missing: {}\n\
             Run 'fnox lease create -i {}' to set up credentials interactively.",
            name, missing, name
        )));
    }
    let backend = lease_config.create_backend()?;

    let duration_str = lease_config.duration().unwrap_or(DEFAULT_LEASE_DURATION);
    let duration = parse_duration(duration_str)?;

    let max_duration = backend.max_lease_duration();
    if duration > max_duration {
        return Err(FnoxError::Config(format!(
            "Lease duration '{}' for '{}' exceeds maximum {:?}",
            duration_str, name, max_duration
        )));
    }

    // Create the lease (async network call) with no lock held.
    let label = format!("fnox-{}-{}", label_prefix, name);
    let result = backend.create_lease(duration, &label).await?;

    tracing::debug!(
        "Created lease '{}' for backend '{}' (expires {:?})",
        result.lease_id,
        name,
        result.expires_at
    );

    // Encrypt credentials for caching (async, may call encryption provider).
    // Backends whose credentials are spent by first use are never cached.
    let (cached_credentials, encryption_provider) = if backend.cacheable() {
        cache_credentials(config, profile, &result.credentials, &result.lease_id).await
    } else {
        (None, None)
    };

    // Acquire lock only for the synchronous ledger write.
    {
        let _lock = LeaseLedger::lock(project_dir)?;
        let mut ledger = LeaseLedger::load(project_dir)?;
        record_lease(
            &mut ledger,
            &result,
            name,
            &label,
            config_hash,
            cached_credentials,
            encryption_provider,
            project_dir,
        );
    }

    Ok(result.credentials)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_duration_minutes() {
        assert_eq!(parse_duration("15m").unwrap().as_secs(), 900);
    }

    #[test]
    fn test_parse_duration_hours() {
        assert_eq!(parse_duration("1h").unwrap().as_secs(), 3600);
    }

    #[test]
    fn test_parse_duration_combined() {
        assert_eq!(parse_duration("2h30m").unwrap().as_secs(), 9000);
    }

    #[test]
    fn test_parse_duration_seconds() {
        assert_eq!(parse_duration("30s").unwrap().as_secs(), 30);
    }

    #[test]
    fn test_parse_duration_bare_number() {
        assert_eq!(parse_duration("300").unwrap().as_secs(), 300);
    }

    #[test]
    fn test_parse_duration_invalid() {
        assert!(parse_duration("").is_err());
        assert!(parse_duration("0m").is_err());
        assert!(parse_duration("abc").is_err());
    }

    /// A cached lease needs no backend, so a build without the backend's
    /// feature still reuses it, and names the feature once nothing is cached.
    #[cfg(not(feature = "aws"))]
    #[tokio::test]
    async fn left_out_backend_reuses_cached_lease() {
        let lease_config: crate::lease_backends::LeaseBackendConfig = toml_edit::de::from_str(
            "type = \"aws-sts\"\nregion = \"us-east-1\"\nrole_arn = \"arn:aws:iam::1:role/r\"",
        )
        .unwrap();
        let project = tempfile::tempdir().unwrap();
        let project_dir = project.path();
        let ledger_path = LeaseLedger::ledger_path(project_dir);
        let config = Config::new();
        let resolve = || {
            resolve_lease(
                "aws",
                &lease_config,
                &config,
                &[],
                project_dir,
                Some("AWS credentials not found"),
                "test",
                false,
            )
        };

        for err in [
            resolve().await.unwrap_err(),
            ensure_lease_usable("aws", &lease_config, project_dir).unwrap_err(),
        ] {
            assert!(
                matches!(&err, FnoxError::NotInBuild { name, .. } if name == "aws-sts"),
                "{err:?}"
            );
        }

        let creds = IndexMap::from([("AWS_ACCESS_KEY_ID".to_string(), "cached".to_string())]);
        let mut ledger = LeaseLedger::default();
        ledger.add(LeaseRecord {
            lease_id: "lease-1".to_string(),
            backend_name: "aws".to_string(),
            label: "fnox-test-aws".to_string(),
            created_at: Utc::now(),
            expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
            revoked: false,
            cached_credentials: Some(creds.clone()),
            encryption_provider: None,
            revoke_credentials: None,
            config_hash: Some(lease_config.config_hash()),
            metadata: IndexMap::new(),
        });
        ledger.save(project_dir).unwrap();
        let usable = ensure_lease_usable("aws", &lease_config, project_dir);
        let reused = resolve().await;

        let _ = std::fs::remove_file(&ledger_path);
        let _ = std::fs::remove_file(ledger_path.with_extension("lock"));
        usable.unwrap();
        assert_eq!(reused.unwrap(), creds);
    }
}
