use crate::env;
use crate::error::{FnoxError, Result};
use crate::push_targets::PushEntry;
use crate::settings::Settings;
use crate::source_registry;
use crate::spanned::SpannedValue;
use indexmap::IndexMap;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::IsTerminal;
use std::ops::Range;
use std::path::{Path, PathBuf};
use strum::{EnumString, VariantNames};

/// Default config filename, used as the clap default for `--config`.
pub const DEFAULT_CONFIG_FILENAME: &str = "fnox.toml";

/// Return whether a secret name can be used as a shell environment variable.
///
/// Shell integration evaluates generated shell code, so accepting anything
/// broader than a portable identifier would make the name itself part of the
/// command grammar. Keep this deliberately ASCII-only and equivalent to
/// `^[A-Za-z_][A-Za-z0-9_]*$`.
pub fn is_valid_secret_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z' | b'a'..=b'z' | b'_'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn invalid_secret_name_issue(name: &str, profile: Option<&str>) -> crate::error::ValidationIssue {
    let location = profile
        .filter(|profile| *profile != "default")
        .map(|profile| format!(" in profile '{profile}'"))
        .unwrap_or_default();
    crate::error::ValidationIssue::with_help(
        format!("Secret name '{name}'{location} is not a valid environment variable name"),
        "Use only letters, digits, and underscores, starting with a letter or underscore",
    )
}

/// Validate one secret name before it is persisted or used for environment
/// injection.
pub fn validate_secret_name(name: &str) -> Result<()> {
    if is_valid_secret_name(name) {
        Ok(())
    } else {
        Err(FnoxError::ConfigValidationFailed {
            issues: vec![invalid_secret_name_issue(name, None)],
        })
    }
}

/// Returns all config filenames in load order (first = lowest priority, last = highest priority).
///
/// Order: main configs → profile configs (in the order given) → local configs.
/// Within each group, root-level files come first (lower priority), followed by
/// hidden files and then project `.config` files (higher priority).
pub fn all_config_filenames(profiles: &[String]) -> Vec<String> {
    let mut files = vec![
        DEFAULT_CONFIG_FILENAME.to_string(),
        ".fnox.toml".to_string(),
        ".config/fnox.toml".to_string(),
    ];
    for p in profiles.iter().filter(|p| *p != "default") {
        files.push(format!("fnox.{p}.toml"));
        files.push(format!(".fnox.{p}.toml"));
        files.push(format!(".config/fnox.{p}.toml"));
    }
    files.push("fnox.local.toml".to_string());
    files.push(".fnox.local.toml".to_string());
    files.push(".config/fnox.local.toml".to_string());
    files
}

/// Whether a `--config` value triggers the upward directory search.
///
/// Only the bare default filenames do; anything else (including
/// `./fnox.toml` or an absolute path to a `fnox.toml`) is treated as an
/// explicit path and loads just that file, its imports, and the global
/// config.
pub fn uses_config_discovery(path: &Path) -> bool {
    path.components().count() == 1
        && all_config_filenames(&[])
            .iter()
            .any(|f| path == Path::new(f))
}

thread_local! {
    static REPLACEMENT: RefCell<Option<(PathBuf, String)>> = const { RefCell::new(None) };
}

/// While this lives, loading on this thread reads `content` in place of the
/// file at `path`
struct Replacement;

impl Replacement {
    fn new(path: &Path, content: String) -> Self {
        let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        REPLACEMENT.set(Some((path, content)));
        Self
    }
}

impl Drop for Replacement {
    fn drop(&mut self) {
        REPLACEMENT.set(None);
    }
}

fn read_config_file(path: &Path) -> std::io::Result<String> {
    let replaced = REPLACEMENT.with_borrow(|replacement| {
        let (replaced, content) = replacement.as_ref()?;
        (fs::canonicalize(path).ok()? == *replaced).then(|| content.clone())
    });
    match replaced {
        Some(content) => Ok(content),
        None => fs::read_to_string(path),
    }
}

/// The parts of a config file that decide which providers and write
/// protections loading it gives. Of each secret only `read_only` is kept: in
/// `fnox edit` the rest still holds plaintext
fn saved_settings(content: &str) -> Result<String> {
    let mut document = content
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| FnoxError::Config(format!("Invalid TOML after edit: {e}")))?;
    document.retain(|key, _| {
        matches!(
            key,
            "root" | "import" | "providers" | "default_provider" | "profiles" | "secrets"
        )
    });
    if let Some(secrets) = document.get_mut("secrets") {
        keep_only_read_only(secrets);
    }
    if let Some(profiles) = document
        .get_mut("profiles")
        .and_then(|item| item.as_table_like_mut())
    {
        for (_, profile) in profiles.iter_mut() {
            // Keep declaring a profile that only has the parts removed here
            if let Some(table) = profile.as_table_mut() {
                table.set_implicit(false);
            }
            let Some(profile) = profile.as_table_like_mut() else {
                continue;
            };
            if let Some(secrets) = profile.get_mut("secrets") {
                keep_only_read_only(secrets);
            }
            let others: Vec<String> = profile
                .iter()
                .map(|(key, _)| key.to_string())
                .filter(|key| {
                    !matches!(
                        key.as_str(),
                        "inherits" | "providers" | "default_provider" | "secrets"
                    )
                })
                .collect();
            for key in others {
                profile.remove(&key);
            }
        }
    }
    Ok(document.to_string())
}

/// Reduce every entry of a secrets table to its `read_only` setting
fn keep_only_read_only(secrets: &mut toml_edit::Item) {
    let Some(entries) = secrets.as_table_like() else {
        return;
    };
    let mut kept = toml_edit::Table::new();
    for (key, entry) in entries.iter() {
        let mut settings = toml_edit::InlineTable::new();
        if let Some(read_only) = entry
            .as_table_like()
            .and_then(|entry| entry.get("read_only"))
            .and_then(toml_edit::Item::as_value)
        {
            settings.insert("read_only", read_only.clone());
        }
        kept.insert(key, toml_edit::value(settings));
    }
    *secrets = toml_edit::Item::Table(kept);
}

/// Returns the local override filename for a supported config basename.
///
/// Standard and hidden config basenames have corresponding local override files,
/// including when they are stored under a project `.config` directory.
pub fn local_override_filename(path: &Path) -> Option<&'static str> {
    match path.file_name().and_then(|name| name.to_str()) {
        Some("fnox.toml") => Some("fnox.local.toml"),
        Some(".fnox.toml") => Some(".fnox.local.toml"),
        _ => None,
    }
}

/// Find the most appropriate existing config file in `dir` for writing.
///
/// When non-default profiles are active, the last profile is the write target. Its
/// profile-specific file (e.g. `fnox.staging.toml`) is preferred if it exists, so
/// secrets stay scoped to that profile. Otherwise falls back to the lowest-priority
/// existing file. If no config files exist yet, returns `fnox.toml`.
pub fn find_local_config(dir: &Path, profiles: &[String]) -> PathBuf {
    // The last profile is the write target.
    let write_profile = Config::write_profile(profiles);

    // If the write profile is non-default, prefer its config file first
    if write_profile != "default" {
        for name in [
            format!("fnox.{write_profile}.toml"),
            format!(".fnox.{write_profile}.toml"),
            format!(".config/fnox.{write_profile}.toml"),
        ] {
            let path = dir.join(&name);
            if path.exists() {
                return path;
            }
        }
    }

    // Fall back to lowest-priority existing base file.
    // When a non-default profile is active, exclude local files
    // (including their `.config` variants) to avoid silently routing
    // profile-scoped secrets into a gitignored local-override file.
    let is_profiled = profiles.iter().any(|p| p != "default");
    for name in &["fnox.toml", ".fnox.toml", ".config/fnox.toml"] {
        let path = dir.join(name);
        if path.exists() {
            return path;
        }
    }
    if !is_profiled {
        for name in &[
            "fnox.local.toml",
            ".fnox.local.toml",
            ".config/fnox.local.toml",
        ] {
            let path = dir.join(name);
            if path.exists() {
                return path;
            }
        }
    }
    dir.join(DEFAULT_CONFIG_FILENAME)
}

/// Like [`find_local_config`], but when `dir` has no config file of its own,
/// use the nearest parent directory that has one.
///
/// A directory counts as having a config when any config file for any of the
/// `active` profiles or for `write_profile` exists there, including profile-specific and local ones.
/// The file is then picked for `write_profile`, as `find_local_config` does.
/// The walk only considers project configs, so it never falls back to the
/// global config. It does not pass a directory whose config sets `root = true`,
/// since reads never see anything above it either: if that directory has no
/// file eligible for `write_profile`, the result is its `fnox.toml`. When no
/// directory has a config, the result is `dir/fnox.toml`.
pub fn find_local_config_walk_up(dir: &Path, active: &[String], write_profile: &str) -> PathBuf {
    let write = [write_profile.to_string()];
    let mut discovery: Vec<String> = active.to_vec();
    if !discovery.iter().any(|p| p == write_profile) {
        discovery.push(write_profile.to_string());
    }
    let filenames = all_config_filenames(&discovery);
    let existing = |d: &Path| -> Vec<PathBuf> {
        filenames
            .iter()
            .map(|name| d.join(name))
            .filter(|path| path.exists())
            .collect()
    };
    if !existing(dir).is_empty() {
        return find_local_config(dir, &write);
    }
    for parent in dir.ancestors().skip(1) {
        let files = existing(parent);
        if files.is_empty() {
            continue;
        }
        let found = find_local_config(parent, &write);
        // A profile can hide a directory's only file, such as a lone
        // `fnox.local.toml`. Keep walking unless this is the project root.
        if found.exists() || files.iter().any(|f| Config::load(f).is_ok_and(|c| c.root)) {
            return found;
        }
    }
    find_local_config(dir, &write)
}

/// Whether `secret_name` of `profile` is, or would be, in the top-level
/// `[secrets]` of `target_file` rather than in `[profiles.<profile>.secrets]`
fn uses_root_secrets(
    doc: &toml_edit::DocumentMut,
    secret_name: &str,
    profile: &str,
    target_file: &Path,
) -> bool {
    // A profile file's top-level `[secrets]` belongs to that file's own
    // profile; any other profile lives under `[profiles.<name>.secrets]`.
    let own_secrets = match profile_name_from_file(target_file) {
        Some(file_profile) => file_profile == profile,
        None => profile == "default",
    };
    // A profile file may also declare its own profile under
    // `[profiles.<name>.secrets]`; use the root table unless only the
    // nested one has the secret.
    own_secrets
        && (profile_name_from_file(target_file).is_none()
            || doc
                .get("secrets")
                .and_then(|s| s.as_table_like())
                .is_some_and(|t| t.contains_key(secret_name))
            || !doc
                .get("profiles")
                .and_then(|p| p.as_table_like())
                .and_then(|p| p.get(profile))
                .and_then(|p| p.as_table_like())
                .and_then(|p| p.get("secrets"))
                .and_then(|s| s.as_table_like())
                .is_some_and(|t| t.contains_key(secret_name)))
}

/// The effective provider entries, the files they come from, and what each
/// file declared
type LayeredProviders = (
    IndexMap<String, ProviderConfig>,
    HashMap<String, PathBuf>,
    HashMap<String, ProviderLayer>,
);

/// Check whether a file is a profile-specific config file (e.g.
/// `fnox.prod.toml` or `.fnox.prod.toml`). Such files use top-level
/// `[secrets]` to represent the profile's secrets, rather than nesting
/// under `[profiles.<name>.secrets]`.
pub fn is_profile_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            let name = name.strip_prefix('.').unwrap_or(name);
            name.starts_with("fnox.")
                && name.ends_with(".toml")
                && name != "fnox.toml"
                && name != "fnox.local.toml"
        })
}

/// Extract the profile declared by a profile-specific config filename.
/// `default` is excluded because `fnox.default.toml` is not a supported
/// profile overlay.
pub fn profile_name_from_file(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let name = name.strip_prefix('.').unwrap_or(name);
    let profile = name.strip_prefix("fnox.")?.strip_suffix(".toml")?;
    (profile != "default" && profile != "local" && env::is_valid_profile_name(profile))
        .then(|| profile.to_string())
}

use crate::provider_layers::{ProviderLayer, Providers};

// Re-export ProviderConfig from providers module
pub use crate::providers::ProviderConfig;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Import paths to other config files
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub import: Vec<String>,

    /// Root configuration - stops recursion at this level
    #[serde(default, skip_serializing_if = "is_false")]
    pub root: bool,

    /// Lease backend configurations (for default profile)
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub leases: IndexMap<String, crate::lease_backends::LeaseBackendConfig>,

    /// Provider configurations (for default profile)
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub providers: IndexMap<String, ProviderConfig>,

    /// Push targets (for default profile): write-only stores that
    /// `fnox push` copies secret values into
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub targets: IndexMap<String, crate::push_targets::PushTargetConfig>,

    /// Lua provider plugins to install, as `name = "<git url>[#ref]"`.
    /// `owner/repo` is shorthand for a GitHub repository.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub plugins: IndexMap<String, String>,

    /// Default provider name for default profile
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_provider: Option<SpannedValue<String>>,

    /// Default profile secrets (top level)
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub secrets: IndexMap<String, SecretConfig>,

    /// Files for the default profile, keyed by the path they are deployed to.
    /// Only the global config may declare them.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub files: IndexMap<String, crate::files::FileConfig>,

    /// Named profiles
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub profiles: IndexMap<String, ProfileConfig>,

    /// Age encryption key file path (optional, can also be set via env var or CLI flag)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_key_file: Option<PathBuf>,

    /// Default if_missing behavior for all secrets in this config
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_missing: Option<IfMissing>,

    /// Default env injection mode for all secrets in this config.
    /// Set `env = "exec"` to keep every secret out of the interactive shell
    /// (secrets are still injected into `fnox exec` subprocesses) unless a
    /// secret explicitly opts back in with `env = true`. A project can restrict
    /// secrets from the global config further, but not loosen the default that
    /// the global config sets for them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<EnvMode>,

    /// Whether to prompt for authentication when provider auth fails (default: true in TTY)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_auth: Option<bool>,

    /// Redact secret values from `fnox exec` output when it is piped or
    /// redirected (default: false). Output to a terminal is never touched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redact_exec: Option<bool>,

    /// How many days before a secret's `expires` date fnox starts warning
    /// (default: 14). 0 warns only from the day itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_warn_days: Option<u32>,

    /// MCP server configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpConfig>,

    /// Per-user daemon configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daemon: Option<DaemonConfig>,

    /// Secrets that `fnox forward serve` shares with another host
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward: Option<ForwardConfig>,

    /// Credential proxy configuration
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<ProxyConfig>,

    /// Local access audit log (opt-in)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<AuditConfig>,

    /// Track which config file each provider came from (not serialized)
    #[serde(skip)]
    pub provider_sources: HashMap<String, PathBuf>,

    /// What each provider's files declared, for `merge` (not serialized)
    #[serde(skip)]
    pub provider_layers: HashMap<String, ProviderLayer>,

    /// Track which config file each secret came from (not serialized)
    #[serde(skip)]
    pub secret_sources: HashMap<String, PathBuf>,

    /// Track which config file each lease backend came from (not serialized)
    #[serde(skip)]
    pub lease_sources: HashMap<String, PathBuf>,

    /// Track which config file the default_provider came from (not serialized)
    #[serde(skip)]
    pub default_provider_source: Option<PathBuf>,

    /// Profile names whose profile-specific config file was loaded.
    #[serde(skip)]
    loaded_file_profiles: HashSet<String>,

    /// A digest of each config file's content as it was parsed, by resolved
    /// path (not serialized). Comparing these, rather than the files as they
    /// are now, tells whether two configs were loaded from the same state.
    #[serde(skip)]
    loaded_files: HashMap<PathBuf, blake3::Hash>,

    /// The project root directory — the nearest directory to cwd that contains
    /// a config file. Used for scoping the lease ledger per-project.
    #[serde(skip)]
    pub project_dir: Option<PathBuf>,
}

/// Cached sync data for a secret (provider + encrypted value)
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SyncConfig {
    pub provider: String,
    pub value: String,
    /// The secret's source reference is defined in the local override file
    /// itself (a personal secret), not inherited from shared config. A
    /// `--local-file` sync keeps such entries as sources instead of treating
    /// them as removable cache copies.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub local_source: bool,
}

/// Configuration for a single secret
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretConfig {
    /// Description of the secret
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Page where a new value for the secret can be created (http or https)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_secret_url"
    )]
    #[schemars(regex(pattern = r"^[hH][tT][tT][pP][sS]?://[^\s/?#]\S*$"))]
    pub url: Option<String>,

    /// Token creation settings for `fnox renew`, used instead of `url` when opening the form.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::renew::deserialize"
    )]
    pub renew: Option<crate::renew::RenewConfig>,

    /// Day the secret's value stops working, such as a token's expiration date
    /// (`2027-03-01`). `fnox check`, `fnox list` and `fnox tui` warn as it nears.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<crate::expiry::Expires>,

    /// How many days before `expires` fnox starts warning about this secret,
    /// instead of the top-level `expires_warn_days`
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_warn_days: Option<u32>,

    /// Whether the value from before the last `fnox renew` may still work.
    /// fnox reminds you to revoke it until `fnox renew` is told that it is.
    #[serde(default, skip_serializing_if = "is_false")]
    pub revoke_old: bool,

    /// What to do if the secret is missing (error, warn, or ignore)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_missing: Option<IfMissing>,

    /// Default value to use if provider fails or secret is not found
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,

    /// Provider to fetch from (age, aws-kms, 1password, aws, etc.)
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<SpannedValue<String>>,

    /// Value for the provider (secret name, encrypted blob, etc.)
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<SpannedValue<String>>,

    /// File holding the value (ciphertext) instead of `value`, relative to the
    /// directory of the config that declares the secret. Cannot be combined with
    /// `value` or leave that directory. `fnox set` and `fnox reencrypt` write
    /// to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,

    /// Ciphertext read from `source` (not serialized)
    #[serde(skip)]
    source_content: Option<String>,

    /// Whether `source_content` was read from the file at `source`, so the
    /// secret may overwrite it (not serialized)
    #[serde(skip)]
    source_owned: bool,

    /// Where to inject this secret as an environment variable:
    /// - `true` — shell integration and `fnox exec` (default)
    /// - `"exec"` — only `fnox exec` subprocesses, never the interactive shell
    /// - `false` — never injected; only accessible via `fnox get`
    ///
    /// When unset, inherits the top-level `env` default (which itself defaults to `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<EnvMode>,

    /// Write secret to a temporary file and set env var to the file path instead of the secret value
    #[serde(default, skip_serializing_if = "is_false")]
    pub as_file: bool,

    /// Whether `fnox exec --redact`, MCP `exec` and `ci-redact` hide this
    /// secret's value in output (default: true). Set `false` for plain
    /// configuration such as a log level, so ordinary words are not replaced
    /// with `[REDACTED]`. `fnox exec` and MCP `exec` also skip values shorter
    /// than 3 bytes after trimming, `fnox exec` filters only non-terminal
    /// output, and `ci-redact` cannot mask multi-line values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitive: Option<bool>,

    /// JSON path to extract from the secret value (supports dot notation: "nested.key")
    /// When set, the secret value is parsed as JSON and the specified path is extracted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub json_path: Option<String>,

    /// 1-indexed line number to extract from the secret value.
    /// When set, the secret value is split on newlines and the Nth line is returned.
    /// Useful for providers whose entries pack multiple related values into a
    /// single secret (e.g. one value per line). Mutually exclusive with `json_path`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1))]
    pub line: Option<usize>,

    /// Whether the secret is managed outside fnox (default: false). fnox still
    /// reads it, but `fnox set`, `fnox edit`, `fnox import` and MCP secret
    /// requests refuse to write it. Once any applicable entry sets `true`, an
    /// override cannot lift it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,

    /// Whether an entry this one replaced was read-only (not serialized, so
    /// saving the entry never copies another file's setting into it)
    #[serde(skip)]
    inherited_read_only: bool,

    /// Cached sync data (provider + encrypted value from `fnox sync`)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync: Option<SyncConfig>,

    /// Push targets that `fnox push` copies this secret's value into
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub push: Vec<PushEntry>,

    /// Path to the config file where this secret was defined (not serialized)
    #[serde(skip)]
    pub source_path: Option<PathBuf>,

    /// Whether this secret was loaded from a [profiles.X.secrets] section (not serialized).
    /// When false, the secret was loaded from a root-level [secrets] section.
    #[serde(skip)]
    pub source_is_profile: bool,

    /// The profile name this secret was loaded from, if any (not serialized).
    #[serde(skip)]
    pub source_profile: Option<String>,

    /// Whether this secret may be cached by the per-user daemon.
    /// Defaults to true; set false for secrets that should always resolve directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub daemon_cache: Option<bool>,

    /// Sliding TTL for this secret's daemon cache entry, such as "5m". Each read
    /// restarts it. Overrides the provider's and `[daemon] cache_ttl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl: Option<String>,

    /// Absolute TTL for this secret's daemon cache entry, counted from when the
    /// value was stored. Reads never extend it. Overrides the provider's and
    /// `[daemon] max_cache_ttl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_ttl: Option<String>,

    /// Whether this host doesn't define the secret and only reads it from a
    /// forwarding host, because `[forward] secrets` names it (not serialized)
    #[serde(skip)]
    pub(crate) forward_only: bool,

    /// `env` came from the top-level default, so saving leaves it out
    #[serde(skip)]
    inherited_env: bool,

    /// The global config's top-level `env`, for a secret it declares without
    /// an `env` of its own. A project's default can only be stricter.
    #[serde(skip)]
    env_limit: Option<EnvMode>,

    /// Save an inherited `env` anyway, see [`SecretConfig::carry_inherited_env`]
    #[serde(skip)]
    carry_inherited_env: bool,
}

/// Replace entries of `secrets` with those of a higher-precedence layer. Each
/// entry is replaced whole, except that it stays read-only if the replaced one
/// was, and that a copy of a global secret, such as a sync cache, keeps the
/// limit the global `env` sets.
fn overlay_secrets(
    secrets: &mut IndexMap<String, SecretConfig>,
    overlay: IndexMap<String, SecretConfig>,
) {
    for (name, mut secret) in overlay {
        if let Some(replaced) = secrets.get(&name) {
            secret.inherited_read_only |= replaced.is_read_only();
            if secret.has_same_source(replaced) {
                secret.env_limit = secret.env_limit.max(replaced.env_limit);
            }
        }
        secrets.insert(name, secret);
    }
}

/// Configuration for a profile
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    /// Profiles to apply before this profile, in order
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherits: Option<Vec<String>>,

    /// Lease backend configurations for this profile
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub leases: IndexMap<String, crate::lease_backends::LeaseBackendConfig>,

    /// Provider configurations for this profile
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub providers: IndexMap<String, ProviderConfig>,

    /// Push targets for this profile
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub targets: IndexMap<String, crate::push_targets::PushTargetConfig>,

    /// Default provider name for this profile
    #[serde(default, skip_serializing_if = "Option::is_none")]
    default_provider: Option<SpannedValue<String>>,

    /// Secrets for this profile
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub secrets: IndexMap<String, SecretConfig>,

    /// Files for this profile, keyed by the path they are deployed to
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub files: IndexMap<String, crate::files::FileConfig>,

    /// Track which config file each provider came from (not serialized)
    #[serde(skip)]
    pub provider_sources: HashMap<String, PathBuf>,

    /// What each provider's files declared, for `merge` (not serialized)
    #[serde(skip)]
    pub provider_layers: HashMap<String, ProviderLayer>,

    /// Track which config file each secret came from (not serialized)
    #[serde(skip)]
    pub secret_sources: HashMap<String, PathBuf>,

    /// Track which config file each lease backend came from (not serialized)
    #[serde(skip)]
    pub lease_sources: HashMap<String, PathBuf>,

    /// Track which config file the default_provider came from (not serialized)
    #[serde(skip)]
    pub default_provider_source: Option<PathBuf>,
}

/// Available MCP tools
#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum McpTool {
    GetSecret,
    Exec,
    RequestSecret,
}

impl McpTool {
    /// Returns the tool name as it appears in MCP protocol
    pub fn tool_name(&self) -> &'static str {
        match self {
            McpTool::GetSecret => "get_secret",
            McpTool::Exec => "exec",
            McpTool::RequestSecret => "request_secret",
        }
    }
}

/// MCP server configuration
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[derive(Default)]
pub struct McpConfig {
    /// Which MCP tools to expose (default: ["get_secret", "exec"]).
    /// `request_secret` lets the agent ask you to enter a new secret.
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "tools")]
    tools_raw: Option<Vec<McpTool>>,

    /// Timeout in seconds for exec tool subprocess (default: 300, minimum: 1)
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1))]
    pub exec_timeout_secs: Option<u64>,

    /// Whether to redact secret values from exec tool output (default: true).
    /// When enabled, resolved secret values are replaced with [REDACTED] in
    /// stdout/stderr before returning to the agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redact_output: Option<bool>,

    /// Optional allowlist of secret names visible to the MCP server.
    /// When set, only these secrets are resolved and available via get_secret/exec,
    /// and request_secret can ask only for these names.
    /// When None, all profile secrets are available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<Vec<String>>,
}

/// SSH forwarding configuration
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ForwardConfig {
    /// Names of the secrets to forward. The serving host answers only for
    /// these, and a host with `FNOX_FORWARD_SOCK` set reads them from it.
    /// Nothing is forwarded when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secrets: Option<Vec<String>>,

    /// Whether `fnox forward serve` reads through the daemon, so its cache and
    /// TTLs apply to forwarded reads (default: false). Needs the daemon
    /// enabled on the serving host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_daemon: Option<bool>,

    /// `env_limit` for the names in `secrets` that this host doesn't define,
    /// when the global config lists them
    #[serde(skip)]
    env_limit: Option<EnvMode>,
}

impl ForwardConfig {
    /// Whether `forward serve` reads through the daemon.
    pub fn use_daemon(&self) -> bool {
        self.use_daemon.unwrap_or(false)
    }
}

/// Per-user daemon configuration
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[derive(Default)]
pub struct DaemonConfig {
    /// Enable daemon-backed resolution for supported read commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,

    /// Reuse cached values across eligible read commands.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_across_commands: Option<bool>,

    /// Share cached values between checkouts of one project, such as git
    /// worktrees (default: false). Cache keys then name config files and the
    /// working directory relative to the project directory instead of by
    /// absolute path, so identical checkouts share entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_across_worktrees: Option<bool>,

    /// Choose a socket per invocation context or one shared by the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub socket_scope: Option<DaemonSocketScope>,

    /// Idle timeout before the daemon exits, such as "8h", "30m", or "300s".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout: Option<String>,

    /// Sliding TTL for each cached secret, such as "30m". Each read restarts it.
    /// Unset means entries never expire from inactivity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_ttl: Option<String>,

    /// Absolute TTL for each cached secret, counted from when the value was
    /// stored. Reads never extend it. Unset means no absolute limit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cache_ttl: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DaemonSocketScope {
    Context,
    User,
}

/// Local access audit log configuration
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Append one JSON line per secret read (name, command, profile, provider;
    /// never values). Default: false. Override with `FNOX_AUDIT`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,

    /// Log file path. Default: `audit.log` in the fnox state directory
    /// (`~/.local/state/fnox`). Override with `FNOX_AUDIT_PATH`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

impl AuditConfig {
    pub fn enabled(&self) -> bool {
        self.enabled.unwrap_or(false)
    }
}

/// Credential proxy configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    /// What to do with destinations that have no matching proxy rule.
    #[serde(default)]
    pub egress: ProxyEgress,

    /// Emit request metadata through tracing. Headers, bodies, and secret
    /// values are never logged.
    #[serde(default = "default_true")]
    pub audit: bool,

    /// Destination-scoped credential substitution rules.
    #[serde(default)]
    pub rules: Vec<ProxyRule>,

    /// Set by `fnox proxy serve`, which starts no command: its rules need no
    /// environment variables, so several may default to the same one.
    #[serde(skip)]
    pub without_command: bool,

    /// Domains tunneled without credentials or inspection, even when `egress`
    /// is `strict`. Patterns follow `rules[].domain`.
    #[serde(default)]
    pub allow_domains: Vec<String>,

    /// Largest request body the proxy accepts, in bytes. Unlimited by default:
    /// bodies are passed on as they arrive, not held in memory. Must be greater
    /// than zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1))]
    pub max_body_bytes: Option<u64>,

    /// Non-public networks the proxy may connect to, as IP addresses or CIDR
    /// blocks, each optionally followed by a port (`127.0.0.1:4790`,
    /// `[::1]:4790`) that limits the entry to that port. Loopback, link-local
    /// (including cloud metadata endpoints), private, and other non-public
    /// addresses are refused unless listed.
    #[serde(default)]
    pub allow_private: Vec<String>,

    /// Run the command under `fnox proxy run` in an OS sandbox that leaves the
    /// proxy as its only way out and hides fnox's own credentials. Needs
    /// `bwrap` on Linux or `sandbox-exec` on macOS; `fnox proxy run` refuses
    /// to start without them rather than run unsandboxed.
    #[serde(default)]
    pub sandbox: bool,

    /// Which sandbox Linux uses: `bwrap` (the default) or `landlock`, for
    /// machines that forbid the user namespaces `bwrap` needs, such as Docker
    /// containers with the default seccomp profile. The `landlock` sandbox
    /// leaves the working directory read-only. macOS always uses
    /// `sandbox-exec` and ignores this setting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_backend: Option<SandboxBackend>,

    /// Extra paths the sandboxed command may write, besides the working
    /// directory (except under the `landlock` sandbox) and temporary files.
    /// `~` and relative paths are allowed. List `.git` to let the command
    /// commit, except under `landlock`; Git hooks and config stay read-only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_allow_write: Vec<String>,

    /// Extra paths the sandboxed command may not read, on top of fnox's
    /// configuration and common credential directories.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_deny_read: Vec<String>,

    /// Paths the sandbox would hide by default but the command may read, such
    /// as the project's `fnox.toml`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_allow_read: Vec<String>,

    /// Devices under `/dev` that the sandboxed command may read, write and
    /// control, such as `/dev/dri/renderD128` for the GPU, or a directory of
    /// them such as `/dev/dri`. By default it gets only standard ones such as
    /// `/dev/null`. A device that does not exist is skipped with a warning.
    /// `/dev` itself, terminals and shared memory cannot be listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_allow_devices: Vec<String>,

    /// When set, the sandboxed command can read only these paths, the system
    /// directories programs need (such as `/usr`, `/etc` and `/opt`), the
    /// working directory, `sandbox_allow_write`, `sandbox_allow_read` and
    /// temporary files. Everything else, including the rest of the home
    /// directory, is unreadable. An empty list leaves only those defaults.
    /// Paths the sandbox hides stay hidden inside these.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_readable: Option<Vec<String>>,

    /// Let the sandboxed command listen on a port and connect to it, as a
    /// local development server needs. The `bwrap` sandbox always allows
    /// this on a loopback interface of its own. On macOS it also lets the
    /// command connect to every service on this machine, and `sandbox-exec`
    /// cannot stop other machines from connecting to what it listens on. The
    /// `landlock` sandbox does not support it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sandbox_allow_loopback: bool,

    /// Ports of services on this machine's `127.0.0.1` that the sandboxed
    /// command may connect to directly, such as a local model server. On
    /// macOS this opens each port on all of this machine's addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(inner(range(min = 1)))]
    pub sandbox_allow_loopback_ports: Vec<u16>,

    /// Let the sandboxed command use the macOS Keychain. By default the
    /// sandbox blocks the services that serve keychain items and hides
    /// `~/Library/Keychains`, so the command can't read tokens that other
    /// tools keep there. Linux ignores this setting.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sandbox_allow_keychain: bool,

    /// More rules, and more sandbox paths, devices and ports, for single
    /// projects, by the project's directory, such as `~/src/app`. They are
    /// added to this `[proxy]` section when fnox starts in that directory or
    /// below it. Only files in fnox's own config directory (`~/.config/fnox`)
    /// may set this, so a repository can't add any for itself.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub projects: IndexMap<String, ProxyProjectConfig>,

    /// The config file this section comes from (not serialized)
    #[serde(skip)]
    pub source_path: Option<PathBuf>,
}

/// What one project adds to `[proxy]`. Each list has the same meaning as
/// there. Only `fnox proxy run` uses the sandbox settings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyProjectConfig {
    /// Let `fnox proxy` and shell integration use only the global config and
    /// its imports for this project: its rules, secrets, providers, leases and
    /// profiles. The project's own config files then can't change where a
    /// credential goes or which one it is, or set variables in your shell.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ignore_project_config: bool,

    /// More rules, added to the ones of `[proxy]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<ProxyRule>,

    /// Extra paths the sandboxed command may write.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_allow_write: Vec<String>,

    /// Extra paths the sandboxed command may not read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_deny_read: Vec<String>,

    /// Paths the sandbox would hide by default but the command may read.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_allow_read: Vec<String>,

    /// Devices under `/dev` that the sandboxed command may use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_allow_devices: Vec<String>,

    /// More paths for `sandbox_readable`. Without that setting in `[proxy]`
    /// the command can read everything that isn't hidden, and this has no
    /// effect.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sandbox_readable: Vec<String>,

    /// Ports of services on this machine that the sandboxed command may
    /// connect to directly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(inner(range(min = 1)))]
    pub sandbox_allow_loopback_ports: Vec<u16>,
}

/// The directory that a key of `[proxy.projects]` names, resolved if it
/// exists.
fn project_dir(name: &str) -> PathBuf {
    let path = crate::config_path::expand_tilde(name);
    fs::canonicalize(&path).unwrap_or(path)
}

impl ProxyConfig {
    /// The keys of the `projects` entries that hold `dir`
    fn projects_holding(&self, dir: &Path) -> Result<Vec<String>> {
        let dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let mut holding = Vec::new();
        for name in self.projects.keys() {
            if !crate::config_path::expand_tilde(name).is_absolute() {
                return Err(FnoxError::Config(format!(
                    "proxy.projects: '{name}' must be an absolute path or start with ~"
                )));
            }
            if dir.starts_with(project_dir(name)) {
                holding.push(name.clone());
            }
        }
        Ok(holding)
    }

    /// The entry of `projects` that makes fnox ignore the project config for a
    /// command that runs in `dir`, if any does
    pub fn ignoring_project(&self, dir: &Path) -> Result<Option<String>> {
        let mut holding = self.projects_holding(dir)?.into_iter();
        Ok(holding.find(|name| self.projects[name].ignore_project_config))
    }

    /// Move the rules that `projects` has for `dir` to the end of `rules`.
    /// Returns the entry that each of them comes from.
    pub fn add_project_rules(&mut self, dir: &Path) -> Result<Vec<String>> {
        let mut origins = Vec::new();
        for name in self.projects_holding(dir)? {
            let rules = std::mem::take(&mut self.projects[&name].rules);
            origins.extend(rules.iter().map(|_| name.clone()));
            self.rules.extend(rules);
        }
        Ok(origins)
    }

    /// These settings with what `projects` adds to the sandbox for a command
    /// that runs in `dir`. All entries that hold `dir` apply.
    pub fn for_directory(&self, dir: &Path) -> Result<Self> {
        let holding = self.projects_holding(dir)?;
        let mut settings = self.clone();
        for (name, project) in std::mem::take(&mut settings.projects) {
            if !holding.contains(&name) {
                continue;
            }
            tracing::debug!("using the sandbox settings of proxy.projects.\"{name}\"");
            let ProxyProjectConfig {
                ignore_project_config: _,
                // See `add_project_rules`
                rules: _,
                sandbox_allow_write,
                sandbox_deny_read,
                sandbox_allow_read,
                sandbox_allow_devices,
                sandbox_readable,
                sandbox_allow_loopback_ports,
            } = project;
            settings.sandbox_allow_write.extend(sandbox_allow_write);
            settings.sandbox_deny_read.extend(sandbox_deny_read);
            settings.sandbox_allow_read.extend(sandbox_allow_read);
            settings.sandbox_allow_devices.extend(sandbox_allow_devices);
            if let Some(readable) = &mut settings.sandbox_readable {
                readable.extend(sandbox_readable);
            }
            settings
                .sandbox_allow_loopback_ports
                .extend(sandbox_allow_loopback_ports);
        }
        Ok(settings)
    }
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            egress: ProxyEgress::Strict,
            audit: true,
            rules: Vec::new(),
            without_command: false,
            allow_domains: Vec::new(),
            max_body_bytes: None,
            allow_private: Vec::new(),
            sandbox: false,
            sandbox_backend: None,
            sandbox_allow_write: Vec::new(),
            sandbox_deny_read: Vec::new(),
            sandbox_allow_read: Vec::new(),
            sandbox_allow_devices: Vec::new(),
            sandbox_readable: None,
            sandbox_allow_loopback: false,
            sandbox_allow_loopback_ports: Vec::new(),
            sandbox_allow_keychain: false,
            projects: IndexMap::new(),
            source_path: None,
        }
    }
}

/// The Linux sandbox that `fnox proxy run` uses.
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    usage_rs::ValueEnum,
    strum::Display,
    EnumString,
    VariantNames,
)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum SandboxBackend {
    /// bubblewrap: private network, process and mount namespaces. Needs
    /// unprivileged user namespaces.
    #[default]
    Bwrap,
    /// Landlock and a seccomp filter, with no namespaces. fnox makes each of
    /// the command's connections itself and refuses all but the proxy. Needs
    /// Landlock ABI 6 (Linux 6.12) on x86_64 or aarch64.
    Landlock,
}

/// Behavior for destinations not covered by a proxy rule.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyEgress {
    /// Reject unmatched destinations.
    #[default]
    Strict,
    /// Tunnel unmatched destinations without injecting credentials.
    Permissive,
}

/// Substitute one configured secret, or a credential the proxy leases, into
/// requests for an approved destination.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[schemars(extend("oneOf" = [{ "required": ["secret"] }, { "required": ["lease"] }]))]
pub struct ProxyRule {
    /// Leave this rule inactive if its exact secret name is undeclared in
    /// the active profiles. Does not apply to leases or resolution errors.
    #[serde(default, skip_serializing_if = "is_false")]
    pub optional: bool,

    /// Set after profile and project selection, never read from a file.
    #[serde(skip)]
    pub dormant: bool,

    /// Secret name from the active fnox profile. Exactly one of `secret` and
    /// `lease` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,

    /// Lease backend from `[leases]` whose short-lived credential the proxy
    /// mints when a request first needs it, renews before it expires, and
    /// revokes when the session ends. Exactly one of `secret` and `lease` is
    /// set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease: Option<String>,

    /// The variable to inject, for a lease that produces several. Defaults to
    /// the only variable the lease produces.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,

    /// TLS server name to which the secret may be sent. A leading `*.` matches
    /// exactly one subdomain label, such as `*.example.com`.
    pub domain: String,

    /// Environment variable exposed to the child. Defaults to `secret`, or to
    /// the lease's credential variable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env: Option<String>,

    /// Case-insensitive HTTP header in which placeholder substitution is
    /// allowed. Defaults to `authorization` unless `query` or `json_pointer`
    /// is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header: Option<String>,

    /// Query parameter in which placeholder substitution is allowed, instead
    /// of a header. Mutually exclusive with `header`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<String>,

    /// JSON Pointer (RFC 6901) to the string in a JSON request body that is
    /// replaced, instead of a header, such as `/DEPLOY_TOKEN/value`. Needs
    /// `methods` and `paths`. Every request that they match is refused unless
    /// this string is exactly the placeholder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_pointer: Option<String>,

    /// Values that other fields of the JSON body must have, by JSON Pointer,
    /// such as `{ "/DEPLOY_TOKEN/is_secret" = true }`. Needs `json_pointer`.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub json_require: IndexMap<String, ProxyJsonValue>,

    /// Allowed HTTP methods. An empty list allows every method.
    #[serde(default)]
    pub methods: Vec<String>,

    /// Allowed URL path globs. An empty list allows every path.
    #[serde(default)]
    pub paths: Vec<String>,

    /// Accept `%2F` in a request path that `paths` allows both as written and
    /// with `%2F` decoded. Without it, a rule with `paths` refuses `%2F`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_encoded_slashes: bool,

    /// Allow only these GraphQL operations at the endpoint in `paths`, which is
    /// then required. Without it, a rule allows any operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub graphql: Option<ProxyGraphql>,

    /// Machines `fnox proxy serve` applies this rule to, by the names given to
    /// `fnox proxy accept`. Required there; other commands ignore it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machines: Vec<String>,

    /// Placeholder passed to the child. A unique value is generated when
    /// omitted. `fnox proxy serve` requires one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
}

/// The GraphQL operations a proxy rule allows, by their top-level fields. A
/// request is refused if it has any other, or if fnox can't tell.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProxyGraphql {
    /// Top-level fields allowed in queries, such as `repository`. `"*"` allows
    /// every one, and an empty list none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub queries: Vec<String>,

    /// Top-level fields allowed in mutations, such as `createPullRequest`.
    /// `"*"` allows every one, and an empty list none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mutations: Vec<String>,
}

/// A value that a proxy rule requires in a JSON body
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged, expecting = "expected a string, an integer, true, or false")]
pub enum ProxyJsonValue {
    Bool(bool),
    Integer(i64),
    Text(String),
}

impl ProxyRule {
    /// The secret or lease the rule names, for messages
    pub fn name(&self) -> &str {
        self.secret
            .as_deref()
            .or(self.lease.as_deref())
            .unwrap_or_default()
    }
}

fn default_true() -> bool {
    true
}

impl DaemonConfig {
    pub const DEFAULT_IDLE_TIMEOUT: &'static str = "8h";

    pub fn enabled(&self) -> bool {
        self.enabled.unwrap_or(false)
    }

    pub fn idle_timeout(&self) -> &str {
        self.idle_timeout
            .as_deref()
            .unwrap_or(Self::DEFAULT_IDLE_TIMEOUT)
    }
}

impl McpConfig {
    fn default_tools() -> Vec<McpTool> {
        vec![McpTool::GetSecret, McpTool::Exec]
    }

    /// Whether `tools` was explicitly set in the config file
    pub fn tools_explicitly_set(&self) -> bool {
        self.tools_raw.is_some()
    }

    /// Returns the effective tools list (default if not explicitly set)
    pub fn tools(&self) -> Vec<McpTool> {
        self.tools_raw.clone().unwrap_or_else(Self::default_tools)
    }

    /// Set the tools list explicitly
    pub fn set_tools(&mut self, tools: Vec<McpTool>) {
        self.tools_raw = Some(tools);
    }

    /// Whether exec output redaction is enabled (default: true)
    pub fn redact_output(&self) -> bool {
        self.redact_output.unwrap_or(true)
    }

    /// Filter a secrets map to only include allowed secrets.
    /// Returns the map unchanged if no allowlist is set.
    pub fn filter_secrets(
        &self,
        secrets: IndexMap<String, SecretConfig>,
    ) -> IndexMap<String, SecretConfig> {
        match &self.secrets {
            None => secrets,
            Some(allowlist) => {
                let allowed: std::collections::HashSet<&str> =
                    allowlist.iter().map(|s| s.as_str()).collect();
                secrets
                    .into_iter()
                    .filter(|(k, _)| allowed.contains(k.as_str()))
                    .collect()
            }
        }
    }
}

#[derive(
    Debug,
    Clone,
    Copy,
    Serialize,
    Deserialize,
    JsonSchema,
    PartialEq,
    Eq,
    usage_rs::ValueEnum,
    EnumString,
    VariantNames,
)]
#[serde(rename_all = "lowercase")]
#[strum(serialize_all = "lowercase")]
pub enum IfMissing {
    Error,
    Warn,
    Ignore,
}

/// Controls where a secret's value is injected as an environment variable.
///
/// Serialized in TOML as `true` (Shell), `"exec"` (Exec), or `false` (Never).
/// Ordered from least to most restrictive.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnvMode {
    /// Injected by shell integration (hook-env) and `fnox exec` (TOML: `true`)
    #[default]
    Shell,
    /// Only injected into `fnox exec` subprocesses, never the interactive shell (TOML: `"exec"`)
    Exec,
    /// Never injected as an env var; only accessible via `fnox get` (TOML: `false`)
    Never,
}

impl EnvMode {
    /// Whether shell integration (hook-env / export) should inject this secret
    pub fn in_shell(self) -> bool {
        matches!(self, Self::Shell)
    }

    /// Whether `fnox exec` subprocesses should receive this secret
    pub fn in_exec(self) -> bool {
        matches!(self, Self::Shell | Self::Exec)
    }

    /// TOML representation for config-file editing
    pub fn to_toml_value(self) -> toml_edit::Value {
        match self {
            Self::Shell => toml_edit::Value::from(true),
            Self::Exec => toml_edit::Value::from("exec"),
            Self::Never => toml_edit::Value::from(false),
        }
    }
}

impl Serialize for EnvMode {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Shell => serializer.serialize_bool(true),
            Self::Exec => serializer.serialize_str("exec"),
            Self::Never => serializer.serialize_bool(false),
        }
    }
}

impl From<EnvMode> for fnox_client::document::EnvMode {
    fn from(mode: EnvMode) -> Self {
        match mode {
            EnvMode::Shell => Self::Shell,
            EnvMode::Exec => Self::Exec,
            EnvMode::Never => Self::Never,
        }
    }
}

impl<'de> Deserialize<'de> for EnvMode {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct EnvModeVisitor;

        impl serde::de::Visitor<'_> for EnvModeVisitor {
            type Value = EnvMode;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("true, false, or \"exec\"")
            }

            fn visit_bool<E: serde::de::Error>(self, v: bool) -> std::result::Result<EnvMode, E> {
                Ok(if v { EnvMode::Shell } else { EnvMode::Never })
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<EnvMode, E> {
                match v {
                    "exec" => Ok(EnvMode::Exec),
                    other => Err(E::invalid_value(
                        serde::de::Unexpected::Str(other),
                        &"true, false, or \"exec\"",
                    )),
                }
            }
        }

        deserializer.deserialize_any(EnvModeVisitor)
    }
}

impl JsonSchema for EnvMode {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "EnvMode".into()
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "Where to inject the secret as an env var: true = shell + fnox exec (default), \"exec\" = fnox exec subprocesses only, false = never (fnox get only)",
            "anyOf": [
                { "type": "boolean" },
                { "type": "string", "enum": ["exec"] }
            ]
        })
    }
}

impl Config {
    /// Load configuration using the appropriate strategy
    pub fn load_smart<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::load_smart_with_local_sync(path, true)
    }

    /// As [`Self::load_smart`], discovering profile files for `profiles`
    /// instead of the profiles the process started with, for callers that
    /// switch profiles while running.
    pub fn load_smart_for_profiles<P: AsRef<Path>>(path: P, profiles: &[String]) -> Result<Self> {
        if uses_config_discovery(path.as_ref()) {
            let current_dir = env::current_dir().map_err(|e| {
                FnoxError::Config(format!("Failed to get current directory: {}", e))
            })?;
            Self::load_discovered_for_profiles(&current_dir, profiles, true)
        } else {
            Self::load_smart(path)
        }
    }

    /// Load configuration without cached sync entries from local override files.
    pub fn load_smart_without_local_sync<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::load_smart_with_local_sync(path, false)
    }

    fn load_smart_with_local_sync<P: AsRef<Path>>(
        path: P,
        include_local_sync: bool,
    ) -> Result<Self> {
        let path_ref = path.as_ref();

        // If the path is one of the default config filenames, use recursive loading
        if uses_config_discovery(path_ref) {
            Self::load_with_recursion(path_ref, include_local_sync)
        } else {
            // For explicit paths, resolve relative paths against current directory first
            let resolved_path = if path_ref.is_relative() {
                env::current_dir()
                    .map_err(|e| {
                        FnoxError::Config(format!("Failed to get current directory: {}", e))
                    })?
                    .join(path_ref)
            } else {
                path_ref.to_path_buf()
            };
            Self::load_explicit(&resolved_path)
        }
    }

    /// Load an explicitly specified config file.
    ///
    /// Unlike [`Self::load_with_recursion`] this does not search parent
    /// directories, but the file's own imports and the global config are
    /// still layered underneath it — the global config is the base for
    /// every project, and `root = true` doesn't disable it either.
    fn load_explicit(path: &Path) -> Result<Self> {
        let dir = path.parent().unwrap_or_else(|| Path::new(""));
        let mut config = Self::load(path)?.with_imports(dir)?;

        // Nothing to layer under the global config when it *is* the
        // explicitly requested file.
        if path == Self::global_config_path() {
            return Ok(config);
        }

        let (global_config, global_found) = Self::load_global()?;
        if global_found {
            config = Self::merge_configs(global_config, config)?;
        }

        Ok(config)
    }

    /// Layer this config's `import`s underneath it.
    ///
    /// Imports are resolved relative to `dir` (the directory of the file this
    /// config came from) and are overridden by this config.
    pub fn with_imports(mut self, dir: &Path) -> Result<Self> {
        // The global config's imports are the user's too, including one just
        // added in `fnox edit` that the file on disk does not list yet
        let global = self.provider_layers().any(|layer| layer.is_global());
        for import_path in &self.import.clone() {
            let mut import_config = Self::load_import(import_path, dir)?;
            if global {
                import_config
                    .provider_layers_mut()
                    .for_each(ProviderLayer::mark_global);
            }
            self.adopt_proxy_projects(&import_config, dir);
            self = Self::merge_configs(import_config, self)?;
        }
        Ok(self)
    }

    /// Give this config, parsed from `content` as edited for the file at
    /// `path`, the providers that loading it would give once saved: those only
    /// other files declare, and those combined with other files' entries. An
    /// entry that another file would replace stays as this config has it.
    ///
    /// Returns the config as loading would give it once saved, in which the
    /// edited file's secrets have nothing but their `read_only` settings.
    pub fn adopt_saved_providers(&mut self, path: &Path, content: &str) -> Result<Self> {
        let saved = {
            let _replacement = Replacement::new(path, saved_settings(content)?);
            Self::load_smart(path)?
        };
        let adopted = saved.clone();
        Providers {
            entries: &mut self.providers,
            sources: &mut self.provider_sources,
            layers: &mut self.provider_layers,
        }
        .adopt(
            saved.providers,
            saved.provider_sources,
            saved.provider_layers,
        );
        if self.default_provider.is_none() {
            self.default_provider = saved.default_provider;
        }

        // Profile settings override top-level ones when read, so they are adopted
        // independently of whatever the edited file defines at top level.
        for (name, saved) in saved.profiles {
            let profile = self.profiles.entry(name).or_default();
            Providers {
                entries: &mut profile.providers,
                sources: &mut profile.provider_sources,
                layers: &mut profile.provider_layers,
            }
            .adopt(
                saved.providers,
                saved.provider_sources,
                saved.provider_layers,
            );
            if profile.default_provider.is_none() {
                profile.default_provider = saved.default_provider;
            }
        }
        Ok(adopted)
    }

    /// The digest of `path`'s content when this config parsed it, or `None`
    /// if this config didn't load it.
    pub fn loaded_file_digest(&self, path: &Path) -> Option<blake3::Hash> {
        let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        self.loaded_files.get(&path).copied()
    }

    /// Keep the imported exceptions for single projects when the `[proxy]` of
    /// this file, which is in `dir`, replaces the imported one: both belong to
    /// the user. An entry of this file wins over one for the same directory.
    fn adopt_proxy_projects(&mut self, imported: &Config, dir: &Path) {
        let (Some(proxy), Some(imported)) = (&mut self.proxy, &imported.proxy) else {
            return;
        };
        if imported.projects.is_empty() || !Self::is_in_config_dir(dir) {
            return;
        }
        let own: Vec<PathBuf> = proxy
            .projects
            .keys()
            .map(|name| project_dir(name))
            .collect();
        for (name, project) in &imported.projects {
            if !own.contains(&project_dir(name)) {
                proxy.projects.insert(name.clone(), project.clone());
            }
        }
    }

    /// Whether `dir` is fnox's own config directory or in it. It is resolved,
    /// so `..` can't lead out of there.
    pub fn is_in_config_dir(dir: &Path) -> bool {
        let dir = if dir == Path::new("") {
            Path::new(".")
        } else {
            dir
        };
        matches!(
            (fs::canonicalize(dir), fs::canonicalize(env::FNOX_CONFIG_DIR.as_path())),
            (Ok(dir), Ok(own)) if dir.starts_with(&own)
        )
    }

    /// Fails if the file at `path` has `[proxy.projects]` without being in
    /// fnox's own config directory: a repository could add rules, or exceptions
    /// to the sandbox, for itself.
    fn check_proxy_projects_location(&self, path: &Path) -> Result<()> {
        if self
            .proxy
            .as_ref()
            .is_none_or(|proxy| proxy.projects.is_empty())
        {
            return Ok(());
        }
        // The file itself may be a link, such as to a dotfiles repository.
        if Self::is_in_config_dir(path.parent().unwrap_or_else(|| Path::new(""))) {
            return Ok(());
        }
        Err(FnoxError::Config(format!(
            "{} can't set [proxy.projects]; only config files in {} can",
            path.display(),
            env::FNOX_CONFIG_DIR.display()
        )))
    }

    /// Load configuration from a file
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        use jdx_err::{Source, Span};

        let path = path.as_ref();
        let content = read_config_file(path).map_err(|source| FnoxError::ConfigReadFailed {
            path: path.to_path_buf(),
            source,
        })?;

        // Register the source for error reporting
        source_registry::register(path, content.clone());

        let mut config: Config = toml_edit::de::from_str(&content).map_err(|e| {
            // Try to create a source-aware error with span highlighting
            if let Some(span) = e.span() {
                FnoxError::ConfigParseErrorWithSource {
                    message: e.message().to_string(),
                    src: Source::new(path.display().to_string(), content.clone()),
                    span: Span::from(span),
                }
            } else {
                // Fall back to the basic error if no span available
                FnoxError::ConfigParseError { source: e }
            }
        })?;

        config.loaded_files.insert(
            fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
            blake3::hash(content.as_bytes()),
        );
        config.check_files_location(path)?;
        config.check_proxy_projects_location(path)?;
        config.validate_files()?;
        config.record_provider_layers(path, &content)?;

        if let Some(profile) = profile_name_from_file(path) {
            config.scope_to_profile(profile)?;
        }

        // Set source paths for all secrets and providers
        config.set_source_paths(path);
        config.load_secret_sources(path)?;

        Ok(config)
    }

    fn provider_layers(&self) -> impl Iterator<Item = &ProviderLayer> {
        let profiles = self.profiles.values();
        self.provider_layers
            .values()
            .chain(profiles.flat_map(|profile| profile.provider_layers.values()))
    }

    fn provider_layers_mut(&mut self) -> impl Iterator<Item = &mut ProviderLayer> {
        let profiles = self.profiles.values_mut();
        self.provider_layers
            .values_mut()
            .chain(profiles.flat_map(|profile| profile.provider_layers.values_mut()))
    }

    /// Note which fields each provider entry in `path` declares
    pub fn record_provider_layers(&mut self, path: &Path, content: &str) -> Result<()> {
        if self.providers.is_empty() && self.profiles.values().all(|p| p.providers.is_empty()) {
            return Ok(());
        }
        let document: serde_json::Value = toml_edit::de::from_str(content)
            .map_err(|source| FnoxError::ConfigParseError { source })?;
        // Compare resolved paths, so importing it under another name is no
        // way around `merge` being the user's choice
        let resolve = |path: &Path| fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        // Known here, before any entry is combined with another
        let global = Self::global_config_files().contains(&resolve(path));
        let tables = std::iter::once(&self.providers)
            .chain(self.profiles.values().map(|profile| &profile.providers));
        let raw_tables = std::iter::once(Some(&document)).chain(
            self.profiles
                .keys()
                .map(|name| document.get("profiles").and_then(|p| p.get(name))),
        );
        for (providers, raw) in tables.zip(raw_tables) {
            for (name, provider) in providers {
                let omits_recipients = provider.provider_type() == "age"
                    && raw
                        .and_then(|table| table.get("providers")?.get(name))
                        .is_some_and(|entry| entry.get("recipients").is_none());
                if omits_recipients && provider.merge() != Some(true) {
                    return Err(FnoxError::Config(format!(
                        "Provider '{name}' in {} is missing field `recipients`; \
                         only an entry with `merge = true` may omit it",
                        path.display()
                    )));
                }
            }
        }
        let layers = |table: Option<&serde_json::Value>| -> HashMap<String, ProviderLayer> {
            table
                .and_then(|table| table.get("providers"))
                .and_then(serde_json::Value::as_object)
                .into_iter()
                .flatten()
                .filter_map(|(name, entry)| {
                    let layer = ProviderLayer::declared(entry.as_object()?.clone(), path, global);
                    Some((name.clone(), layer))
                })
                .collect()
        };
        self.provider_layers = layers(Some(&document));
        for (name, profile) in &mut self.profiles {
            profile.provider_layers = layers(document.get("profiles").and_then(|p| p.get(name)));
        }
        Ok(())
    }

    /// Treat top-level provider, secret, lease, and default-provider entries
    /// from `fnox.<profile>.toml` as entries in that named profile. The file is
    /// loaded conditionally for the profile, so leaving these entries at the
    /// config root would give them base precedence and let inherited profile
    /// tables override the selected profile file.
    fn scope_to_profile(&mut self, profile_name: String) -> Result<()> {
        self.loaded_file_profiles.insert(profile_name.clone());
        self.scope_root_entries_to_profile(profile_name)
    }

    fn scope_root_entries_to_profile(&mut self, profile_name: String) -> Result<()> {
        let profile = self.profiles.entry(profile_name).or_default();
        profile.leases.extend(std::mem::take(&mut self.leases));
        profile
            .lease_sources
            .extend(std::mem::take(&mut self.lease_sources));
        profile.overlay_providers(
            std::mem::take(&mut self.providers),
            std::mem::take(&mut self.provider_sources),
            std::mem::take(&mut self.provider_layers),
        )?;
        profile.targets.extend(std::mem::take(&mut self.targets));
        overlay_secrets(&mut profile.secrets, std::mem::take(&mut self.secrets));
        profile.files.extend(std::mem::take(&mut self.files));
        profile
            .secret_sources
            .extend(std::mem::take(&mut self.secret_sources));
        if self.default_provider.is_some() {
            profile.default_provider = self.default_provider.take();
            profile.default_provider_source = self.default_provider_source.take();
        }
        Ok(())
    }

    // A root local cache is inherited by named profiles, but an explicit
    // profile cache in the same file must retain higher precedence.
    fn scope_root_entries_to_profile_as_base(
        &mut self,
        profile_name: String,
        include_secrets: bool,
    ) -> Result<()> {
        let overlay = self.profiles.shift_remove(&profile_name);
        // Files stay where the file declares them, so they can be saved back
        let root_files = std::mem::take(&mut self.files);
        let root_secrets = (!include_secrets).then(|| std::mem::take(&mut self.secrets));
        let root_secret_sources =
            (!include_secrets).then(|| std::mem::take(&mut self.secret_sources));
        self.scope_root_entries_to_profile(profile_name.clone())?;
        self.files = root_files;
        if let Some(root_secrets) = root_secrets {
            self.secrets = root_secrets;
        }
        if let Some(root_secret_sources) = root_secret_sources {
            self.secret_sources = root_secret_sources;
        }

        if let Some(overlay) = overlay {
            let profile = self.profiles.get_mut(&profile_name).unwrap();
            if overlay.inherits.is_some() {
                profile.inherits = overlay.inherits;
            }
            profile.leases.extend(overlay.leases);
            profile.lease_sources.extend(overlay.lease_sources);
            profile.overlay_providers(
                overlay.providers,
                overlay.provider_sources,
                overlay.provider_layers,
            )?;
            profile.targets.extend(overlay.targets);
            overlay_secrets(&mut profile.secrets, overlay.secrets);
            profile.files.extend(overlay.files);
            profile.secret_sources.extend(overlay.secret_sources);
            if overlay.default_provider.is_some() {
                profile.default_provider = overlay.default_provider;
                profile.default_provider_source = overlay.default_provider_source;
            }
        }
        Ok(())
    }

    /// Load configuration with recursive directory search and merging
    fn load_with_recursion<P: AsRef<Path>>(
        _start_path: P,
        include_local_sync: bool,
    ) -> Result<Self> {
        // Start from current working directory and search upwards
        let current_dir = env::current_dir()
            .map_err(|e| FnoxError::Config(format!("Failed to get current directory: {}", e)))?;
        Self::load_discovered_from(&current_dir, include_local_sync)
    }

    /// Load the configuration found from `current_dir` upwards, as `fnox` would
    /// see it when run there.
    pub fn load_discovered_from(current_dir: &Path, include_local_sync: bool) -> Result<Self> {
        Self::load_discovered_for_profiles(
            current_dir,
            &Self::get_profiles(&[]),
            include_local_sync,
        )
    }

    fn load_discovered_for_profiles(
        current_dir: &Path,
        requested_profiles: &[String],
        include_local_sync: bool,
    ) -> Result<Self> {
        let mut profiles = requested_profiles.to_vec();
        let (mut config, mut found) =
            Self::load_recursive(current_dir, false, &profiles, include_local_sync)?;

        // Profile inheritance can select additional profile-specific files. Keep
        // loading until discovering those files no longer expands the stack.
        loop {
            let expanded = config.resolve_profiles_for_discovery(&profiles)?;
            if expanded == profiles {
                break;
            }
            profiles = expanded;
            (config, found) =
                Self::load_recursive(current_dir, false, &profiles, include_local_sync)?;
        }

        if !found {
            return Err(FnoxError::ConfigNotFound {
                message: format!(
                    "No configuration file found in {} or any parent directory",
                    current_dir.display()
                ),
                help: "Run 'fnox init' to create a configuration file".to_string(),
            });
        }

        // Discovery must be permissive long enough to look for an inherited
        // profile file. Once the fixed point is reached, reject inherited
        // profiles that were neither declared nor discovered.
        config.resolve_profiles(requested_profiles)?;

        // Find the nearest directory to cwd that contains a config file.
        // This is the project root used for scoping the lease ledger.
        config.project_dir = Self::find_project_dir(current_dir, &profiles);
        Ok(config)
    }

    /// Drop cache copies from a local override file's secrets. Entries marked
    /// `local_source` are personal secrets whose reference lives in this file,
    /// so they stay as plain sources with the cached value removed.
    fn strip_local_sync_cache(secrets: &mut IndexMap<String, SecretConfig>) {
        secrets.retain(|_, secret| match &secret.sync {
            None => true,
            Some(sync) => sync.local_source,
        });
        for secret in secrets.values_mut() {
            secret.sync = None;
        }
    }

    /// Recursively search for fnox.toml files and merge them
    /// Returns (config, found_any) where found_any indicates if any config file was found
    fn load_recursive(
        dir: &Path,
        found_any: bool,
        profiles: &[String],
        include_local_sync: bool,
    ) -> Result<(Self, bool)> {
        let filenames = all_config_filenames(profiles);

        // Load all existing config files in order (later files override earlier ones)
        let mut config = Self::new();
        let mut found = found_any;

        for filename in &filenames {
            let path = dir.join(filename);
            if path.exists() {
                let mut file_config = Self::load(&path)?;
                let file_is_root = file_config.root;

                // Resolve each file's imports from that file's directory.
                // This matters for `.config/fnox.toml`, whose sibling imports
                // are not relative to the project root.
                let import_dir = path.parent().unwrap_or_else(|| Path::new(""));
                for import_path in &file_config.import.clone() {
                    let import_config = Self::load_import(import_path, import_dir)?;
                    file_config = Self::merge_configs(import_config, file_config)?;
                }
                // Only a configuration discovered in this directory can stop
                // parent traversal. `root` in an imported configuration only
                // applies to that import's own discovery context.
                file_config.root = file_is_root;

                let is_local = matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some("fnox.local.toml" | ".fnox.local.toml")
                );
                if is_local && !include_local_sync {
                    Self::strip_local_sync_cache(&mut file_config.secrets);
                    file_config
                        .secret_sources
                        .retain(|key, _| file_config.secrets.contains_key(key));
                    for profile in file_config.profiles.values_mut() {
                        Self::strip_local_sync_cache(&mut profile.secrets);
                        profile
                            .secret_sources
                            .retain(|key, _| profile.secrets.contains_key(key));
                    }
                }
                if is_local {
                    let write_profile = Self::write_profile(profiles);
                    if write_profile != "default" {
                        file_config.scope_root_entries_to_profile_as_base(
                            write_profile.to_string(),
                            !Settings::get().no_defaults,
                        )?;
                    }
                }
                config = Self::merge_configs(config, file_config)?;
                found = true;
            }
        }

        // If this config marks root, stop recursion but still load global config
        if config.root {
            // Load global config as the base even for root configs
            let (global_config, global_found) = Self::load_global()?;
            if global_found {
                config = Self::merge_configs(global_config, config)?;
                found = true;
            }
            return Ok((config, found));
        }

        // If we have a parent directory, recurse up and merge
        if let Some(parent_dir) = dir.parent() {
            let (parent_config, parent_found) =
                Self::load_recursive(parent_dir, found, profiles, include_local_sync)?;
            config = Self::merge_configs(parent_config, config)?;
            found = found || parent_found;
        } else {
            // At the filesystem root, try to load global config as base
            let (global_config, global_found) = Self::load_global()?;
            if global_found {
                config = Self::merge_configs(global_config, config)?;
                found = true;
            }
        }

        Ok((config, found))
    }

    /// Find the nearest directory to `start` that contains a config file.
    /// Walks upward from `start` and returns the first match.
    fn find_project_dir(start: &Path, profiles: &[String]) -> Option<PathBuf> {
        let filenames = all_config_filenames(profiles);
        let mut dir = Some(start);
        while let Some(d) = dir {
            for filename in &filenames {
                if d.join(filename).exists() {
                    return Some(d.to_path_buf());
                }
            }
            dir = d.parent();
        }
        None
    }

    /// Get the path to the global config file
    pub fn global_config_path() -> PathBuf {
        env::FNOX_CONFIG_DIR.join("config.toml")
    }

    /// Load global configuration from FNOX_CONFIG_DIR/config.toml
    /// This is the lowest priority config, overridden by all project-level configs
    fn load_global() -> Result<(Self, bool)> {
        let global_config_path = Self::global_config_path();

        if global_config_path.exists() {
            tracing::debug!(
                "Loading global config from {}",
                global_config_path.display()
            );
            let dir = global_config_path.parent().unwrap_or_else(|| Path::new(""));
            let mut config = Self::load(&global_config_path)?.with_imports(dir)?;
            config.limit_env_to_default();

            Ok((config, true))
        } else {
            Ok((Self::new(), false))
        }
    }

    /// Keep configs merged on top of this one from loosening its top-level
    /// `env` for the secrets it declares.
    fn limit_env_to_default(&mut self) {
        let limit = self.env.filter(|env| !env.in_shell());
        let profile_secrets = self
            .profiles
            .values_mut()
            .flat_map(|profile| profile.secrets.values_mut());
        for secret in self.secrets.values_mut().chain(profile_secrets) {
            secret.env_limit = limit.filter(|_| secret.env.is_none());
        }
        if let Some(forward) = &mut self.forward {
            forward.env_limit = limit;
        }
    }

    /// The global config and its imports alone, without any project config.
    ///
    /// Files are stored and read with the providers declared here, so a project
    /// config cannot redirect where a global file's content comes from.
    pub fn load_global_only() -> Result<Self> {
        Self::load_global().map(|(config, _)| config)
    }

    /// Load an imported config file.
    ///
    /// Public so `fnox config-files` can report the same errors loading
    /// would hit instead of reimplementing the resolve-and-read rules.
    pub fn load_import(import_path: &str, base_dir: &Path) -> Result<Self> {
        let absolute_path =
            crate::config_path::resolve_relative_to_dir(import_path, Some(base_dir));

        if !absolute_path.exists() {
            return Err(FnoxError::Config(format!(
                "Import file not found: {}",
                absolute_path.display()
            )));
        }

        Self::load(&absolute_path)
    }

    /// Merge two configs, with second config taking precedence
    fn merge_configs(base: Config, overlay: Config) -> Result<Config> {
        let mut merged = base;
        merged.loaded_files.extend(overlay.loaded_files);

        // Merge imports (overlay takes precedence, but keep unique paths)
        for import_path in overlay.import {
            if !merged.import.contains(&import_path) {
                merged.import.push(import_path);
            }
        }

        // root flag: if either is true, result is true
        merged.root = merged.root || overlay.root;

        // Merge age_key_file (overlay takes precedence)
        if overlay.age_key_file.is_some() {
            merged.age_key_file = overlay.age_key_file;
        }

        // Merge if_missing (overlay takes precedence)
        if overlay.if_missing.is_some() {
            merged.if_missing = overlay.if_missing;
        }

        // Merge env default (overlay takes precedence)
        if overlay.env.is_some() {
            merged.env = overlay.env;
        }

        // Merge prompt_auth (overlay takes precedence)
        if overlay.prompt_auth.is_some() {
            merged.prompt_auth = overlay.prompt_auth;
        }

        // Merge redact_exec (overlay takes precedence)
        if overlay.redact_exec.is_some() {
            merged.redact_exec = overlay.redact_exec;
        }

        // Merge expires_warn_days (overlay takes precedence)
        if overlay.expires_warn_days.is_some() {
            merged.expires_warn_days = overlay.expires_warn_days;
        }

        // Merge mcp (overlay takes precedence, field-by-field to avoid
        // silently re-enabling tools when overlay only sets exec_timeout_secs)
        if let Some(overlay_mcp) = overlay.mcp {
            let base_mcp = merged.mcp.get_or_insert_with(McpConfig::default);
            if overlay_mcp.tools_explicitly_set() {
                base_mcp.set_tools(overlay_mcp.tools());
            }
            if overlay_mcp.exec_timeout_secs.is_some() {
                base_mcp.exec_timeout_secs = overlay_mcp.exec_timeout_secs;
            }
            if overlay_mcp.redact_output.is_some() {
                base_mcp.redact_output = overlay_mcp.redact_output;
            }
            // Replace entirely — a partial overlay should not silently
            // re-expose secrets that the base config restricted.
            if overlay_mcp.secrets.is_some() {
                base_mcp.secrets = overlay_mcp.secrets;
            }
        }

        // Merge forward (replace the list, so a partial overlay cannot silently
        // add to what the base config allowed)
        if let Some(overlay_forward) = overlay.forward {
            let base_forward = merged.forward.get_or_insert_with(ForwardConfig::default);
            if overlay_forward.secrets.is_some() {
                base_forward.secrets = overlay_forward.secrets;
                base_forward.env_limit = overlay_forward.env_limit;
            }
            if overlay_forward.use_daemon.is_some() {
                base_forward.use_daemon = overlay_forward.use_daemon;
            }
        }

        // Merge daemon (overlay takes precedence, field-by-field)
        if let Some(overlay_daemon) = overlay.daemon {
            let base_daemon = merged.daemon.get_or_insert_with(DaemonConfig::default);
            if overlay_daemon.enabled.is_some() {
                base_daemon.enabled = overlay_daemon.enabled;
            }
            if overlay_daemon.share_across_commands.is_some() {
                base_daemon.share_across_commands = overlay_daemon.share_across_commands;
            }
            if overlay_daemon.share_across_worktrees.is_some() {
                base_daemon.share_across_worktrees = overlay_daemon.share_across_worktrees;
            }
            if overlay_daemon.socket_scope.is_some() {
                base_daemon.socket_scope = overlay_daemon.socket_scope;
            }
            if overlay_daemon.idle_timeout.is_some() {
                base_daemon.idle_timeout = overlay_daemon.idle_timeout;
            }
            if overlay_daemon.cache_ttl.is_some() {
                base_daemon.cache_ttl = overlay_daemon.cache_ttl;
            }
            if overlay_daemon.max_cache_ttl.is_some() {
                base_daemon.max_cache_ttl = overlay_daemon.max_cache_ttl;
            }
        }

        // Merge audit (overlay takes precedence, field-by-field)
        if let Some(overlay_audit) = overlay.audit {
            let base_audit = merged.audit.get_or_insert_with(AuditConfig::default);
            if overlay_audit.enabled.is_some() {
                base_audit.enabled = overlay_audit.enabled;
            }
            if overlay_audit.path.is_some() {
                base_audit.path = overlay_audit.path;
            }
        }

        // Replace proxy policy as a unit. Combining rules across config layers
        // can silently broaden an agent's authority.
        if overlay.proxy.is_some() {
            merged.proxy = overlay.proxy;
        }

        // Merge default_provider and its source (overlay takes precedence)
        if overlay.default_provider.is_some() {
            merged.default_provider = overlay.default_provider;
            merged.default_provider_source = overlay.default_provider_source;
        }

        // Merge lease backends and their sources (overlay takes precedence)
        for (name, lease) in overlay.leases {
            merged.leases.insert(name, lease);
        }
        for (name, source) in overlay.lease_sources {
            merged.lease_sources.insert(name, source);
        }

        // Merge providers (overlay takes precedence, or combines with `merge`)
        let mut providers = Providers {
            entries: &mut merged.providers,
            sources: &mut merged.provider_sources,
            layers: &mut merged.provider_layers,
        };
        let mut overlay_sources = overlay.provider_sources;
        let mut overlay_layers = overlay.provider_layers;
        for (name, provider) in overlay.providers {
            let source = overlay_sources.remove(&name);
            let layer = overlay_layers.remove(&name);
            providers.overlay(name, provider, source, layer)?;
        }

        // Merge push targets (overlay takes precedence)
        for (name, target) in overlay.targets {
            merged.targets.insert(name, target);
        }

        // Merge plugin sources (overlay takes precedence)
        for (name, source) in overlay.plugins {
            merged.plugins.insert(name, source);
        }

        // Merge secrets (overlay takes precedence)
        overlay_secrets(&mut merged.secrets, overlay.secrets);

        // Merge secret sources (overlay takes precedence)
        for (name, source) in overlay.secret_sources {
            merged.secret_sources.insert(name, source);
        }

        // Merge files (overlay takes precedence)
        for (path, file) in overlay.files {
            merged.files.insert(path, file);
        }

        merged
            .loaded_file_profiles
            .extend(overlay.loaded_file_profiles);

        // Merge profiles (overlay takes precedence)
        for (name, profile) in overlay.profiles {
            if let Some(existing_profile) = merged.profiles.get_mut(&name) {
                // Merge existing profile
                if profile.inherits.is_some() {
                    existing_profile.inherits = profile.inherits;
                }
                for (lease_name, lease) in profile.leases {
                    existing_profile.leases.insert(lease_name, lease);
                }
                for (lease_name, source) in &profile.lease_sources {
                    existing_profile
                        .lease_sources
                        .insert(lease_name.clone(), source.clone());
                }
                existing_profile.overlay_providers(
                    profile.providers,
                    profile.provider_sources,
                    profile.provider_layers,
                )?;
                for (target_name, target) in profile.targets {
                    existing_profile.targets.insert(target_name, target);
                }
                overlay_secrets(&mut existing_profile.secrets, profile.secrets);
                for (path, file) in profile.files {
                    existing_profile.files.insert(path, file);
                }
                for (secret_name, source) in &profile.secret_sources {
                    existing_profile
                        .secret_sources
                        .insert(secret_name.clone(), source.clone());
                }
                // Merge default_provider and its source (overlay takes precedence)
                if profile.default_provider.is_some() {
                    existing_profile.default_provider = profile.default_provider;
                    existing_profile.default_provider_source = profile.default_provider_source;
                }
            } else {
                merged.profiles.insert(name, profile);
            }
        }

        Ok(merged)
    }

    /// Save configuration to a file
    /// Uses toml_edit to preserve insertion order from IndexMap
    /// and format secrets as inline tables
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        // Clone and clean up empty profiles before saving
        let mut clean_config = self.clone();
        clean_config
            .profiles
            .retain(|_, profile| !profile.is_empty());

        // First serialize with to_string_pretty to get proper structure
        let pretty_string = toml_edit::ser::to_string_pretty(&clean_config)?;

        // Parse it back as a document so we can modify it
        let mut doc = pretty_string
            .parse::<toml_edit::DocumentMut>()
            .map_err(|e| FnoxError::Config(format!("Failed to parse TOML: {}", e)))?;

        // Convert secrets to inline tables
        Self::convert_secrets_to_inline(&mut doc);
        clean_config.remove_unwritten_recipients(&mut doc);

        fs::write(path.as_ref(), doc.to_string()).map_err(|source| {
            FnoxError::ConfigWriteFailed {
                path: path.as_ref().to_path_buf(),
                source,
            }
        })?;
        Ok(())
    }

    /// Keep `recipients` out of the age entries that left it to other files: an
    /// empty list written there would replace theirs
    fn remove_unwritten_recipients(&self, doc: &mut toml_edit::DocumentMut) {
        let omitted = |providers: &IndexMap<String, ProviderConfig>,
                       layers: &HashMap<String, ProviderLayer>| {
            providers
                .iter()
                .filter(|(name, provider)| {
                    provider.provider_type() == "age"
                        && layers
                            .get(*name)
                            .is_some_and(|layer| layer.field_source("recipients").is_none())
                })
                .map(|(name, _)| name.clone())
                .collect::<Vec<_>>()
        };
        let remove = |table: Option<&mut toml_edit::Item>, names: Vec<String>| {
            let Some(providers) = table.and_then(|t| t.get_mut("providers")) else {
                return;
            };
            for name in names {
                if let Some(entry) = providers
                    .get_mut(&name)
                    .and_then(toml_edit::Item::as_table_like_mut)
                {
                    entry.remove("recipients");
                }
            }
        };
        let names = omitted(&self.providers, &self.provider_layers);
        remove(Some(doc.as_item_mut()), names);
        for (profile_name, profile) in &self.profiles {
            let names = omitted(&profile.providers, &profile.provider_layers);
            remove(
                doc.get_mut("profiles")
                    .and_then(|p| p.get_mut(profile_name)),
                names,
            );
        }
    }

    /// Convert all tables in [secrets] and [profiles.*.secrets] to inline tables
    fn convert_secrets_to_inline(doc: &mut toml_edit::DocumentMut) {
        use toml_edit::{InlineTable, Item, Value};

        let convert = |secrets: Option<&mut Item>| {
            let Some(secrets) = secrets.and_then(Item::as_table_mut) else {
                return;
            };
            for (_, item) in secrets.iter_mut() {
                let Some(table) = item.as_table() else {
                    continue;
                };
                let mut inline = InlineTable::new();
                for (key, field) in table.iter() {
                    // Fields such as `sync` and `push` can hold tables as well
                    if let Ok(value) = field.clone().into_value() {
                        inline.insert(key, value);
                    }
                }
                inline.fmt();
                *item = Item::Value(Value::InlineTable(inline));
            }
        };

        convert(doc.get_mut("secrets"));
        if let Some(profiles) = doc.get_mut("profiles").and_then(Item::as_table_mut) {
            for (_, profile) in profiles.iter_mut() {
                convert(profile.get_mut("secrets"));
            }
        }
    }

    /// Whether `target` itself already has an entry for `secret_name`.
    ///
    /// Reads the file directly so entries shadowed by a more specific config
    /// (such as `fnox.local.toml`) are still seen.
    pub fn target_has_secret(secret_name: &str, profile: &str, target: &Path) -> Result<bool> {
        use toml_edit::DocumentMut;

        if !target.exists() {
            return Ok(false);
        }
        let content = fs::read_to_string(target).map_err(|source| FnoxError::ConfigReadFailed {
            path: target.to_path_buf(),
            source,
        })?;
        let doc = content.parse::<DocumentMut>().map_err(|e| {
            FnoxError::Config(format!(
                "Failed to parse TOML in {}: {}",
                target.display(),
                e
            ))
        })?;
        let secrets = if profile == "default" || is_profile_file(target) {
            doc.get("secrets")
        } else {
            doc.get("profiles")
                .and_then(|p| p.get(profile))
                .and_then(|p| p.get("secrets"))
        };
        Ok(secrets.and_then(|t| t.get(secret_name)).is_some())
    }

    /// Save a single secret update back to its source file
    /// Always saves to the default_target (local config file), creating a local
    /// override if the secret exists in a parent config. This aligns with the
    /// hierarchical config model where child configs override parent configs.
    ///
    /// This method preserves comments and formatting in the TOML file by
    /// directly manipulating the document AST rather than re-serializing.
    pub fn save_secret_to_source(
        &self,
        secret_name: &str,
        secret_config: &SecretConfig,
        profile: &str,
        default_target: &Path,
    ) -> Result<()> {
        use toml_edit::{DocumentMut, Item, Value};

        let target_file = default_target.to_path_buf();

        // Load existing document or create new one (preserves comments)
        let mut doc = if target_file.exists() {
            let content =
                fs::read_to_string(&target_file).map_err(|source| FnoxError::ConfigReadFailed {
                    path: target_file.clone(),
                    source,
                })?;
            content.parse::<DocumentMut>().map_err(|e| {
                FnoxError::Config(format!(
                    "Failed to parse TOML in {}: {}",
                    target_file.display(),
                    e
                ))
            })?
        } else {
            DocumentMut::new()
        };

        // Get or create the secrets table.
        // When writing to a profile-specific file (fnox.<profile>.toml or
        // .fnox.<profile>.toml), the top-level [secrets] section already
        // represents that profile's secrets — no need to nest under
        // [profiles.<profile>].
        let secrets_table = if profile == "default" || is_profile_file(&target_file) {
            if doc.get("secrets").is_none() {
                doc["secrets"] = Item::Table(toml_edit::Table::new());
            }
            doc["secrets"].as_table_mut().unwrap()
        } else {
            if doc.get("profiles").is_none() {
                doc["profiles"] = Item::Table(implicit_table());
            }
            let profiles = doc["profiles"].as_table_mut().unwrap();
            if profiles.get(profile).is_none() {
                profiles[profile] = Item::Table(implicit_table());
            }
            let profile_table = profiles[profile].as_table_mut().unwrap();
            if profile_table.get("secrets").is_none() {
                profile_table["secrets"] = Item::Table(toml_edit::Table::new());
            }
            profile_table["secrets"].as_table_mut().unwrap()
        };

        if let Some(item) = secrets_table.get_mut(secret_name) {
            // Update in place; the key's formatting and field order are kept.
            secret_config.update_toml_item(item);
        } else {
            secrets_table[secret_name] =
                Item::Value(Value::InlineTable(secret_config.to_inline_table()));

            // Remove trailing space from key to match format: KEY= { ... } instead of KEY = { ... }
            if let Some(mut key) = secrets_table.key_mut(secret_name) {
                key.leaf_decor_mut().set_suffix("");
            }
        }

        // Write the source file first and put it back if the config cannot be written
        let backup = secret_config.write_source_file(secret_name, &target_file)?;

        // Write back (preserves all comments and formatting)
        fs::write(&target_file, doc.to_string()).map_err(|source| {
            SourceBackup::restore_all(
                backup,
                FnoxError::ConfigWriteFailed {
                    path: target_file,
                    source,
                },
            )
        })?;

        Ok(())
    }

    /// Whether [`Self::remove_secret_from_source`] would take `secret_name` of
    /// `profile` from the top-level `[secrets]` of `target_file`, rather than
    /// from `[profiles.<profile>.secrets]`. A file can hold both.
    pub fn removes_from_root_secrets(
        secret_name: &str,
        profile: &str,
        target_file: &Path,
    ) -> Result<bool> {
        let content =
            fs::read_to_string(target_file).map_err(|source| FnoxError::ConfigReadFailed {
                path: target_file.to_path_buf(),
                source,
            })?;
        let doc = content.parse::<toml_edit::DocumentMut>().map_err(|e| {
            FnoxError::Config(format!(
                "Failed to parse TOML in {}: {}",
                target_file.display(),
                e
            ))
        })?;
        Ok(uses_root_secrets(&doc, secret_name, profile, target_file))
    }

    /// Remove a single secret from a config file, preserving comments and formatting.
    ///
    /// This method directly manipulates the TOML document AST rather than
    /// re-serializing, so all comments, whitespace, and formatting are preserved.
    pub fn remove_secret_from_source(
        secret_name: &str,
        profile: &str,
        target_file: &Path,
    ) -> Result<bool> {
        use toml_edit::DocumentMut;

        let content =
            fs::read_to_string(target_file).map_err(|source| FnoxError::ConfigReadFailed {
                path: target_file.to_path_buf(),
                source,
            })?;
        let mut doc = content.parse::<DocumentMut>().map_err(|e| {
            FnoxError::Config(format!(
                "Failed to parse TOML in {}: {}",
                target_file.display(),
                e
            ))
        })?;

        // Navigate to the secrets table
        let secrets_item = if uses_root_secrets(&doc, secret_name, profile, target_file) {
            doc.get_mut("secrets")
        } else {
            doc.get_mut("profiles")
                .and_then(|p| p.as_table_like_mut())
                .and_then(|p| p.get_mut(profile))
                .and_then(|p| p.as_table_like_mut())
                .and_then(|p| p.get_mut("secrets"))
        };
        let removed = secrets_item
            .and_then(|s| s.as_table_like_mut())
            .is_some_and(|t| t.remove(secret_name).is_some());

        if removed {
            fs::write(target_file, doc.to_string()).map_err(|source| {
                FnoxError::ConfigWriteFailed {
                    path: target_file.to_path_buf(),
                    source,
                }
            })?;
        }

        Ok(removed)
    }

    /// Rename a secret in a config file, keeping its value, position, comments and formatting.
    ///
    /// Returns `Ok(false)` when `old_name` is not in the file's secrets table.
    /// Fails with a config error when `new_name` already exists there.
    pub fn rename_secret_in_source(
        old_name: &str,
        new_name: &str,
        profile: &str,
        target_file: &Path,
    ) -> Result<bool> {
        use toml_edit::DocumentMut;

        let content =
            fs::read_to_string(target_file).map_err(|source| FnoxError::ConfigReadFailed {
                path: target_file.to_path_buf(),
                source,
            })?;
        let mut doc = content.parse::<DocumentMut>().map_err(|e| {
            FnoxError::Config(format!(
                "Failed to parse TOML in {}: {}",
                target_file.display(),
                e
            ))
        })?;

        let use_root = uses_root_secrets(&doc, old_name, profile, target_file);
        let secrets_item: Option<&mut toml_edit::Item> = if use_root {
            doc.get_mut("secrets")
        } else {
            doc.get_mut("profiles")
                .and_then(|p| p.as_table_like_mut())
                .and_then(|p| p.get_mut(profile))
                .and_then(|p| p.as_table_like_mut())
                .and_then(|p| p.get_mut("secrets"))
        };
        let Some(secrets_item) = secrets_item else {
            return Ok(false);
        };
        let Some(secrets) = secrets_item.as_table_like() else {
            return Ok(false);
        };
        if !secrets.contains_key(old_name) {
            return Ok(false);
        }
        if secrets.contains_key(new_name) {
            return Err(FnoxError::Config(format!(
                "Secret '{}' already exists in {}",
                new_name,
                target_file.display()
            )));
        }

        // Rebuild the table so the renamed entry keeps its position and key
        // formatting while every other key is reinserted exactly as written.
        // Standard and inline tables have separate insert APIs.
        macro_rules! rebuild {
            ($table:expr) => {{
                let table = $table;
                let entries: Vec<_> = table
                    .iter()
                    .filter_map(|(k, v)| Some((table.get_key_value(k)?.0.clone(), v.clone())))
                    .collect();
                table.clear();
                for (key, item) in entries {
                    let key = if key.get() == old_name {
                        let mut renamed = toml_edit::Key::new(new_name);
                        *renamed.leaf_decor_mut() = key.leaf_decor().clone();
                        *renamed.dotted_decor_mut() = key.dotted_decor().clone();
                        renamed
                    } else {
                        key
                    };
                    table.insert_formatted(&key, item);
                }
            }};
        }
        match secrets_item {
            toml_edit::Item::Table(table) => rebuild!(table),
            toml_edit::Item::Value(toml_edit::Value::InlineTable(table)) => rebuild!(table),
            _ => return Ok(false),
        }

        fs::write(target_file, doc.to_string()).map_err(|source| FnoxError::ConfigWriteFailed {
            path: target_file.to_path_buf(),
            source,
        })?;
        Ok(true)
    }

    /// Save multiple secrets to a config file, preserving comments and formatting.
    ///
    /// This is the batch equivalent of `save_secret_to_source`, used by `fnox import`.
    pub fn save_secrets_to_source(
        secrets: &IndexMap<String, SecretConfig>,
        profile: &str,
        target_file: &Path,
    ) -> Result<()> {
        Self::update_secrets_in_source(secrets, &[], profile, target_file)
    }

    /// Save secrets and remove obsolete entries in one config file update.
    pub fn update_secrets_in_source(
        secrets: &IndexMap<String, SecretConfig>,
        removals: &[String],
        profile: &str,
        target_file: &Path,
    ) -> Result<()> {
        use toml_edit::{DocumentMut, Item, Value};

        // Load existing document or create new one (preserves comments)
        let mut doc = if target_file.exists() {
            let content =
                fs::read_to_string(target_file).map_err(|source| FnoxError::ConfigReadFailed {
                    path: target_file.to_path_buf(),
                    source,
                })?;
            content.parse::<DocumentMut>().map_err(|e| {
                FnoxError::Config(format!(
                    "Failed to parse TOML in {}: {}",
                    target_file.display(),
                    e
                ))
            })?
        } else {
            DocumentMut::new()
        };

        // Get or create the secrets table
        let secrets_table = if profile == "default" || is_profile_file(target_file) {
            if doc.get("secrets").is_none() {
                doc["secrets"] = Item::Table(toml_edit::Table::new());
            }
            doc["secrets"].as_table_mut().unwrap()
        } else {
            if doc.get("profiles").is_none() {
                doc["profiles"] = Item::Table(implicit_table());
            }
            let profiles = doc["profiles"].as_table_mut().unwrap();
            if profiles.get(profile).is_none() {
                profiles[profile] = Item::Table(implicit_table());
            }
            let profile_table = profiles[profile].as_table_mut().unwrap();
            if profile_table.get("secrets").is_none() {
                profile_table["secrets"] = Item::Table(toml_edit::Table::new());
            }
            profile_table["secrets"].as_table_mut().unwrap()
        };

        for name in removals {
            secrets_table.remove(name);
        }

        // Insert/update each secret, preserving existing inline-vs-table style.
        for (name, config) in secrets {
            let name_str = name.as_str();

            // Update existing values in-place to preserve decor/comments on the entry
            if let Some(item) = secrets_table.get_mut(name_str) {
                config.update_toml_item(item);
            } else {
                secrets_table[name_str] = Item::Value(Value::InlineTable(config.to_inline_table()));

                if let Some(mut key) = secrets_table.key_mut(name_str) {
                    key.leaf_decor_mut().set_suffix("");
                }
            }
        }

        // Write the source files first and put them back if the config cannot be written
        let mut backups = Vec::new();
        for (name, config) in secrets {
            match config.write_source_file(name, target_file) {
                Ok(Some(backup)) => backups.push(backup),
                Ok(None) => {}
                Err(e) => return Err(SourceBackup::restore_all(backups, e)),
            }
        }

        // Write back (preserves all comments and formatting)
        fs::write(target_file, doc.to_string()).map_err(|source| {
            SourceBackup::restore_all(
                backups,
                FnoxError::ConfigWriteFailed {
                    path: target_file.to_path_buf(),
                    source,
                },
            )
        })?;

        Ok(())
    }

    /// Create a new default configuration
    pub fn new() -> Self {
        Self {
            import: Vec::new(),
            root: false,
            leases: IndexMap::new(),
            providers: IndexMap::new(),
            targets: IndexMap::new(),
            plugins: IndexMap::new(),
            default_provider: None,
            secrets: IndexMap::new(),
            files: IndexMap::new(),
            profiles: IndexMap::new(),
            age_key_file: None,
            if_missing: None,
            env: None,
            prompt_auth: None,
            redact_exec: None,
            expires_warn_days: None,
            mcp: None,
            daemon: None,
            forward: None,
            proxy: None,
            audit: None,
            provider_sources: HashMap::new(),
            provider_layers: HashMap::new(),
            secret_sources: HashMap::new(),
            lease_sources: HashMap::new(),
            default_provider_source: None,
            loaded_file_profiles: HashSet::new(),
            loaded_files: HashMap::new(),
            project_dir: None,
        }
    }

    /// Resolve the ordered list of active profiles.
    ///
    /// Precedence: CLI flags > FNOX_PROFILE env > settings default. If all are
    /// empty, returns `["default"]`. The `default` profile name represents the
    /// top-level config; no `[profiles.default]` lookup is performed.
    pub fn get_profiles(cli_profiles: &[String]) -> Vec<String> {
        if !cli_profiles.is_empty() {
            return Self::normalize_profiles(cli_profiles);
        }
        Self::normalize_profiles(&Settings::get().profile)
    }

    /// Normalize a profile list: split comma-separated entries, trim whitespace,
    /// drop invalid names, and remove empty entries. Order is preserved.
    pub fn normalize_profiles(input: &[String]) -> Vec<String> {
        fnox_client::profile::normalize(input)
    }

    /// Format a profile list for display.
    pub fn display_profiles(profiles: &[String]) -> String {
        if profiles.is_empty() {
            "default".to_string()
        } else {
            profiles.join(",")
        }
    }

    /// Return all profile names declared by a profile table or by a loaded
    /// profile-specific config file.
    pub fn available_profiles(&self) -> Vec<String> {
        let mut profiles = vec!["default".to_string()];
        profiles.extend(self.profiles.keys().cloned());
        profiles.extend(self.loaded_file_profiles.iter().cloned());
        profiles.sort();
        profiles.dedup();
        profiles
    }

    /// Ensure every active profile is backed by either a `[profiles.<name>]`
    /// table or a profile-specific config file. `allow_missing` is the profile
    /// a write command is about to create.
    pub fn validate_profiles(
        &self,
        profiles: &[String],
        allow_missing: Option<&str>,
    ) -> Result<()> {
        let resolved = self.resolve_profiles(profiles)?;
        for profile in resolved.iter().filter(|profile| *profile != "default") {
            let is_allowed_missing = Some(profile.as_str()) == allow_missing
                && profiles.iter().any(|requested| requested == profile);
            if !is_allowed_missing
                && !self.profiles.contains_key(profile)
                && !self.loaded_file_profiles.contains(profile)
            {
                return Err(FnoxError::ProfileNotFound {
                    profile: profile.clone(),
                    available_profiles: self.available_profiles(),
                });
            }
        }
        Ok(())
    }

    /// Expand an ordered profile stack, applying inherited profiles before the
    /// profile that names them. Profiles reached through multiple paths are
    /// applied once at their earliest dependency-valid position.
    pub fn resolve_profiles(&self, profiles: &[String]) -> Result<Vec<String>> {
        self.resolve_profiles_inner(profiles, true)
    }

    /// Resolve profiles while discovering profile-specific files. Missing
    /// inherited profiles are allowed here because their file may be what the
    /// next fixed-point iteration discovers.
    fn resolve_profiles_for_discovery(&self, profiles: &[String]) -> Result<Vec<String>> {
        self.resolve_profiles_inner(profiles, false)
    }

    fn resolve_profiles_inner(
        &self,
        profiles: &[String],
        validate_inherited: bool,
    ) -> Result<Vec<String>> {
        fn visit(
            config: &Config,
            profile: &str,
            resolved: &mut Vec<String>,
            visiting: &mut Vec<String>,
            visited: &mut HashSet<String>,
            force: bool,
            validate_inherited: bool,
        ) -> Result<()> {
            if !env::is_valid_profile_name(profile) {
                return Err(FnoxError::Config(format!(
                    "Invalid inherited profile name: '{profile}'"
                )));
            }
            if visited.contains(profile) && !force {
                return Ok(());
            }

            // `default` is represented by the top-level config. A
            // `[profiles.default]` table is ignored everywhere else and must not
            // become an alternate inheritance entry point.
            if profile == "default" {
                visited.insert(profile.to_string());
                resolved.push(profile.to_string());
                return Ok(());
            }
            if validate_inherited
                && !force
                && !config.profiles.contains_key(profile)
                && !config.loaded_file_profiles.contains(profile)
            {
                return Err(FnoxError::ProfileNotFound {
                    profile: profile.to_string(),
                    available_profiles: config.available_profiles(),
                });
            }
            if let Some(start) = visiting.iter().position(|name| name == profile) {
                let mut cycle = visiting[start..].to_vec();
                cycle.push(profile.to_string());
                return Err(FnoxError::ProfileInheritanceCycle {
                    cycle: cycle.join(" -> "),
                });
            }

            visiting.push(profile.to_string());
            if let Some(profile_config) = config.profiles.get(profile) {
                for inherited in profile_config.inherits() {
                    visit(
                        config,
                        inherited,
                        resolved,
                        visiting,
                        visited,
                        false,
                        validate_inherited,
                    )?;
                }
            }
            visiting.pop();

            visited.insert(profile.to_string());
            resolved.push(profile.to_string());
            Ok(())
        }

        let mut resolved = Vec::new();
        let mut visiting = Vec::new();
        let mut visited = HashSet::new();
        for profile in profiles {
            // Preserve the existing behavior of explicitly repeated profiles,
            // while deduplicating shared inherited ancestors.
            visit(
                self,
                profile,
                &mut resolved,
                &mut visiting,
                &mut visited,
                true,
                validate_inherited,
            )?;
        }
        Ok(resolved)
    }

    /// Resolve the write-target profile.
    ///
    /// - If `explicit` is set, use it (validated against profile name rules).
    /// - If exactly one profile is active, use it.
    /// - If multiple profiles are active without `--write-profile`, return an error.
    pub fn resolve_write_profile(profiles: &[String], explicit: Option<&str>) -> Result<String> {
        if let Some(name) = explicit {
            if !env::is_valid_profile_name(name) {
                return Err(FnoxError::Config(format!(
                    "Invalid --write-profile name: '{name}'"
                )));
            }
            return Ok(name.to_string());
        }

        match profiles.len() {
            0 => Ok("default".to_string()),
            1 => Ok(profiles[0].clone()),
            _ => Err(FnoxError::Config(format!(
                "Multiple profiles are active ({}). Specify --write-profile <NAME> to choose the write target.",
                profiles.join(",")
            ))),
        }
    }

    /// Return the profile that write operations should target.
    pub fn write_profile(profiles: &[String]) -> &str {
        profiles.last().map(String::as_str).unwrap_or("default")
    }

    /// Determine if we should prompt for authentication when provider auth fails.
    /// Priority: env var > config > default (true)
    /// Returns true only if prompting is enabled AND we're in a TTY.
    pub fn should_prompt_auth(&self) -> bool {
        // Only prompt if enabled, not explicitly non-interactive, and we're in a TTY
        self.prompt_auth_enabled() && !env::is_non_interactive() && std::io::stdin().is_terminal()
    }

    /// Whether auth prompting is turned on, wherever it would happen.
    /// Priority: env var > config > default (true)
    pub fn prompt_auth_enabled(&self) -> bool {
        (*env::FNOX_PROMPT_AUTH)
            .or(self.prompt_auth)
            .unwrap_or(true)
    }

    /// Whether `fnox exec` redacts piped output by default.
    /// Priority: env var > config > default (false)
    pub fn should_redact_exec(&self) -> bool {
        (*env::FNOX_EXEC_REDACT)
            .or(self.redact_exec)
            .unwrap_or(false)
    }

    /// How many days before `secret`'s `expires` date to start warning: its own
    /// `expires_warn_days`, else the top-level one
    pub fn expires_warn_days(&self, secret: &SecretConfig) -> u32 {
        secret
            .expires_warn_days
            .or(self.expires_warn_days)
            .unwrap_or(crate::expiry::DEFAULT_WARN_DAYS)
    }

    /// Get secrets for the default profile (mutable)
    pub fn get_default_secrets_mut(&mut self) -> &mut IndexMap<String, SecretConfig> {
        &mut self.secrets
    }

    /// Get secrets for a specific profile (mutable)
    pub fn get_profile_secrets_mut(
        &mut self,
        profile: &str,
    ) -> &mut IndexMap<String, SecretConfig> {
        &mut self
            .profiles
            .entry(profile.to_string())
            .or_default()
            .secrets
    }

    /// Get effective secrets for the active profile stack.
    ///
    /// Top-level secrets form the base (unless `no_defaults` is set and at least one
    /// non-default profile is active). Profile-specific secrets are overlaid in order,
    /// with later profiles taking precedence.
    pub fn get_secrets(&self, profiles: &[String]) -> Result<IndexMap<String, SecretConfig>> {
        self.get_secrets_with_no_defaults(profiles, Settings::get().no_defaults)
    }

    /// Get effective secrets with an explicit no-defaults setting.
    pub fn get_secrets_with_no_defaults(
        &self,
        profiles: &[String],
        no_defaults: bool,
    ) -> Result<IndexMap<String, SecretConfig>> {
        let secrets = self.get_secrets_unvalidated(profiles, no_defaults)?;
        let issues = secrets
            .keys()
            .filter(|name| !is_valid_secret_name(name))
            .map(|name| invalid_secret_name_issue(name, None))
            .collect::<Vec<_>>();
        if !issues.is_empty() {
            return Err(FnoxError::ConfigValidationFailed { issues });
        }
        Ok(secrets)
    }

    /// Like [`Self::get_secrets_with_no_defaults`], but keeps secrets with invalid
    /// names, for `fnox edit`, which is where they can be renamed.
    pub fn get_secrets_unvalidated(
        &self,
        profiles: &[String],
        no_defaults: bool,
    ) -> Result<IndexMap<String, SecretConfig>> {
        let profiles = self.resolve_profiles(profiles)?;
        let has_non_default = profiles.iter().any(|p| p != "default");
        let mut secrets = if !has_non_default || !no_defaults {
            self.secrets.clone()
        } else {
            IndexMap::new()
        };

        for profile in profiles.iter().filter(|p| *p != "default") {
            if let Some(profile_config) = self.profiles.get(profile) {
                overlay_secrets(&mut secrets, profile_config.secrets.clone());
            }
        }

        for secret in secrets.values_mut() {
            self.apply_env_default(secret);
        }

        // A name this host lists for forwarding but doesn't define is read
        // from the forwarding host, with that host's definition
        for name in crate::forward::undefined_forwarded(self, &secrets) {
            let mut secret = SecretConfig {
                forward_only: true,
                env_limit: self.forward.as_ref().and_then(|f| f.env_limit),
                ..SecretConfig::new()
            };
            self.apply_env_default(&mut secret);
            secrets.insert(name, secret);
        }

        Ok(secrets)
    }

    /// Give a secret that doesn't set `env` itself the top-level `env` default,
    /// or the global config's if the secret comes from there and that is stricter.
    ///
    /// [`Self::get_secret`] returns the raw config entry (callers such as `set`
    /// write it back), so code that needs the effective secret must use
    /// [`Self::get_effective_secret`].
    fn apply_env_default(&self, secret: &mut SecretConfig) {
        if secret.env.is_none() {
            secret.env = self.env.max(secret.env_limit);
            secret.inherited_env = secret.env.is_some();
        }
    }

    /// The entry [`Self::get_secrets`] has for `key`, without failing on other
    /// secrets' names. Like [`Self::get_secret`], this is `None` for a name
    /// that is only listed for forwarding.
    pub fn get_effective_secret(
        &self,
        profiles: &[String],
        key: &str,
    ) -> Result<Option<SecretConfig>> {
        if self.get_secret(profiles, key)?.is_none() {
            return Ok(None);
        }
        let mut secrets = self.get_secrets_unvalidated(profiles, Settings::get().no_defaults)?;
        Ok(secrets.shift_remove(key))
    }

    /// Look up a single secret by key without cloning the secrets map.
    ///
    /// Mirrors the precedence used by [`Self::get_secrets`]: later profiles take
    /// precedence, falling back to top-level secrets unless `no_defaults` is set
    /// and at least one non-default profile is active.
    pub fn get_secret(&self, profiles: &[String], key: &str) -> Result<Option<&SecretConfig>> {
        self.get_secret_with_no_defaults(profiles, key, Settings::get().no_defaults)
    }

    /// Look up a single secret with an explicit no-defaults setting.
    pub fn get_secret_with_no_defaults(
        &self,
        profiles: &[String],
        key: &str,
        no_defaults: bool,
    ) -> Result<Option<&SecretConfig>> {
        let profiles = self.resolve_profiles(profiles)?;
        let has_non_default = profiles.iter().any(|p| p != "default");

        for profile in profiles.iter().filter(|p| *p != "default").rev() {
            if let Some(profile_config) = self.profiles.get(profile)
                && let Some(secret) = profile_config.secrets.get(key)
            {
                return Ok(Some(secret));
            }
        }

        if has_non_default && no_defaults {
            return Ok(None);
        }

        Ok(self.secrets.get(key))
    }

    /// Whether any entry for `key` that applies to the profile stack is
    /// read-only. Unlike [`Self::get_secret`], this also sees the entries that
    /// the effective one replaces.
    pub fn is_secret_read_only(&self, profiles: &[String], key: &str) -> Result<bool> {
        self.is_secret_read_only_with_no_defaults(profiles, key, Settings::get().no_defaults)
    }

    /// Whether writing `key` to `write_profile` must be refused: it is read-only
    /// as the active profiles read it, or in the profile being written.
    pub fn is_secret_write_protected(
        &self,
        active: &[String],
        write_profile: &str,
        key: &str,
    ) -> Result<bool> {
        Ok(self.is_secret_read_only(active, key)?
            || self.is_secret_read_only(&[write_profile.to_string()], key)?)
    }

    fn is_secret_read_only_with_no_defaults(
        &self,
        profiles: &[String],
        key: &str,
        no_defaults: bool,
    ) -> Result<bool> {
        let profiles = self.resolve_profiles(profiles)?;
        let has_non_default = profiles.iter().any(|p| p != "default");
        let include_base = !has_non_default || !no_defaults;
        Ok(self.is_read_only_in_layers(&profiles, key, include_base))
    }

    /// Whether this config marks `key` read-only in the top-level secrets (with
    /// `include_base`) or in those of `profiles`, already resolved
    fn is_read_only_in_layers(&self, profiles: &[String], key: &str, include_base: bool) -> bool {
        let base = include_base.then(|| self.secrets.get(key)).flatten();
        let overrides = profiles
            .iter()
            .filter(|p| *p != "default")
            .filter_map(|p| self.profiles.get(p)?.secrets.get(key));
        base.into_iter()
            .chain(overrides)
            .any(SecretConfig::is_read_only)
    }

    /// The config in `target`, a file about to be written, without the other
    /// files that may override it. The global config includes its imports.
    fn load_write_target(target: &Path) -> Result<Option<Self>> {
        if !target.exists() {
            return Ok(None);
        }
        if target == Self::global_config_path() {
            Self::load_global_only().map(Some)
        } else {
            Self::load(target).map(Some)
        }
    }

    /// The profile whose entries a write to `target` changes: a profile file
    /// such as `fnox.prod.toml` keeps its profile's secrets at the top level,
    /// whatever the write profile is.
    fn target_profile(target: &Path, write_profile: &str) -> String {
        profile_name_from_file(target).unwrap_or_else(|| write_profile.to_string())
    }

    /// Whether `target` marks `key` read-only for the profile a write to it
    /// changes. The active config can miss this: `target` may be a profile file
    /// that is not loaded or belongs to another profile, and other files may
    /// replace its `inherits`.
    pub fn target_protects_secret(
        &self,
        target: &Path,
        write_profile: &str,
        key: &str,
    ) -> Result<bool> {
        let Some(config) = Self::load_write_target(target)? else {
            return Ok(false);
        };
        let profile = Self::target_profile(target, write_profile);
        // `--no-defaults` leaves top-level secrets out of a named profile. A
        // profile file's own top level was loaded into its profile.
        let include_base = profile == "default" || !Settings::get().no_defaults;
        let stack = [profile];
        // Profiles may be inherited as declared here or by other files
        let as_loaded = self.resolve_profiles(&stack)?;
        // An inherited profile that only another file declares must not hide
        // the target's other ancestors
        Ok(config.is_read_only_in_layers(&as_loaded, key, include_base)
            || config
                .resolve_profiles_for_discovery(&stack)
                .is_ok_and(|own| config.is_read_only_in_layers(&own, key, include_base)))
    }

    /// The entry for `key` that a write to `target` for `write_profile` replaces
    pub fn target_secret(
        target: &Path,
        write_profile: &str,
        key: &str,
    ) -> Result<Option<SecretConfig>> {
        let Some(mut config) = Self::load_write_target(target)? else {
            return Ok(None);
        };
        let profile = Self::target_profile(target, write_profile);
        Ok(if profile == "default" {
            config.secrets.shift_remove(key)
        } else {
            config
                .profiles
                .get_mut(&profile)
                .and_then(|p| p.secrets.shift_remove(key))
        })
    }

    /// Get effective secrets (mutable) for the write target profile.
    ///
    /// The write target is the last active profile. If it is `default` (or the
    /// list is empty), the top-level secrets map is returned.
    pub fn get_secrets_mut(&mut self, profiles: &[String]) -> &mut IndexMap<String, SecretConfig> {
        let write_profile = Self::write_profile(profiles);
        if write_profile == "default" {
            self.get_default_secrets_mut()
        } else {
            self.get_profile_secrets_mut(write_profile)
        }
    }

    /// Get effective lease backends for the active profile stack.
    ///
    /// Top-level leases form the base. Profile-specific leases are overlaid in
    /// order, with later profiles taking precedence. A lease that extends
    /// another gets its settings from the one that wins.
    pub fn get_leases(
        &self,
        profiles: &[String],
    ) -> Result<IndexMap<String, crate::lease_backends::LeaseBackendConfig>> {
        let mut leases = self.merged_leases(profiles)?;
        crate::lease_backends::LeaseBackendConfig::resolve_extends(&mut leases)?;
        Ok(leases)
    }

    /// The lease that each lease in [`Self::get_leases`] extends, by name.
    /// Leases that extend nothing are left out.
    pub fn get_lease_bases(&self, profiles: &[String]) -> Result<HashMap<String, String>> {
        Ok(self
            .merged_leases(profiles)?
            .into_iter()
            .filter_map(|(name, lease)| Some((name, lease.extends()?.to_string())))
            .collect())
    }

    /// The leases of the active profile stack, as written: `extends` is not
    /// resolved yet.
    fn merged_leases(
        &self,
        profiles: &[String],
    ) -> Result<IndexMap<String, crate::lease_backends::LeaseBackendConfig>> {
        let profiles = self.resolve_profiles(profiles)?;
        let mut leases = self.leases.clone();

        for profile in profiles.iter().filter(|p| *p != "default") {
            if let Some(profile_config) = self.profiles.get(profile) {
                leases.extend(profile_config.leases.clone());
            }
        }

        Ok(leases)
    }

    /// Get effective push targets for the active profile stack, with the same
    /// precedence as [`Self::get_leases`].
    pub fn get_targets(
        &self,
        profiles: &[String],
    ) -> Result<IndexMap<String, crate::push_targets::PushTargetConfig>> {
        let profiles = self.resolve_profiles(profiles)?;
        let mut targets = self.targets.clone();

        for profile in profiles.iter().filter(|p| *p != "default") {
            if let Some(profile_config) = self.profiles.get(profile) {
                targets.extend(profile_config.targets.clone());
            }
        }

        Ok(targets)
    }

    /// The config file of each lease backend in [`Self::get_leases`], with the
    /// same precedence.
    pub fn get_lease_sources(&self, profiles: &[String]) -> Result<HashMap<String, PathBuf>> {
        let profiles = self.resolve_profiles(profiles)?;
        let mut sources = self.lease_sources.clone();

        for profile in profiles.iter().filter(|p| *p != "default") {
            if let Some(profile_config) = self.profiles.get(profile) {
                sources.extend(profile_config.lease_sources.clone());
            }
        }

        Ok(sources)
    }

    /// fnox's global config and the files it imports, canonicalized: the
    /// files whose definitions every project inherits. Empty when there is no
    /// global config.
    pub fn global_config_files() -> HashSet<PathBuf> {
        let global = Self::global_config_path();
        if !global.exists() {
            return HashSet::new();
        }
        // Only the imports are read, since loading a config calls this. A file
        // that cannot be read fails the command that loads it.
        #[derive(serde::Deserialize)]
        struct Imports {
            #[serde(default)]
            import: Vec<String>,
        }
        let imports = read_config_file(&global)
            .ok()
            .and_then(|content| toml_edit::de::from_str::<Imports>(&content).ok());
        let mut files = vec![global.clone()];
        if let Some(imports) = imports {
            let dir = global.parent().unwrap_or_else(|| Path::new(""));
            files.extend(
                imports
                    .import
                    .iter()
                    .map(|import| crate::config_path::resolve_relative_to_dir(import, Some(dir))),
            );
        }
        files
            .into_iter()
            .map(|path| fs::canonicalize(&path).unwrap_or(path))
            .collect()
    }

    /// Get effective providers for the active profile stack.
    ///
    /// Top-level providers form the base. Profile-specific providers are overlaid
    /// in order, with later profiles taking precedence.
    pub fn get_providers(&self, profiles: &[String]) -> Result<IndexMap<String, ProviderConfig>> {
        Ok(self.layered_providers(profiles)?.0)
    }

    /// The settings of the effective entry for `name`, in a form that is only for
    /// comparing them between directories, since paths can be relative to each
    pub fn provider_settings(
        &self,
        profiles: &[String],
        name: &str,
    ) -> Result<Option<serde_json::Value>> {
        let (entries, sources, layers) = self.layered_providers(profiles)?;
        entries
            .get(name)
            .map(|entry| {
                crate::provider_layers::comparable_settings(
                    entry,
                    sources.get(name).map(PathBuf::as_path),
                    layers.get(name),
                )
            })
            .transpose()
    }

    /// What is known about where the fields of the effective entry for `name`
    /// came from
    pub(crate) fn provider_layer(&self, profiles: &[String], name: &str) -> Option<ProviderLayer> {
        self.layered_providers(profiles).ok()?.2.remove(name)
    }

    fn layered_providers(&self, profiles: &[String]) -> Result<LayeredProviders> {
        let profiles = self.resolve_profiles(profiles)?;
        let mut entries = self.providers.clone();
        let mut sources = self.provider_sources.clone();
        let mut layers = self.provider_layers.clone();
        let mut providers = Providers {
            entries: &mut entries,
            sources: &mut sources,
            layers: &mut layers,
        };

        for profile in profiles.iter().filter(|p| *p != "default") {
            if let Some(profile_config) = self.profiles.get(profile) {
                for (name, provider) in &profile_config.providers {
                    providers.overlay(
                        name.clone(),
                        provider.clone(),
                        profile_config.provider_sources.get(name).cloned(),
                        profile_config.provider_layers.get(name).cloned(),
                    )?;
                }
            }
        }

        Ok((entries, sources, layers))
    }

    /// Get the default provider for the active profile stack.
    ///
    /// Returns the configured default_provider (last profile that sets one wins),
    /// or auto-selects if there's only one provider. Top-level default_provider
    /// is used when no profile overrides it.
    pub fn get_default_provider(&self, profiles: &[String]) -> Result<Option<String>> {
        let profiles = self.resolve_profiles(profiles)?;
        let providers = self.get_providers(&profiles)?;

        // If no providers configured and this is a root config, return None
        if providers.is_empty() && self.root {
            return Ok(None);
        }

        // If no providers configured, that's an error
        if providers.is_empty() {
            return Err(FnoxError::Config(
                "No providers configured. Add at least one provider to fnox.toml".to_string(),
            ));
        }

        // Find the winning default_provider: last profile that sets one wins.
        let mut winning_profile = None;
        let mut default_provider_name: Option<&str> = None;
        if let Some(name) = self.default_provider() {
            winning_profile = Some("default");
            default_provider_name = Some(name);
        }
        for profile in profiles.iter().filter(|p| *p != "default") {
            if let Some(profile_config) = self.profiles.get(profile)
                && let Some(name) = profile_config.default_provider()
            {
                winning_profile = Some(profile.as_str());
                default_provider_name = Some(name);
            }
        }

        if let Some(name) = default_provider_name {
            // Validate that the default provider exists
            if !providers.contains_key(name) {
                let profile = winning_profile.unwrap_or("default");
                if let Some(source_path) = self.default_provider_source_for(profile) {
                    let span = self.default_provider_span_for(profile);
                    if let (Some(src), Some(span)) =
                        (source_registry::get_named_source(&source_path), span)
                    {
                        return Err(FnoxError::DefaultProviderNotFoundWithSource {
                            provider: name.to_string(),
                            profile: profile.to_string(),
                            src,
                            span: span.into(),
                        });
                    }
                }
                if profile == "default" {
                    return Err(FnoxError::Config(format!(
                        "Default provider '{}' not found in configuration",
                        name
                    )));
                }
                return Err(FnoxError::Config(format!(
                    "Default provider '{}' not found in profile '{}'",
                    name, profile
                )));
            }
            return Ok(Some(name.to_string()));
        }

        // If there's exactly one provider, auto-select it
        if providers.len() == 1 {
            let provider_name = providers.keys().next().unwrap().clone();
            tracing::debug!(
                "Auto-selecting provider '{}' as it's the only one configured",
                provider_name
            );
            return Ok(Some(provider_name));
        }

        // Multiple providers, no default configured
        Ok(None)
    }

    /// Source path for the effective default_provider of a given profile name.
    fn default_provider_source_for(&self, profile: &str) -> Option<PathBuf> {
        if profile == "default" {
            self.default_provider_source.clone()
        } else {
            self.profiles
                .get(profile)
                .and_then(|p| p.default_provider_source.clone())
        }
    }

    /// Source span for the effective default_provider of a given profile name.
    fn default_provider_span_for(&self, profile: &str) -> Option<Range<usize>> {
        if profile == "default" {
            self.default_provider_span()
        } else {
            self.profiles
                .get(profile)
                .and_then(|p| p.default_provider_span())
        }
    }

    /// Read the value of every secret that keeps it in a `source` file
    fn load_secret_sources(&mut self, path: &Path) -> Result<()> {
        let tables = std::iter::once(&mut self.secrets)
            .chain(self.profiles.values_mut().map(|p| &mut p.secrets));
        // Root and profile secrets can be active together, so ownership is
        // checked across all tables; a profile may reuse the file of the root
        // secret it overrides.
        let mut seen: HashMap<PathBuf, String> = HashMap::new();
        for table in tables {
            for (key, secret) in table.iter_mut() {
                secret.load_source(key, path)?;
                if let Some(file) = secret.source_file(path) {
                    let file = fs::canonicalize(&file).unwrap_or(file);
                    if let Some(other) = seen.insert(file, key.clone())
                        && other != *key
                    {
                        return Err(FnoxError::Config(format!(
                            "Secrets '{other}' and '{key}' use the same `source` file"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Set source paths for all secrets and providers in this config
    fn set_source_paths(&mut self, path: &Path) {
        // Set source paths for default profile secrets
        for (key, secret) in self.secrets.iter_mut() {
            secret.source_path = Some(path.to_path_buf());
            secret.source_is_profile = false;
            secret.source_profile = None;
            self.secret_sources.insert(key.clone(), path.to_path_buf());
        }

        for file in self.files.values_mut() {
            file.source_path = Some(path.to_path_buf());
        }

        if let Some(proxy) = &mut self.proxy {
            proxy.source_path = Some(path.to_path_buf());
        }

        // Set source paths for default profile providers
        for (provider_name, _) in self.providers.iter() {
            self.provider_sources
                .insert(provider_name.clone(), path.to_path_buf());
        }

        for lease_name in self.leases.keys() {
            self.lease_sources
                .insert(lease_name.clone(), path.to_path_buf());
        }

        // Set source path for default_provider if set
        if self.default_provider().is_some() {
            self.default_provider_source = Some(path.to_path_buf());
        }

        // Set source paths for named profiles
        for (profile_name, profile) in self.profiles.iter_mut() {
            for (key, secret) in profile.secrets.iter_mut() {
                secret.source_path = Some(path.to_path_buf());
                secret.source_is_profile = true;
                secret.source_profile = Some(profile_name.clone());
                profile
                    .secret_sources
                    .insert(key.clone(), path.to_path_buf());
            }

            for file in profile.files.values_mut() {
                file.source_path = Some(path.to_path_buf());
            }

            for (provider_name, _) in profile.providers.iter() {
                profile
                    .provider_sources
                    .insert(provider_name.clone(), path.to_path_buf());
            }

            for lease_name in profile.leases.keys() {
                profile
                    .lease_sources
                    .insert(lease_name.clone(), path.to_path_buf());
            }

            // Set source path for profile's default_provider if set
            if profile.default_provider().is_some() {
                profile.default_provider_source = Some(path.to_path_buf());
            }
        }
    }

    /// Check if a secret has an empty value that should be flagged as a validation issue.
    /// Returns a ValidationIssue if the secret has an empty value and is not using plain provider.
    fn check_empty_value(
        &self,
        key: &str,
        secret: &SecretConfig,
        profile: &str,
    ) -> Option<crate::error::ValidationIssue> {
        // Early return if value is not an empty string
        let Some(value) = secret.value() else {
            return None; // No value specified - not an issue
        };
        if !value.is_empty() {
            return None; // Non-empty value - not an issue
        }

        // At this point, value is an empty string
        // Allow empty values for plain provider (empty string is a valid secret value)
        if self.is_plain_provider(secret.provider(), profile) {
            return None;
        }
        let message = if profile == "default" {
            format!("Secret '{}' has an empty value", key)
        } else {
            format!(
                "Secret '{}' in profile '{}' has an empty value",
                key, profile
            )
        };
        Some(crate::error::ValidationIssue::with_help(
            message,
            "Set a value for this secret or remove it from the configuration",
        ))
    }

    /// Check if a secret uses the plain provider (where empty values are valid).
    /// Returns true if the provider is "plain" type.
    fn is_plain_provider(&self, secret_provider: Option<&str>, profile: &str) -> bool {
        // Get providers for this profile first (needed for auto-selection)
        let profiles = [profile.to_string()];
        let providers = self.get_providers(&profiles).unwrap_or_default();

        // Determine which provider name to use
        let provider_name = secret_provider
            .map(String::from)
            .or_else(|| self.get_default_provider(&profiles).ok().flatten());

        let Some(provider_name) = provider_name else {
            return false;
        };

        // Look up the provider config
        providers
            .get(&provider_name)
            .is_some_and(|p| p.provider_type() == "plain")
    }

    /// Validate the configuration
    /// Collects all validation issues and returns them together using #[related]
    pub fn validate(&self) -> Result<()> {
        use crate::error::ValidationIssue;

        // If root=true and no providers AND no secrets, that's OK (empty config)
        if self.root
            && self.providers.is_empty()
            && self.profiles.is_empty()
            && self.secrets.is_empty()
        {
            return Ok(());
        }

        let mut issues = Vec::new();

        // Check for secrets with empty values (likely a mistake, but allowed for plain provider)
        for (key, secret) in &self.secrets {
            if !is_valid_secret_name(key) {
                issues.push(invalid_secret_name_issue(key, None));
            }
            if let Some(issue) = self.check_empty_value(key, secret, "default") {
                issues.push(issue);
            }
        }

        // Check that there's at least one provider if any secret is read from one
        if self.providers.is_empty()
            && self.profiles.is_empty()
            && self.secrets.values().any(SecretConfig::needs_provider)
        {
            issues.push(ValidationIssue::with_help(
                "No providers configured",
                "Add at least one provider to fnox.toml",
            ));
        }

        // If default_provider is set, validate it exists
        if let Some(default_provider_name) = self.default_provider()
            && !self.providers.contains_key(default_provider_name)
        {
            // Try to get source info for better error reporting
            if let Some(source_path) = &self.default_provider_source
                && let (Some(src), Some(span)) = (
                    source_registry::get_named_source(source_path),
                    self.default_provider_span(),
                )
            {
                return Err(FnoxError::DefaultProviderNotFoundWithSource {
                    provider: default_provider_name.to_string(),
                    profile: "default".to_string(),
                    src,
                    span: span.into(),
                });
            }
            issues.push(ValidationIssue::with_help(
                format!(
                    "Default provider '{}' not found in configuration",
                    default_provider_name
                ),
                format!(
                    "Add [providers.{}] to your config or remove the default_provider setting",
                    default_provider_name
                ),
            ));
        }

        // Validate each profile
        for (profile_name, profile_config) in &self.profiles {
            let providers = self.get_providers(std::slice::from_ref(profile_name))?;

            // Check for profile secrets with empty values (likely a mistake, but allowed for plain provider)
            for (key, secret) in &profile_config.secrets {
                if !is_valid_secret_name(key) {
                    issues.push(invalid_secret_name_issue(key, Some(profile_name)));
                }
                if let Some(issue) = self.check_empty_value(key, secret, profile_name) {
                    issues.push(issue);
                }
            }

            // Each profile whose secrets (inherited or its own) are read from a
            // provider must have at least one (likewise), unless root=true.
            // --no-defaults is about the selected profile, so it plays no part here.
            if providers.is_empty()
                && !self.root
                && self
                    .get_secrets_unvalidated(std::slice::from_ref(profile_name), false)?
                    .values()
                    .any(SecretConfig::needs_provider)
            {
                issues.push(ValidationIssue::with_help(
                    format!("Profile '{}' has no providers configured", profile_name),
                    format!(
                        "Add [profiles.{}.providers.<name>] or inherit from top-level providers",
                        profile_name
                    ),
                ));
            }

            // If profile has default_provider set, validate it exists
            if let Some(default_provider_name) = profile_config.default_provider()
                && !providers.contains_key(default_provider_name)
            {
                // Try to get source info for better error reporting
                if let Some(source_path) = &profile_config.default_provider_source
                    && let (Some(src), Some(span)) = (
                        source_registry::get_named_source(source_path),
                        profile_config.default_provider_span(),
                    )
                {
                    return Err(FnoxError::DefaultProviderNotFoundWithSource {
                        provider: default_provider_name.to_string(),
                        profile: profile_name.clone(),
                        src,
                        span: span.into(),
                    });
                }
                issues.push(ValidationIssue::with_help(
                    format!(
                        "Default provider '{}' not found in profile '{}'",
                        default_provider_name, profile_name
                    ),
                    format!(
                        "Add [profiles.{}.providers.{}] or remove the default_provider setting",
                        profile_name, default_provider_name
                    ),
                ));
            }
        }

        if issues.is_empty() {
            Ok(())
        } else {
            Err(FnoxError::ConfigValidationFailed { issues })
        }
    }

    /// Get the default provider name, if set.
    pub fn default_provider(&self) -> Option<&str> {
        self.default_provider
            .as_ref()
            .map(|s: &SpannedValue<String>| s.value().as_str())
    }

    /// Get the default provider's source span (byte range in the config file).
    /// Returns None if the default_provider wasn't set or was created programmatically.
    pub fn default_provider_span(&self) -> Option<Range<usize>> {
        self.default_provider
            .as_ref()
            .and_then(|s: &SpannedValue<String>| s.span())
    }

    /// Set the default provider name (without span information).
    pub fn set_default_provider(&mut self, provider: Option<String>) {
        self.default_provider = provider.map(SpannedValue::without_span);
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretConfig {
    /// Create a new secret config with just metadata
    pub fn new() -> Self {
        Self {
            description: None,
            url: None,
            renew: None,
            expires: None,
            expires_warn_days: None,
            revoke_old: false,
            if_missing: None,
            default: None,
            provider: None,
            value: None,
            source: None,
            source_content: None,
            source_owned: false,
            env: None,
            as_file: false,
            sensitive: None,
            json_path: None,
            line: None,
            read_only: None,
            inherited_read_only: false,
            inherited_env: false,
            env_limit: None,
            carry_inherited_env: false,
            sync: None,
            push: Vec::new(),
            source_path: None,
            source_is_profile: false,
            source_profile: None,
            daemon_cache: None,
            cache_ttl: None,
            max_cache_ttl: None,
            forward_only: false,
        }
    }

    /// Whether the entry holds or names a value that a provider serves. One that
    /// only has a `default`, or only records things such as `url`, `expires` and
    /// `push`, works without any provider.
    pub fn needs_provider(&self) -> bool {
        self.provider.is_some()
            || self.value.is_some()
            || self.source.is_some()
            || self.sync.is_some()
    }

    /// Use token creation settings when present, or the existing URL otherwise.
    pub fn renewal_url(&self) -> Option<String> {
        self.renew
            .as_ref()
            .map(crate::renew::RenewConfig::url)
            .or_else(|| self.url.clone())
    }

    /// Prefer the configured management page when reminding users to revoke a token.
    pub fn revocation_url(&self) -> Option<String> {
        self.url.clone().or_else(|| {
            self.renew
                .as_ref()
                .map(crate::renew::RenewConfig::management_url)
        })
    }

    /// Effective env injection mode for this secret.
    ///
    /// Note: [`Config::get_secrets`] stamps the top-level `env` default into
    /// secrets that don't set it, so on maps obtained from `get_secrets` this
    /// is the fully-resolved mode. On a raw `SecretConfig` an unset `env`
    /// falls back to [`EnvMode::Shell`].
    pub fn env_mode(&self) -> EnvMode {
        self.env.unwrap_or_default()
    }

    /// The `env` to write to a config file. A top-level default stamped in by
    /// [`Config::apply_env_default`] is not part of the entry.
    fn declared_env(&self) -> Option<EnvMode> {
        self.env
            .filter(|_| !self.inherited_env || self.carry_inherited_env)
    }

    /// Save an inherited `env` along with the secret, for a copy in a file that
    /// loads under other defaults. An `env` the target entry has is still kept.
    pub fn carry_inherited_env(&mut self) {
        self.carry_inherited_env = true;
    }

    /// Whether the global config's `env` default limits this secret.
    pub fn has_env_limit(&self) -> bool {
        self.env_limit.is_some()
    }

    /// Whether this entry reads its value from where `other` does. The
    /// `default` counts only when there is no `value` to read first.
    fn has_same_source(&self, other: &Self) -> bool {
        self.provider() == other.provider()
            && self.value() == other.value()
            && (self.value().is_some() || self.default == other.default)
    }

    /// Return a copy that will resolve to the original provider value,
    /// skipping post-processing and cached sync values.
    pub fn for_raw_resolve(&self) -> Self {
        let mut config = self.clone();
        config.json_path = None;
        config.line = None;
        config.sync = None;
        config.default = None;
        config
    }

    /// Convert this secret config to a TOML inline table for saving
    pub fn to_inline_table(&self) -> toml_edit::InlineTable {
        let mut inline = toml_edit::InlineTable::new();

        if let Some(provider) = self.provider() {
            inline.insert("provider", toml_edit::Value::from(provider));
        }
        if let Some(source) = &self.source {
            inline.insert("source", toml_edit::Value::from(source.as_str()));
        } else if let Some(value) = self.value() {
            inline.insert("value", toml_edit::Value::from(value));
        }
        if let Some(ref json_path) = self.json_path {
            inline.insert("json_path", toml_edit::Value::from(json_path.as_str()));
        }
        if let Some(line) = self.line {
            inline.insert("line", toml_edit::Value::from(line as i64));
        }
        if let Some(ref description) = self.description {
            inline.insert("description", toml_edit::Value::from(description.as_str()));
        }
        if let Some(ref url) = self.url {
            inline.insert("url", toml_edit::Value::from(url.as_str()));
        }
        if let Some(renew) = &self.renew {
            inline.insert("renew", renew.to_toml_value());
        }
        if let Some(expires) = self.expires {
            inline.insert("expires", expires.to_toml_value());
        }
        if let Some(days) = self.expires_warn_days {
            inline.insert("expires_warn_days", toml_edit::Value::from(i64::from(days)));
        }
        if self.revoke_old {
            inline.insert("revoke_old", toml_edit::Value::from(true));
        }
        if let Some(ref default) = self.default {
            inline.insert("default", toml_edit::Value::from(default.as_str()));
        }
        if let Some(if_missing) = self.if_missing {
            let if_missing_str = match if_missing {
                IfMissing::Error => "error",
                IfMissing::Warn => "warn",
                IfMissing::Ignore => "ignore",
            };
            inline.insert("if_missing", toml_edit::Value::from(if_missing_str));
        }
        if let Some(env) = self.declared_env() {
            inline.insert("env", env.to_toml_value());
        }
        if self.as_file {
            inline.insert("as_file", toml_edit::Value::from(true));
        }
        if let Some(sensitive) = self.sensitive {
            inline.insert("sensitive", toml_edit::Value::from(sensitive));
        }
        if let Some(read_only) = self.read_only {
            inline.insert("read_only", toml_edit::Value::from(read_only));
        }
        if let Some(ref sync) = self.sync {
            let mut sync_table = toml_edit::InlineTable::new();
            sync_table.insert("provider", toml_edit::Value::from(sync.provider.as_str()));
            sync_table.insert("value", toml_edit::Value::from(sync.value.as_str()));
            if sync.local_source {
                sync_table.insert("local_source", toml_edit::Value::from(true));
            }
            sync_table.fmt();
            inline.insert("sync", toml_edit::Value::InlineTable(sync_table));
        }
        if !self.push.is_empty() {
            inline.insert("push", push_array(&self.push));
        }
        if let Some(daemon_cache) = self.daemon_cache {
            inline.insert("daemon_cache", toml_edit::Value::from(daemon_cache));
        }
        if let Some(cache_ttl) = &self.cache_ttl {
            inline.insert("cache_ttl", toml_edit::Value::from(cache_ttl.as_str()));
        }
        if let Some(max_cache_ttl) = &self.max_cache_ttl {
            inline.insert(
                "max_cache_ttl",
                toml_edit::Value::from(max_cache_ttl.as_str()),
            );
        }

        inline.fmt();
        inline
    }

    /// Write this secret config into an existing TOML table while preserving
    /// that table's header/decor and table-style representation.
    pub fn write_to_table(&self, table: &mut toml_edit::Table) {
        use toml_edit::{Item, Value};

        fn set_or_remove(table: &mut toml_edit::Table, key: &str, value: Option<Value>) {
            if let Some(value) = value {
                table[key] = Item::Value(value);
            } else {
                table.remove(key);
            }
        }

        set_or_remove(table, "provider", self.provider().map(Value::from));
        set_or_remove(
            table,
            "value",
            self.value()
                .filter(|_| self.source.is_none())
                .map(Value::from),
        );
        set_or_remove(table, "source", self.source.as_deref().map(Value::from));
        set_or_remove(
            table,
            "json_path",
            self.json_path.as_deref().map(Value::from),
        );
        set_or_remove(
            table,
            "line",
            self.line.map(|line| Value::from(line as i64)),
        );
        set_or_remove(
            table,
            "description",
            self.description.as_deref().map(Value::from),
        );
        set_or_remove(table, "url", self.url.as_deref().map(Value::from));
        set_or_remove(
            table,
            "renew",
            self.renew
                .as_ref()
                .map(crate::renew::RenewConfig::to_toml_value),
        );
        // A date written as a quoted string stays quoted while it is unchanged
        let expires = self.expires.map(|expires| expires.to_toml_value());
        let expires_unchanged = matches!(
            (table.get("expires").and_then(Item::as_value), &expires),
            (Some(old), Some(new)) if same_toml_value(old, new)
        );
        if !expires_unchanged {
            set_or_remove(table, "expires", expires);
        }
        set_or_remove(
            table,
            "expires_warn_days",
            self.expires_warn_days
                .map(|days| Value::from(i64::from(days))),
        );
        set_or_remove(
            table,
            "revoke_old",
            self.revoke_old.then(|| Value::from(true)),
        );
        set_or_remove(table, "default", self.default.as_deref().map(Value::from));
        set_or_remove(
            table,
            "if_missing",
            self.if_missing.map(|if_missing| {
                Value::from(match if_missing {
                    IfMissing::Error => "error",
                    IfMissing::Warn => "warn",
                    IfMissing::Ignore => "ignore",
                })
            }),
        );
        // An inherited default leaves an `env` the table already has alone
        if !(self.inherited_env && table.contains_key("env")) {
            set_or_remove(
                table,
                "env",
                self.declared_env().map(EnvMode::to_toml_value),
            );
        }
        set_or_remove(table, "as_file", self.as_file.then(|| Value::from(true)));
        set_or_remove(table, "sensitive", self.sensitive.map(Value::from));
        set_or_remove(table, "read_only", self.read_only.map(Value::from));
        set_or_remove(
            table,
            "sync",
            self.sync.as_ref().map(|sync| {
                let mut sync_table = toml_edit::InlineTable::new();
                sync_table.insert("provider", Value::from(sync.provider.as_str()));
                sync_table.insert("value", Value::from(sync.value.as_str()));
                if sync.local_source {
                    sync_table.insert("local_source", Value::from(true));
                }
                sync_table.fmt();
                Value::InlineTable(sync_table)
            }),
        );
        set_or_remove(
            table,
            "push",
            (!self.push.is_empty()).then(|| push_array(&self.push)),
        );
        set_or_remove(table, "daemon_cache", self.daemon_cache.map(Value::from));
        set_or_remove(
            table,
            "cache_ttl",
            self.cache_ttl.as_deref().map(Value::from),
        );
        set_or_remove(
            table,
            "max_cache_ttl",
            self.max_cache_ttl.as_deref().map(Value::from),
        );
    }

    /// Update a TOML item with this secret config while preserving the
    /// item's existing table-vs-inline-table style.
    pub fn update_toml_item(&self, item: &mut toml_edit::Item) {
        use toml_edit::{Item, Value};

        match item {
            Item::Table(table) => self.write_to_table(table),
            Item::Value(Value::InlineTable(existing_inline)) => {
                let mut new = self.to_inline_table();
                if self.inherited_env
                    && let Some(env) = existing_inline.get("env")
                {
                    new.insert("env", env.clone());
                }
                merge_inline_table(existing_inline, new);
            }
            _ => {
                *item = Item::Value(Value::InlineTable(self.to_inline_table()));
            }
        }
    }

    /// Check if this secret has any value source (`value`, `default`, or `sync`).
    ///
    /// A `provider` alone is not a value source: resolution only asks the
    /// provider for something when `value` names the key to look up.
    pub fn has_value(&self) -> bool {
        self.value().is_some() || self.default.is_some() || self.sync.is_some()
    }

    /// Whether this secret names a provider but gives it no key to look up.
    ///
    /// Such a secret never reaches its provider; it falls through to the
    /// environment and then to `if_missing`.
    pub fn provider_without_value(&self) -> bool {
        self.provider().is_some() && self.value().is_none() && self.sync.is_none()
    }

    /// Whether output redaction should hide this secret's value.
    ///
    /// True unless the config sets `sensitive = false`.
    pub fn is_sensitive(&self) -> bool {
        self.sensitive.unwrap_or(true)
    }

    /// Whether fnox must not write this secret.
    pub fn is_read_only(&self) -> bool {
        self.read_only == Some(true) || self.inherited_read_only
    }

    /// Get the provider name, if set.
    pub fn provider(&self) -> Option<&str> {
        self.provider.as_ref().map(|s| s.value().as_str())
    }

    /// Get the provider's source span (byte range in the config file).
    /// Returns None if the provider wasn't set or was created programmatically.
    pub fn provider_span(&self) -> Option<Range<usize>> {
        self.provider.as_ref().and_then(|s| s.span())
    }

    /// Set the provider name (without span information).
    pub fn set_provider(&mut self, provider: Option<String>) {
        self.provider = provider.map(SpannedValue::without_span);
    }

    /// Check that `source` is not combined with `value` and is a relative path
    /// inside the config directory.
    fn validate_source(&self, key: &str) -> Result<()> {
        let Some(source) = &self.source else {
            return Ok(());
        };
        if self.value.is_some() {
            return Err(FnoxError::Config(format!(
                "Secret '{key}' sets both `value` and `source`; use one"
            )));
        }
        let path = Path::new(source);
        let escapes = path.is_absolute()
            || path.components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir | std::path::Component::Prefix(_)
                )
            });
        if source.is_empty() || escapes {
            return Err(FnoxError::Config(format!(
                "Secret '{key}' has `source = \"{source}\"`; it must be a relative path inside the config directory"
            )));
        }
        Ok(())
    }

    /// The path of `source`, in the directory of the config at `config_path`.
    pub fn source_file(&self, config_path: &Path) -> Option<PathBuf> {
        let source = self.source.as_ref()?;
        Some(config_path.parent()?.join(source))
    }

    /// The path `source` leads to once links are followed, checked to stay in
    /// the config directory and not to be the config file itself.
    ///
    /// A link as the last component, as a dotfiles manager makes it, may lead
    /// anywhere and is followed. A link in a directory above it may not leave
    /// the config directory.
    fn resolve_source(&self, key: &str, config_path: &Path) -> Result<Option<PathBuf>> {
        self.validate_source(key)?;
        let Some(path) = self.source_file(config_path) else {
            return Ok(None);
        };
        let dir = config_path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let canon_dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        let mut ancestor = path.parent().unwrap_or(dir);
        while !ancestor.exists() {
            match ancestor.parent() {
                Some(parent) => ancestor = parent,
                None => break,
            }
        }
        if let Ok(canon) = fs::canonicalize(ancestor)
            && !canon.starts_with(&canon_dir)
        {
            return Err(FnoxError::Config(format!(
                "Source '{}' of secret '{key}' leaves the config directory through a link",
                path.display()
            )));
        }
        let target = if path
            .symlink_metadata()
            .is_ok_and(|meta| meta.file_type().is_symlink())
        {
            fs::canonicalize(&path).map_err(|e| {
                FnoxError::Config(format!(
                    "Source '{}' is a symlink that cannot be resolved: {e}",
                    path.display()
                ))
            })?
        } else {
            path.clone()
        };
        let same = |a: &Path, b: &Path| {
            a.components().eq(b.components())
                || fs::canonicalize(a).is_ok_and(|a| fs::canonicalize(b).is_ok_and(|b| a == b))
        };
        if same(&path, config_path) || same(&target, config_path) {
            return Err(FnoxError::Config(format!(
                "Source of secret '{key}' is the config file {}; choose another name",
                config_path.display()
            )));
        }
        Ok(Some(target))
    }

    /// Read the ciphertext of the `source` file, if there is one.
    fn load_source(&mut self, key: &str, config_path: &Path) -> Result<()> {
        let Some(path) = self.resolve_source(key, config_path)? else {
            return Ok(());
        };
        let content = fs::read_to_string(&path)
            .map_err(|source| FnoxError::SecretFileReadFailed { path, source })?;
        self.source_content = Some(content.trim_end().to_string());
        self.source_owned = true;
        Ok(())
    }

    /// Keep the value in the file at `source` (or inline again with `None`).
    /// The value is carried over.
    pub fn set_source(&mut self, source: Option<String>) {
        let current = self.value().map(str::to_string);
        if self.source != source {
            self.source_owned = false;
        }
        self.source = source;
        self.value = None;
        self.source_content = None;
        self.set_value(current);
    }

    /// Write the value to the `source` file, if there is one. Returns what is
    /// needed to put the file back if the config cannot be written after it.
    ///
    /// A file that exists and was not read as this secret's own is refused, so
    /// two secrets cannot share one and a mistaken path cannot destroy another
    /// file.
    pub fn write_source_file(&self, key: &str, config_path: &Path) -> Result<Option<SourceBackup>> {
        let Some(target) = self.resolve_source(key, config_path)? else {
            return Ok(None);
        };
        let Some(value) = self.value() else {
            return Ok(None);
        };
        let previous = fs::read_to_string(&target).ok();
        if !self.source_owned && (previous.is_some() || target.exists()) {
            return Err(FnoxError::Config(format!(
                "Source '{}' of secret '{key}' already exists; choose another name",
                target.display()
            )));
        }
        let written = format!("{value}\n");
        crate::files::write_file(&target, &written)?;
        Ok(Some(SourceBackup {
            path: target,
            previous,
            written,
        }))
    }

    /// Get the value, if set.
    pub fn value(&self) -> Option<&str> {
        self.value
            .as_ref()
            .map(|s: &SpannedValue<String>| s.value().as_str())
            .or(self.source_content.as_deref())
    }

    /// Set the value (without span information). With a `source`, it is kept
    /// for the source file and never written inline.
    pub fn set_value(&mut self, value: Option<String>) {
        if self.source.is_some() {
            self.value = None;
            self.source_content = value;
        } else {
            self.value = value.map(SpannedValue::without_span);
        }
    }
}

impl ProfileConfig {
    /// Lay another table of providers over this profile's
    fn overlay_providers(
        &mut self,
        entries: IndexMap<String, ProviderConfig>,
        mut sources: HashMap<String, PathBuf>,
        mut layers: HashMap<String, ProviderLayer>,
    ) -> Result<()> {
        let mut providers = Providers {
            entries: &mut self.providers,
            sources: &mut self.provider_sources,
            layers: &mut self.provider_layers,
        };
        for (name, provider) in entries {
            let source = sources.remove(&name);
            let layer = layers.remove(&name);
            providers.overlay(name, provider, source, layer)?;
        }
        Ok(())
    }

    /// Create a new profile config
    pub fn new() -> Self {
        Self {
            inherits: None,
            leases: IndexMap::new(),
            providers: IndexMap::new(),
            targets: IndexMap::new(),
            default_provider: None,
            secrets: IndexMap::new(),
            files: IndexMap::new(),
            provider_sources: HashMap::new(),
            provider_layers: HashMap::new(),
            secret_sources: HashMap::new(),
            lease_sources: HashMap::new(),
            default_provider_source: None,
        }
    }

    /// Check if the profile is effectively empty (no serializable content)
    pub fn is_empty(&self) -> bool {
        self.inherits.is_none()
            && self.leases.is_empty()
            && self.providers.is_empty()
            && self.targets.is_empty()
            && self.secrets.is_empty()
            && self.files.is_empty()
            && self.default_provider().is_none()
    }

    /// Get the default provider name, if set.
    pub fn default_provider(&self) -> Option<&str> {
        self.default_provider
            .as_ref()
            .map(|s: &SpannedValue<String>| s.value().as_str())
    }

    /// Profiles inherited by this profile, in overlay order.
    pub fn inherits(&self) -> &[String] {
        self.inherits.as_deref().unwrap_or_default()
    }

    /// Get the default provider's source span (byte range in the config file).
    /// Returns None if the default_provider wasn't set or was created programmatically.
    pub fn default_provider_span(&self) -> Option<Range<usize>> {
        self.default_provider
            .as_ref()
            .and_then(|s: &SpannedValue<String>| s.span())
    }
}

/// Check that `url` is an absolute http or https URL.
///
/// `fnox set --open` hands the string to the system URL opener, so other
/// schemes (`file:`, custom handlers) are refused.
pub fn validate_secret_url(url: &str) -> std::result::Result<(), String> {
    let invalid = || format!("url is not a valid http(s) URL: `{url}`");
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid());
    }
    let parsed = url::Url::parse(url).map_err(|_| invalid())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("url must use http or https, got `{url}`"));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(invalid());
    }
    Ok(())
}

fn deserialize_secret_url<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let url = Option::<String>::deserialize(deserializer)?;
    if let Some(url) = &url {
        validate_secret_url(url).map_err(serde::de::Error::custom)?;
    }
    Ok(url)
}

/// Updates `existing` to hold the fields of `new`, keeping the order, spacing and
/// untouched values of the existing table. Unchanged fields are not rewritten.
fn merge_inline_table(existing: &mut toml_edit::InlineTable, new: toml_edit::InlineTable) {
    // The space before `}` belongs to the last value, so it has to move when
    // another value becomes the last one
    let last = existing.iter().last().and_then(|(key, value)| {
        let suffix = value.decor().suffix()?.as_str()?;
        // A comment stays with the value it was written next to
        (!suffix.contains('#')).then(|| (key.to_string(), suffix.to_string()))
    });
    let stale: Vec<String> = existing
        .iter()
        .map(|(k, _)| k.to_string())
        .filter(|k| !new.contains_key(k))
        .collect();
    for key in stale {
        existing.remove(&key);
    }
    for (key, mut value) in new {
        // Assign through `get_mut` so the existing key keeps its quoting and spacing;
        // `insert` would reformat it.
        match existing.get_mut(&key) {
            Some(old) if same_toml_value(old, &value) => {}
            Some(old) => {
                *value.decor_mut() = old.decor().clone();
                *old = value;
            }
            None => {
                existing.insert(&key, value);
            }
        }
    }
    let Some((old_last, closing)) = last else {
        return;
    };
    let Some(new_last) = existing.iter().last().map(|(key, _)| key.to_string()) else {
        return;
    };
    if new_last == old_last {
        return;
    }
    if let Some(value) = existing.get_mut(&old_last) {
        value.decor_mut().set_suffix("");
    }
    if let Some(value) = existing.get_mut(&new_last) {
        let own = value.decor().suffix().and_then(|suffix| suffix.as_str());
        let suffix = match own {
            // Its own comment stays, followed by the old space before `}`. A
            // comment must still end its line.
            Some(own) if own.contains('#') => {
                if !closing.contains('\n') {
                    return;
                }
                format!("{}{closing}", own.trim_end())
            }
            _ => closing,
        };
        value.decor_mut().set_suffix(suffix);
    }
}

/// A `source` file as it was before a write, to put back if the config write fails
pub struct SourceBackup {
    path: PathBuf,
    previous: Option<String>,
    written: String,
}

impl SourceBackup {
    /// Put the file back as it was, unless another process has changed it since
    /// this one wrote it (its newer ciphertext must not be lost)
    pub fn restore(self) -> Result<()> {
        let read_failed = |source| FnoxError::ConfigReadFailed {
            path: self.path.clone(),
            source,
        };
        match fs::read_to_string(&self.path) {
            Ok(current) if current == self.written => {}
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(read_failed(e)),
        }
        match &self.previous {
            Some(previous) => crate::files::write_file(&self.path, previous).map(|_| ()),
            None => fs::remove_file(&self.path).map_err(|source| FnoxError::ConfigWriteFailed {
                path: self.path.clone(),
                source,
            }),
        }
    }

    /// Put every backup back, newest first, after a write failed with `error`.
    /// Returns `error`, saying so if a file could not be restored.
    pub fn restore_all(
        backups: impl IntoIterator<Item = Self, IntoIter: DoubleEndedIterator>,
        error: FnoxError,
    ) -> FnoxError {
        backups.into_iter().rev().fold(error, |error, backup| {
            let path = backup.path.clone();
            match backup.restore() {
                Ok(()) => error,
                Err(restore) => FnoxError::SourceNotRestored {
                    path,
                    source: Box::new(error),
                    restore: Box::new(restore),
                },
            }
        })
    }
}

/// Compares what two TOML values hold, ignoring quoting style and whitespace.
fn same_toml_value(a: &toml_edit::Value, b: &toml_edit::Value) -> bool {
    use toml_edit::Value;
    match (a, b) {
        (Value::String(a), Value::String(b)) => a.value() == b.value(),
        (Value::Integer(a), Value::Integer(b)) => a.value() == b.value(),
        (Value::Boolean(a), Value::Boolean(b)) => a.value() == b.value(),
        // `expires` may be written as a TOML date or as the same date in quotes
        (Value::String(s), Value::Datetime(d)) | (Value::Datetime(d), Value::String(s)) => {
            *s.value() == d.value().to_string()
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(a, b)| same_toml_value(a, b))
        }
        (Value::InlineTable(a), Value::InlineTable(b)) => {
            a.len() == b.len()
                && a.iter()
                    .all(|(k, v)| b.get(k).is_some_and(|w| same_toml_value(v, w)))
        }
        _ => a.to_string().trim() == b.to_string().trim(),
    }
}

fn push_array(entries: &[PushEntry]) -> toml_edit::Value {
    toml_edit::Value::Array(entries.iter().map(PushEntry::to_toml_value).collect())
}

impl Default for SecretConfig {
    fn default() -> Self {
        Self::new()
    }
}

impl Default for ProfileConfig {
    fn default() -> Self {
        Self::new()
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

/// A new table that is omitted from the output when it only contains sub-tables,
/// so `[profiles]` and `[profiles.<name>]` aren't written as empty headers.
fn implicit_table() -> toml_edit::Table {
    let mut table = toml_edit::Table::new();
    table.set_implicit(true);
    table
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn a_source_file_that_cannot_be_restored_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        // A directory where the file was can be neither read nor replaced
        let backup = SourceBackup {
            path: dir.path().to_path_buf(),
            previous: Some("old".to_string()),
            written: "new".to_string(),
        };

        let error = SourceBackup::restore_all(Some(backup), FnoxError::Config("failed".into()));

        assert!(matches!(error, FnoxError::SourceNotRestored { .. }));
        assert!(error.to_string().contains("may hold the new value"));
    }

    fn plain_secret() -> SecretConfig {
        let mut secret = SecretConfig::new();
        secret.set_value(Some("example".to_string()));
        secret
    }

    #[test]
    fn new_profile_omits_empty_parent_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");

        Config::new()
            .save_secret_to_source("FOX", &plain_secret(), "fox", &path)
            .unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("[profiles.fox.secrets]"), "{content}");
        assert!(!content.contains("[profiles]"), "{content}");
        assert!(!content.contains("[profiles.fox]"), "{content}");

        // Batch path (used by import)
        let path = dir.path().join("batch.toml");
        let mut secrets = IndexMap::new();
        secrets.insert("FOX".to_string(), plain_secret());
        Config::update_secrets_in_source(&secrets, &[], "fox", &path).unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("[profiles.fox.secrets]"), "{content}");
        assert!(!content.contains("[profiles]"), "{content}");
        assert!(!content.contains("[profiles.fox]"), "{content}");
    }

    #[test]
    fn existing_parent_tables_are_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");
        fs::write(
            &path,
            "# my profiles\n[profiles]\n\n[profiles.fox]\n# fox profile\nprovider = \"x\"\n",
        )
        .unwrap();

        Config::new()
            .save_secret_to_source("FOX", &plain_secret(), "fox", &path)
            .unwrap();
        let content = fs::read_to_string(&path).unwrap();
        assert!(content.contains("# my profiles"), "{content}");
        assert!(content.contains("[profiles]"), "{content}");
        assert!(content.contains("[profiles.fox]"), "{content}");
        assert!(content.contains("# fox profile"), "{content}");
        assert!(content.contains("[profiles.fox.secrets]"), "{content}");
    }

    #[test]
    fn save_secret_keeps_existing_line_formatting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");
        let original = "[secrets]\nAPP_MODE = { provider = \"plain\", value = \"a\", if_missing = \"error\", description = \"Mode\" }\n";
        std::fs::write(&path, original).unwrap();
        let mut secret = SecretConfig::new();
        secret.set_provider(Some("plain".to_string()));
        secret.set_value(Some("a".to_string()));
        secret.if_missing = Some(IfMissing::Error);
        secret.description = Some("Mode".to_string());
        let config = Config::new();

        config
            .save_secret_to_source("APP_MODE", &secret, "default", &path)
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        secret.set_value(Some("b".to_string()));
        config
            .save_secret_to_source("APP_MODE", &secret, "default", &path)
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            original.replace("\"a\"", "\"b\"")
        );
    }

    #[test]
    fn saving_moves_closing_space_to_the_new_last_field() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");
        for (open, close) in [("{ ", " }"), ("{", "}")] {
            let original =
                format!("[secrets]\nAPP_MODE = {open}provider = \"plain\", value = \"a\"{close}\n");
            std::fs::write(&path, &original).unwrap();
            let mut secret = SecretConfig::new();
            secret.set_provider(Some("plain".to_string()));
            secret.set_value(Some("a".to_string()));
            secret.env = Some(EnvMode::Exec);
            let mut secrets = IndexMap::new();
            secrets.insert("APP_MODE".to_string(), secret.clone());

            Config::update_secrets_in_source(&secrets, &[], "default", &path).unwrap();
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                original.replace("\"a\"", "\"a\", env = \"exec\"")
            );

            // Removing the last field puts the space back
            secrets["APP_MODE"].env = None;
            Config::update_secrets_in_source(&secrets, &[], "default", &path).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        }
    }

    #[test]
    fn removing_the_last_field_keeps_the_comment_before_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");
        let original =
            "[secrets]\nAPP_MODE = {\n    value = \"a\" # keep this\n    , env = \"exec\"\n}\n";
        std::fs::write(&path, original).unwrap();
        let mut secrets = IndexMap::new();
        let mut secret = SecretConfig::new();
        secret.set_value(Some("a".to_string()));
        secrets.insert("APP_MODE".to_string(), secret);

        Config::update_secrets_in_source(&secrets, &[], "default", &path).unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert_eq!(saved, original.replace("\n    , env = \"exec\"", ""));
    }

    #[test]
    fn saving_an_inherited_env_default_keeps_the_target_entrys_env() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");
        let original = r#"[secrets]
INLINE = { provider = "plain", value = "a", env = false }

[secrets.TABLE]
provider = "plain"
value = "a"
env = false
"#;
        std::fs::write(&path, original).unwrap();
        // The same entries as another file defines them, under its own default
        let source: Config = toml_edit::de::from_str(
            r#"env = "exec"

[secrets]
INLINE = { provider = "plain", value = "a" }
TABLE = { provider = "plain", value = "a" }
"#,
        )
        .unwrap();
        let secrets = source.get_secrets(&["default".to_string()]).unwrap();

        Config::update_secrets_in_source(&secrets, &[], "default", &path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn saving_leaves_out_the_inherited_env_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");
        let original = r#"env = "exec"

[secrets]
INHERITED = { provider = "plain", value = "a" }
OWN = { provider = "plain", value = "b", env = "exec" }

[secrets.TABLE]
provider = "plain"
value = "c"
"#;
        std::fs::write(&path, original).unwrap();
        let config: Config = toml_edit::de::from_str(original).unwrap();
        let secrets = config.get_secrets(&["default".to_string()]).unwrap();

        Config::update_secrets_in_source(&secrets, &[], "default", &path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn save_secret_keeps_literal_strings_and_quoted_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");
        let original = "[secrets]\nAPP_MODE = { provider = 'plain', \"value\"   =   'a' }\n";
        std::fs::write(&path, original).unwrap();
        let mut secret = SecretConfig::new();
        secret.set_provider(Some("plain".to_string()));
        secret.set_value(Some("a".to_string()));
        let config = Config::new();

        config
            .save_secret_to_source("APP_MODE", &secret, "default", &path)
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

        secret.set_value(Some("b".to_string()));
        config
            .save_secret_to_source("APP_MODE", &secret, "default", &path)
            .unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("provider = 'plain'"), "{saved}");
        assert!(saved.contains("\"value\"   =   "), "{saved}");
        assert!(saved.contains("\"b\""), "{saved}");
    }

    #[test]
    fn save_secret_keeps_a_quoted_expires_date() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.toml");
        let config = Config::new();
        let mut secret = SecretConfig::new();
        secret.set_provider(Some("plain".to_string()));
        secret.set_value(Some("a".to_string()));
        secret.expires = Some("2027-03-01".parse().unwrap());

        for original in [
            "[secrets]\nTOKEN = { provider = \"plain\", value = \"a\", expires = \"2027-03-01\" }\n",
            "[secrets.TOKEN]\nprovider = \"plain\"\nvalue = \"a\"\nexpires = \"2027-03-01\"\n",
        ] {
            std::fs::write(&path, original).unwrap();
            config
                .save_secret_to_source("TOKEN", &secret, "default", &path)
                .unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        }

        // A new date is written as a TOML date
        secret.expires = Some("2027-04-01".parse().unwrap());
        config
            .save_secret_to_source("TOKEN", &secret, "default", &path)
            .unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains("expires = 2027-04-01\n"), "{saved}");
    }

    #[test]
    fn secret_url_accepts_http_and_https() {
        assert!(validate_secret_url("https://github.com/settings/tokens").is_ok());
        assert!(validate_secret_url("http://jenkins.local:8080/user/me/security/").is_ok());
        assert!(validate_secret_url("HTTPS://github.com/settings/tokens").is_ok());
        assert!(validate_secret_url("https://example.com/new?a=1&b=2").is_ok());
    }

    #[test]
    fn secret_url_rejects_other_schemes_and_malformed_urls() {
        for url in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://example.com",
            "github.com/settings/tokens",
            "https://",
            "https://?token=new",
            "https://#frag",
            "https://exa mple.com",
        ] {
            assert!(
                validate_secret_url(url).is_err(),
                "{url} should be rejected"
            );
        }
    }

    #[test]
    fn secret_names_are_portable_environment_identifiers() {
        for valid in ["A", "_", "MY_SECRET", "secret_123"] {
            assert!(
                is_valid_secret_name(valid),
                "expected {valid:?} to be valid"
            );
        }
        for invalid in ["", "1SECRET", "BAD-NAME", "BAD NAME", "X; touch /tmp/pwn #"] {
            assert!(
                !is_valid_secret_name(invalid),
                "expected {invalid:?} to be invalid"
            );
        }
    }

    #[test]
    fn removing_from_a_profile_file_uses_the_table_of_the_requested_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.prod.toml");
        fs::write(
            &path,
            r#"[secrets]
TOKEN = { default = "prod" }

[profiles.staging.secrets]
TOKEN = { default = "staging" }
"#,
        )
        .unwrap();

        assert!(Config::remove_secret_from_source("TOKEN", "staging", &path).unwrap());

        let config = Config::load(&path).unwrap();
        assert!(config.profiles["prod"].secrets.contains_key("TOKEN"));
        assert!(config.profiles["staging"].secrets.is_empty());
    }

    #[test]
    fn get_secrets_rejects_invalid_environment_names() {
        let config: Config = toml_edit::de::from_str(
            r#"
root = true

[secrets]
"X; touch /tmp/pwn #" = { default = "harmless" }
"ALSO-BAD" = { default = "harmless" }
"#,
        )
        .unwrap();

        let error = config
            .get_secrets_with_no_defaults(&["default".to_string()], false)
            .unwrap_err()
            .to_string();
        assert!(error.contains("Configuration validation failed (2 issues)"));
    }

    #[test]
    fn test_empty_import_not_serialized() {
        let config = Config::new();
        let toml = toml_edit::ser::to_string_pretty(&config).unwrap();
        assert!(
            !toml.contains("import"),
            "Empty import should not be serialized"
        );
    }

    #[test]
    fn test_non_empty_import_is_serialized() {
        let mut config = Config::new();
        config.import.push("other.toml".to_string());
        let toml = toml_edit::ser::to_string_pretty(&config).unwrap();
        assert!(
            toml.contains("import"),
            "Non-empty import should be serialized"
        );
        assert!(
            toml.contains("other.toml"),
            "Import value should be present"
        );
    }

    #[test]
    fn test_empty_profiles_not_serialized() {
        let config = Config::new();
        let toml = toml_edit::ser::to_string_pretty(&config).unwrap();
        assert!(
            !toml.contains("profiles"),
            "Empty profiles should not be serialized"
        );
    }

    #[test]
    fn test_non_empty_profiles_is_serialized() {
        let mut config = Config::new();

        // Add a provider and secret to the prod profile
        let mut prod_profile = ProfileConfig::new();
        prod_profile.providers.insert(
            "plain".to_string(),
            ProviderConfig::Plain {
                file: crate::providers::OptionStringOrSecretRef::none(),
                format: crate::providers::OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            },
        );
        let mut secret = SecretConfig::new();
        secret.set_value(Some("test-value".to_string()));
        prod_profile
            .secrets
            .insert("TEST_SECRET".to_string(), secret);

        config.profiles.insert("prod".to_string(), prod_profile);
        let toml = toml_edit::ser::to_string_pretty(&config).unwrap();

        // Print the TOML for debugging
        eprintln!("Generated TOML:\n{}", toml);

        assert!(
            toml.contains("profiles"),
            "Non-empty profiles should be serialized"
        );
        assert!(toml.contains("prod"), "Profile name should be present");

        // Check that we don't have a standalone [profiles] header
        // We should only have [profiles.prod] style headers
        assert!(
            !toml.contains("[profiles]\n"),
            "Should not have standalone [profiles] header"
        );
    }

    #[test]
    fn test_uses_config_discovery() {
        // Bare default filenames trigger the upward search
        assert!(uses_config_discovery(Path::new("fnox.toml")));
        assert!(uses_config_discovery(Path::new(".fnox.toml")));
        assert!(uses_config_discovery(Path::new("fnox.local.toml")));

        // Anything with a directory component, or a non-default name, is an
        // explicit path
        assert!(!uses_config_discovery(Path::new("./fnox.toml")));
        assert!(!uses_config_discovery(Path::new(".config/fnox.toml")));
        assert!(!uses_config_discovery(Path::new("../fnox.toml")));
        assert!(!uses_config_discovery(Path::new("/etc/fnox.toml")));
        assert!(!uses_config_discovery(Path::new("custom.toml")));
        assert!(!uses_config_discovery(Path::new("fnox.prod.toml")));
    }

    #[test]
    fn test_local_override_filename_matches_standard_config_names() {
        assert_eq!(
            local_override_filename(Path::new("nested/fnox.toml")),
            Some("fnox.local.toml")
        );
        assert_eq!(
            local_override_filename(Path::new("nested/.fnox.toml")),
            Some(".fnox.local.toml")
        );
    }

    #[test]
    fn test_local_override_filename_rejects_non_standard_config_names() {
        assert_eq!(
            local_override_filename(Path::new("nested/custom.toml")),
            None
        );
        assert_eq!(
            local_override_filename(Path::new("nested/fnox.dev.toml")),
            None
        );
    }

    #[test]
    fn test_empty_profile_not_serialized() {
        use std::io::Read;

        let mut config = Config::new();
        // Add an empty profile (no providers, no secrets)
        config
            .profiles
            .insert("prod".to_string(), ProfileConfig::new());

        // Use save() which cleans up empty profiles
        let temp_file = std::env::temp_dir().join("fnox_test_empty_profile.toml");
        config.save(&temp_file).unwrap();

        let mut toml = String::new();
        std::fs::File::open(&temp_file)
            .unwrap()
            .read_to_string(&mut toml)
            .unwrap();
        std::fs::remove_file(&temp_file).ok();

        eprintln!("Generated TOML with empty profile:\n{}", toml);

        // Empty profiles should not appear in the output at all
        // Because save() cleans them up
        assert!(
            !toml.contains("[profiles"),
            "Empty profile should not be serialized"
        );
        assert!(
            !toml.contains("prod"),
            "Empty profile name should not appear"
        );
    }

    #[test]
    fn test_no_defaults_profile_only_secrets() {
        let mut config = Config::new();
        config
            .secrets
            .insert("DEFAULT_ONLY".to_string(), SecretConfig::new());

        let mut prod_profile = ProfileConfig::new();
        prod_profile
            .secrets
            .insert("PROD_ONLY".to_string(), SecretConfig::new());
        config.profiles.insert("prod".to_string(), prod_profile);

        let secrets = config
            .get_secrets_with_no_defaults(&["prod".to_string()], true)
            .unwrap();
        assert!(secrets.contains_key("PROD_ONLY"));
        assert!(!secrets.contains_key("DEFAULT_ONLY"));
    }

    #[test]
    fn test_no_defaults_profile_without_section_is_empty() {
        let mut config = Config::new();
        config
            .secrets
            .insert("DEFAULT_ONLY".to_string(), SecretConfig::new());

        let secrets = config
            .get_secrets_with_no_defaults(&["prod".to_string()], true)
            .unwrap();
        assert!(secrets.is_empty());
    }

    #[test]
    fn test_walk_up_uses_current_dir_when_it_has_config() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(sub.join("fnox.local.toml"), "").unwrap();
        assert_eq!(
            super::find_local_config_walk_up(&sub, &[], "default"),
            sub.join("fnox.local.toml")
        );
    }

    #[test]
    fn test_walk_up_finds_nearest_parent_config() {
        let dir = tempfile::tempdir().unwrap();
        let near = dir.path().join("a/b");
        std::fs::create_dir_all(&near).unwrap();
        let deep = near.join("c/d");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(near.join(".fnox.toml"), "").unwrap();
        assert_eq!(
            super::find_local_config_walk_up(&deep, &[], "default"),
            near.join(".fnox.toml")
        );
    }

    #[test]
    fn test_walk_up_finds_project_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::create_dir(dir.path().join(".config")).unwrap();
        std::fs::write(dir.path().join(".config/fnox.toml"), "").unwrap();
        assert_eq!(
            super::find_local_config_walk_up(&sub, &[], "default"),
            dir.path().join(".config/fnox.toml")
        );
    }

    #[test]
    fn test_walk_up_prefers_profile_file_in_parent() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(dir.path().join("fnox.staging.toml"), "").unwrap();
        assert_eq!(
            super::find_local_config_walk_up(&sub, &["staging".to_string()], "staging"),
            dir.path().join("fnox.staging.toml")
        );
    }

    #[test]
    fn test_walk_up_reaches_root_config_but_not_beyond() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        let sub = project.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(project.join("fnox.toml"), "root = true\n").unwrap();
        assert_eq!(
            super::find_local_config_walk_up(&sub, &[], "default"),
            project.join("fnox.toml")
        );
    }

    #[test]
    fn test_walk_up_skips_non_root_parent_with_only_hidden_local_file() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        let sub = project.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(project.join("fnox.local.toml"), "").unwrap();
        assert_eq!(
            super::find_local_config_walk_up(&sub, &["staging".to_string()], "staging"),
            dir.path().join("fnox.toml")
        );
    }

    #[test]
    fn test_walk_up_stops_at_root_parent_with_only_hidden_local_file() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        let sub = project.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(project.join("fnox.local.toml"), "root = true\n").unwrap();
        assert_eq!(
            super::find_local_config_walk_up(&sub, &["staging".to_string()], "staging"),
            project.join("fnox.toml")
        );
    }

    #[test]
    fn test_walk_up_treats_any_active_profile_file_as_current_dir_config() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(sub.join("fnox.dev.toml"), "").unwrap();
        let active = ["dev".to_string(), "staging".to_string()];
        assert_eq!(
            super::find_local_config_walk_up(&sub, &active, "staging"),
            sub.join("fnox.toml")
        );
    }

    #[test]
    fn test_walk_up_counts_write_profile_file_even_when_not_active() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(sub.join("fnox.prod.toml"), "").unwrap();
        assert_eq!(
            super::find_local_config_walk_up(&sub, &[], "prod"),
            sub.join("fnox.prod.toml")
        );
        let active = ["staging".to_string()];
        assert_eq!(
            super::find_local_config_walk_up(&sub, &active, "prod"),
            sub.join("fnox.prod.toml")
        );
    }

    #[test]
    fn test_walk_up_without_any_config_falls_back_to_current_dir() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(
            super::find_local_config_walk_up(&sub, &[], "default"),
            sub.join("fnox.toml")
        );
    }

    #[test]
    fn test_find_local_config_no_files() {
        let dir = tempfile::tempdir().unwrap();
        let result = super::find_local_config(dir.path(), &[]);
        assert_eq!(result, dir.path().join("fnox.toml"));
    }

    #[test]
    fn test_find_local_config_only_fnox_toml() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &[]);
        assert_eq!(result, dir.path().join("fnox.toml"));
    }

    #[test]
    fn test_find_local_config_only_local_toml() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fnox.local.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &[]);
        assert_eq!(result, dir.path().join("fnox.local.toml"));
    }

    #[test]
    fn test_find_local_config_both_exist() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(dir.path().join("fnox.local.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &[]);
        // Should pick fnox.toml (lowest priority)
        assert_eq!(result, dir.path().join("fnox.toml"));
    }

    #[test]
    fn test_find_local_config_only_dotfile() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(".fnox.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &[]);
        assert_eq!(result, dir.path().join(".fnox.toml"));
    }

    #[test]
    fn test_find_local_config_only_project_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".config")).unwrap();
        std::fs::write(dir.path().join(".config/fnox.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &[]);
        assert_eq!(result, dir.path().join(".config/fnox.toml"));
    }

    #[test]
    fn test_find_local_config_project_config_dir_profile() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(".config")).unwrap();
        std::fs::write(dir.path().join(".config/fnox.staging.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &["staging".to_string()]);
        assert_eq!(result, dir.path().join(".config/fnox.staging.toml"));
    }

    #[test]
    fn local_profile_imports_preserve_their_source_paths() {
        let dir = tempfile::tempdir().unwrap();
        let shared_dir = dir.path().join("shared");
        std::fs::create_dir(&shared_dir).unwrap();
        let imported = shared_dir.join("providers.toml");
        std::fs::write(&imported, "[providers.imported]\ntype = \"plain\"\n").unwrap();
        std::fs::write(
            dir.path().join("fnox.local.toml"),
            "root = true\nimport = [\"shared/providers.toml\"]\n",
        )
        .unwrap();

        let (config, _) =
            Config::load_recursive(dir.path(), false, &["staging".to_string()], true).unwrap();

        assert_eq!(
            config.profiles["staging"].provider_sources["imported"],
            imported
        );
    }

    #[test]
    fn a_lease_extends_the_winning_definition() {
        let config: Config = toml_edit::de::from_str(
            r#"
[leases.github]
type = "github-app"
app_id = "1"
installation_id = "2"
[leases.app]
type = "github-app"
extends = "github"
repositories = ["app"]
[profiles.staging.leases.github]
type = "github-app"
app_id = "9"
installation_id = "2"
"#,
        )
        .unwrap();
        let app_id = |profiles: &[String]| {
            let leases = config.get_leases(profiles).unwrap();
            serde_json::to_value(&leases["app"]).unwrap()["app_id"].clone()
        };
        assert_eq!(app_id(&[]), "1");
        assert_eq!(app_id(&["staging".to_string()]), "9");
    }

    #[test]
    fn lease_sources_follow_the_winning_definition() {
        let dir = tempfile::tempdir().unwrap();
        let lease = |app_id: u32| {
            format!(
                "[leases.gh]\ntype = \"github-app\"\napp_id = \"{app_id}\"\ninstallation_id = \"2\"\nenv_var = \"GH_TOKEN\"\n"
            )
        };
        let base = dir.path().join("fnox.toml");
        let staging = dir.path().join("fnox.staging.toml");
        std::fs::write(&base, format!("root = true\n{}", lease(1))).unwrap();
        std::fs::write(&staging, lease(2)).unwrap();

        let profiles = ["staging".to_string()];
        let (config, _) = Config::load_recursive(dir.path(), false, &profiles, true).unwrap();

        assert_eq!(config.get_lease_sources(&[]).unwrap()["gh"], base);
        assert_eq!(config.get_lease_sources(&profiles).unwrap()["gh"], staging);
    }

    #[test]
    fn imported_root_does_not_stop_parent_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let child = dir.path().join("child");
        std::fs::create_dir(&child).unwrap();
        std::fs::write(
            dir.path().join("fnox.toml"),
            "[providers.parent]\ntype = \"plain\"\n",
        )
        .unwrap();
        std::fs::write(
            child.join("shared.toml"),
            "root = true\n[providers.imported]\ntype = \"plain\"\n",
        )
        .unwrap();
        std::fs::write(child.join("fnox.toml"), "import = [\"shared.toml\"]\n").unwrap();

        let (config, _) = Config::load_recursive(&child, false, &[], true).unwrap();

        assert!(config.providers.contains_key("imported"));
        assert!(config.providers.contains_key("parent"));
    }

    #[test]
    fn test_find_local_config_profile() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fnox.staging.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &["staging".to_string()]);
        assert_eq!(result, dir.path().join("fnox.staging.toml"));
    }

    #[test]
    fn test_find_local_config_profile_with_base() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(dir.path().join("fnox.staging.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &["staging".to_string()]);
        // Profile-specific file is preferred when profile is active
        assert_eq!(result, dir.path().join("fnox.staging.toml"));
    }

    #[test]
    fn test_find_local_config_default_profile_with_base() {
        // Default profile should still pick fnox.toml (lowest priority)
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        std::fs::write(dir.path().join("fnox.local.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &["default".to_string()]);
        assert_eq!(result, dir.path().join("fnox.toml"));
    }

    #[test]
    fn test_find_local_config_profile_only_base_exists() {
        // Profile specified but only base config exists — fall back to it
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fnox.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &["staging".to_string()]);
        assert_eq!(result, dir.path().join("fnox.toml"));
    }

    #[test]
    fn test_find_local_config_profile_skips_local_file() {
        // When a profile is active and only fnox.local.toml exists,
        // should NOT write there — fall through to creating fnox.toml
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fnox.local.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &["staging".to_string()]);
        assert_eq!(result, dir.path().join("fnox.toml"));
    }

    #[test]
    fn test_find_local_config_no_profile_uses_local_file() {
        // Without a profile, fnox.local.toml is a valid write target
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fnox.local.toml"), "").unwrap();
        let result = super::find_local_config(dir.path(), &[]);
        assert_eq!(result, dir.path().join("fnox.local.toml"));
    }

    #[test]
    fn test_profile_stack_overlays_in_order() {
        let config: Config = toml_edit::de::from_str(
            r#"
[providers.base]
type = "plain"

[secrets.SHARED]
value = "base"

[profiles.aws]
default_provider = "aws_plain"

[profiles.aws.providers.aws_plain]
type = "plain"

[profiles.aws.secrets.AWS_ONLY]
value = "aws"

[profiles.aws.secrets.SHARED]
value = "aws"

[profiles.prod]
default_provider = "prod_plain"

[profiles.prod.providers.prod_plain]
type = "plain"

[profiles.prod.secrets.PROD_ONLY]
value = "prod"

[profiles.prod.secrets.SHARED]
value = "prod"
"#,
        )
        .unwrap();

        let profiles = vec!["aws".to_string(), "prod".to_string()];
        let providers = config.get_providers(&profiles).unwrap();
        assert!(providers.contains_key("base"));
        assert!(providers.contains_key("aws_plain"));
        assert!(providers.contains_key("prod_plain"));
        assert_eq!(
            config.get_default_provider(&profiles).unwrap(),
            Some("prod_plain".to_string())
        );

        let secrets = config.get_secrets(&profiles).unwrap();
        assert_eq!(
            secrets.get("SHARED").and_then(SecretConfig::value),
            Some("prod")
        );
        assert_eq!(
            secrets.get("AWS_ONLY").and_then(SecretConfig::value),
            Some("aws")
        );
        assert_eq!(
            secrets.get("PROD_ONLY").and_then(SecretConfig::value),
            Some("prod")
        );
    }

    #[test]
    fn test_profile_inheritance_expands_dependencies_before_profile() {
        let config: Config = toml_edit::de::from_str(
            r#"
[profiles.shared]

[profiles.database]
inherits = ["shared"]

[profiles.app]
inherits = ["shared", "database"]
"#,
        )
        .unwrap();

        assert_eq!(
            config.resolve_profiles(&["app".to_string()]).unwrap(),
            vec!["shared", "database", "app"]
        );
    }

    #[test]
    fn test_profile_inheritance_preserves_explicit_repetition() {
        let config: Config = toml_edit::de::from_str(
            r#"
[profiles.a]

[profiles.b]
inherits = ["a"]
"#,
        )
        .unwrap();

        assert_eq!(
            config
                .resolve_profiles(&["a".to_string(), "b".to_string(), "a".to_string()])
                .unwrap(),
            vec!["a", "b", "a"]
        );
    }

    #[test]
    fn test_profile_inheritance_detects_cycles() {
        let config: Config = toml_edit::de::from_str(
            r#"
[profiles.a]
inherits = ["b"]

[profiles.b]
inherits = ["c"]

[profiles.c]
inherits = ["a"]
"#,
        )
        .unwrap();

        let error = config.resolve_profiles(&["a".to_string()]).unwrap_err();
        assert!(matches!(
            error,
            FnoxError::ProfileInheritanceCycle { cycle } if cycle == "a -> b -> c -> a"
        ));
    }

    #[test]
    fn test_profile_inheritance_rejects_invalid_names() {
        let config: Config = toml_edit::de::from_str(
            r#"
[profiles.app]
inherits = ["x/../other"]
"#,
        )
        .unwrap();

        let error = config.resolve_profiles(&["app".to_string()]).unwrap_err();
        assert!(matches!(
            error,
            FnoxError::Config(message)
                if message == "Invalid inherited profile name: 'x/../other'"
        ));
    }

    #[test]
    fn test_effective_getters_reject_missing_inherited_profile() {
        let config: Config = toml_edit::de::from_str(
            r#"
[profiles.app]
inherits = ["missing"]
"#,
        )
        .unwrap();

        let error = config.get_secrets(&["app".to_string()]).unwrap_err();
        assert!(matches!(
            error,
            FnoxError::ProfileNotFound { profile, .. } if profile == "missing"
        ));
    }

    #[test]
    fn test_profile_file_content_is_scoped_to_named_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.app.toml");
        std::fs::write(
            &path,
            r#"
default_provider = "plain"

[providers.plain]
type = "plain"

[leases.command]
type = "command"
create_command = "echo token"

[secrets.KEY]
default = "app"
"#,
        )
        .unwrap();

        let config = Config::load(&path).unwrap();
        let profile = &config.profiles["app"];
        assert!(config.secrets.is_empty());
        assert!(config.providers.is_empty());
        assert!(config.leases.is_empty());
        assert_eq!(profile.default_provider(), Some("plain"));
        assert!(profile.providers.contains_key("plain"));
        assert!(profile.leases.contains_key("command"));
        assert_eq!(profile.secrets["KEY"].default.as_deref(), Some("app"));
        assert_eq!(profile.secret_sources["KEY"].as_path(), path.as_path());
        assert_eq!(profile.provider_sources["plain"].as_path(), path.as_path());
        assert_eq!(
            profile.default_provider_source.as_deref(),
            Some(path.as_path())
        );
    }

    #[test]
    fn test_default_profile_does_not_inherit_from_profile_table() {
        let config: Config = toml_edit::de::from_str(
            r#"
[profiles.default]
inherits = ["unexpected"]

[profiles.app]
inherits = ["default"]
"#,
        )
        .unwrap();

        assert_eq!(
            config.resolve_profiles(&["app".to_string()]).unwrap(),
            vec!["default", "app"]
        );
    }

    #[test]
    fn test_effective_config_getters_propagate_inheritance_cycles() {
        let config: Config = toml_edit::de::from_str(
            r#"
[profiles.a]
inherits = ["b"]

[profiles.b]
inherits = ["a"]
"#,
        )
        .unwrap();
        let profiles = ["a".to_string()];

        assert!(matches!(
            config.get_secret(&profiles, "KEY"),
            Err(FnoxError::ProfileInheritanceCycle { .. })
        ));
        assert!(matches!(
            config.get_providers(&profiles),
            Err(FnoxError::ProfileInheritanceCycle { .. })
        ));
        assert!(matches!(
            config.get_leases(&profiles),
            Err(FnoxError::ProfileInheritanceCycle { .. })
        ));
    }

    #[test]
    fn test_find_project_dir_uses_inherited_profile_files() {
        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join("nested");
        std::fs::create_dir(&nested).unwrap();
        std::fs::write(root.path().join("fnox.toml"), "").unwrap();
        std::fs::write(nested.join("fnox.shared.toml"), "").unwrap();

        assert_eq!(
            Config::find_project_dir(&nested, &["shared".to_string()]),
            Some(nested)
        );
    }

    #[test]
    fn test_profile_inheritance_validates_inherited_profiles() {
        let config: Config = toml_edit::de::from_str(
            r#"
[profiles.app]
inherits = ["missing"]
"#,
        )
        .unwrap();

        let error = config
            .validate_profiles(&["app".to_string()], None)
            .unwrap_err();
        assert!(matches!(
            error,
            FnoxError::ProfileNotFound { profile, .. } if profile == "missing"
        ));
    }

    #[test]
    fn test_profile_inherits_can_be_cleared_by_overlay() {
        let base: Config = toml_edit::de::from_str(
            r#"
[profiles.app]
inherits = ["shared"]
"#,
        )
        .unwrap();
        let overlay: Config = toml_edit::de::from_str(
            r#"
[profiles.app]
inherits = []
"#,
        )
        .unwrap();

        let merged = Config::merge_configs(base, overlay).unwrap();
        assert!(merged.profiles["app"].inherits().is_empty());
    }

    #[test]
    fn filter_secrets_none_allowlist_returns_all() {
        let cfg = McpConfig::default(); // secrets: None
        let mut m = IndexMap::new();
        m.insert("A".to_string(), SecretConfig::new());
        m.insert("B".to_string(), SecretConfig::new());
        let result = cfg.filter_secrets(m.clone());
        assert_eq!(
            result.keys().collect::<Vec<_>>(),
            m.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn filter_secrets_empty_allowlist_returns_empty() {
        let cfg = McpConfig {
            secrets: Some(vec![]),
            ..Default::default()
        };
        let mut m = IndexMap::new();
        m.insert("A".to_string(), SecretConfig::new());
        assert!(cfg.filter_secrets(m).is_empty());
    }

    #[test]
    fn filter_secrets_subset() {
        let cfg = McpConfig {
            secrets: Some(vec!["A".into()]),
            ..Default::default()
        };
        let mut m = IndexMap::new();
        m.insert("A".to_string(), SecretConfig::new());
        m.insert("B".to_string(), SecretConfig::new());
        let result = cfg.filter_secrets(m);
        assert!(result.contains_key("A"));
        assert!(!result.contains_key("B"));
    }

    #[test]
    fn filter_secrets_unknown_allowlist_entry_ignored() {
        let cfg = McpConfig {
            secrets: Some(vec!["A".into(), "NONEXISTENT".into()]),
            ..Default::default()
        };
        let mut m = IndexMap::new();
        m.insert("A".to_string(), SecretConfig::new());
        let result = cfg.filter_secrets(m);
        assert_eq!(result.len(), 1);
        assert!(result.contains_key("A"));
    }

    #[test]
    fn mcp_secrets_overlay_replaces_base_not_appends() {
        let base = Config {
            mcp: Some(McpConfig {
                secrets: Some(vec!["A".into()]),
                ..Default::default()
            }),
            ..Config::new()
        };
        let overlay = Config {
            mcp: Some(McpConfig {
                secrets: Some(vec!["B".into()]),
                ..Default::default()
            }),
            ..Config::new()
        };
        let merged = Config::merge_configs(base, overlay).unwrap();
        assert_eq!(
            merged.mcp.unwrap().secrets,
            Some(vec!["B".into()]),
            "overlay must replace, not append, the base allowlist"
        );
    }

    #[test]
    fn mcp_secrets_overlay_without_secrets_preserves_base() {
        let base = Config {
            mcp: Some(McpConfig {
                secrets: Some(vec!["A".into()]),
                ..Default::default()
            }),
            ..Config::new()
        };
        let overlay = Config {
            mcp: Some(McpConfig {
                ..Default::default()
            }),
            ..Config::new()
        };
        let merged = Config::merge_configs(base, overlay).unwrap();
        assert_eq!(merged.mcp.unwrap().secrets, Some(vec!["A".into()]));
    }

    fn proxy_rule(secret: &str, domain: &str) -> ProxyRule {
        ProxyRule {
            machines: Vec::new(),
            optional: false,
            dormant: false,
            secret: Some(secret.into()),
            lease: None,
            credential: None,
            domain: domain.into(),
            env: None,
            header: None,
            query: None,
            json_pointer: None,
            json_require: Default::default(),
            methods: Vec::new(),
            paths: Vec::new(),
            allow_encoded_slashes: false,
            graphql: None,
            placeholder: None,
        }
    }

    #[test]
    fn proxy_projects_add_to_the_settings_in_their_directory_only() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["app/sub", "application", "other"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        let text = format!(
            r#"
sandbox = true
sandbox_allow_write = ["shared"]
sandbox_readable = []

[projects.'{root}/app']
sandbox_allow_write = ["/run/service"]
sandbox_readable = ["/data"]
sandbox_allow_loopback_ports = [5432]

[projects.'{root}/app/sub']
sandbox_deny_read = ["private"]
"#,
            root = root.path().display()
        );
        let proxy: ProxyConfig = toml_edit::de::from_str(&text).unwrap();
        let of = |dir: &str| proxy.for_directory(&root.path().join(dir)).unwrap();
        let app = of("app");
        assert!(app.sandbox && app.projects.is_empty());
        assert_eq!(app.sandbox_allow_write, ["shared", "/run/service"]);
        assert_eq!(app.sandbox_readable.unwrap(), ["/data"]);
        assert_eq!(app.sandbox_allow_loopback_ports, [5432]);
        assert!(app.sandbox_deny_read.is_empty());
        let sub = of("app/sub");
        assert_eq!(sub.sandbox_allow_write, ["shared", "/run/service"]);
        assert_eq!(sub.sandbox_deny_read, ["private"]);
        for dir in ["application", "other"] {
            assert_eq!(of(dir).sandbox_allow_write, ["shared"], "{dir}");
        }
        let relative: ProxyConfig =
            toml_edit::de::from_str("[projects.app]\nsandbox_allow_write = ['x']").unwrap();
        assert!(relative.for_directory(root.path()).is_err());
    }

    #[test]
    fn proxy_projects_add_rules_in_their_directory_only() {
        let root = tempfile::tempdir().unwrap();
        for dir in ["app/sub", "other"] {
            fs::create_dir_all(root.path().join(dir)).unwrap();
        }
        let app = format!("{}/app", root.path().display());
        let text = format!(
            r#"
rules = [{{ secret = "SHARED", domain = "shared.example.com" }}]
[projects.'{app}/sub']
rules = [{{ secret = "SUB", domain = "sub.example.com" }}]
[projects.'{app}']
ignore_project_config = true
rules = [{{ secret = "APP", domain = "app.example.com" }}]
"#
        );
        let parsed: ProxyConfig = toml_edit::de::from_str(&text).unwrap();
        let of = |dir: &str| {
            let dir = root.path().join(dir);
            let mut proxy = parsed.clone();
            let origins = proxy.add_project_rules(&dir).unwrap();
            // Nothing is left to add a second time
            assert!(proxy.add_project_rules(&dir).unwrap().is_empty());
            let names: Vec<_> = proxy.rules.iter().map(|rule| rule.name().into()).collect();
            (names, origins, parsed.ignoring_project(&dir).unwrap())
        };
        let strings = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        assert_eq!(of("other"), (strings(&["SHARED"]), vec![], None));
        assert_eq!(
            of("app"),
            (
                strings(&["SHARED", "APP"]),
                vec![app.clone()],
                Some(app.clone())
            )
        );
        assert_eq!(
            of("app/sub"),
            (
                strings(&["SHARED", "SUB", "APP"]),
                vec![format!("{app}/sub"), app.clone()],
                Some(app)
            )
        );
    }

    #[test]
    fn proxy_overlay_replaces_base_rules_not_appends() {
        let base = Config {
            proxy: Some(ProxyConfig {
                rules: vec![proxy_rule("A", "a.example.com")],
                ..ProxyConfig::default()
            }),
            ..Config::new()
        };
        let overlay = Config {
            proxy: Some(ProxyConfig {
                rules: vec![proxy_rule("B", "b.example.com")],
                ..ProxyConfig::default()
            }),
            ..Config::new()
        };

        let rules = Config::merge_configs(base, overlay)
            .unwrap()
            .proxy
            .unwrap()
            .rules;

        assert_eq!(rules.len(), 1, "overlay must replace the base rules");
        assert_eq!(rules[0].secret.as_deref(), Some("B"));
    }

    #[test]
    fn proxy_overlay_without_proxy_preserves_base() {
        let base = Config {
            proxy: Some(ProxyConfig {
                rules: vec![proxy_rule("A", "a.example.com")],
                ..ProxyConfig::default()
            }),
            ..Config::new()
        };

        let rules = Config::merge_configs(base, Config::new())
            .unwrap()
            .proxy
            .unwrap()
            .rules;

        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].secret.as_deref(), Some("A"));
    }

    #[test]
    fn test_for_raw_resolve_strips_post_processing_fields() {
        let mut secret = SecretConfig::new();
        secret.set_provider(Some("plain".to_string()));
        secret.set_value(Some(r#"{"user":"admin"}"#.to_string()));
        secret.default = Some("fallback".to_string());
        secret.json_path = Some("user".to_string());
        secret.line = Some(2);
        secret.sync = Some(SyncConfig {
            provider: "age".to_string(),
            value: "encrypted-blob".to_string(),
            local_source: false,
        });

        let raw = secret.for_raw_resolve();

        assert!(raw.default.is_none());
        assert!(raw.json_path.is_none());
        assert!(raw.line.is_none());
        assert!(raw.sync.is_none());
    }

    #[test]
    fn test_secret_config_line_roundtrip() {
        let toml_input = r#"
[secrets]
USERNAME = { provider = "pass", value = "master", line = 2 }
"#;
        let parsed: Config = toml_edit::de::from_str(toml_input).unwrap();
        let secret = parsed.secrets.get("USERNAME").unwrap();
        assert_eq!(secret.line, Some(2));

        let inline = secret.to_inline_table();
        let rendered = inline.to_string();
        assert!(
            rendered.contains("line = 2"),
            "expected serialized output to contain `line = 2`, got: {rendered}"
        );
    }

    #[test]
    fn test_env_mode_parsing() {
        let toml_input = r#"
[secrets]
SHELL_DEFAULT = { provider = "plain", value = "a" }
SHELL_EXPLICIT = { provider = "plain", value = "b", env = true }
EXEC_ONLY = { provider = "plain", value = "c", env = "exec" }
HIDDEN = { provider = "plain", value = "d", env = false }
"#;
        let parsed: Config = toml_edit::de::from_str(toml_input).unwrap();
        assert_eq!(parsed.secrets["SHELL_DEFAULT"].env, None);
        assert_eq!(parsed.secrets["SHELL_EXPLICIT"].env, Some(EnvMode::Shell));
        assert_eq!(parsed.secrets["EXEC_ONLY"].env, Some(EnvMode::Exec));
        assert_eq!(parsed.secrets["HIDDEN"].env, Some(EnvMode::Never));

        assert!(parsed.secrets["SHELL_DEFAULT"].env_mode().in_shell());
        assert!(parsed.secrets["EXEC_ONLY"].env_mode().in_exec());
        assert!(!parsed.secrets["EXEC_ONLY"].env_mode().in_shell());
        assert!(!parsed.secrets["HIDDEN"].env_mode().in_exec());
    }

    #[test]
    fn test_env_mode_rejects_unknown_string() {
        let toml_input = r#"
[secrets]
BAD = { provider = "plain", value = "a", env = "sometimes" }
"#;
        assert!(toml_edit::de::from_str::<Config>(toml_input).is_err());
    }

    #[test]
    fn test_env_mode_top_level_default_inheritance() {
        let toml_input = r#"
env = "exec"

[secrets]
INHERITED = { provider = "plain", value = "a" }
OPTED_IN = { provider = "plain", value = "b", env = true }
HIDDEN = { provider = "plain", value = "c", env = false }

[profiles.dev.secrets]
DEV_INHERITED = { provider = "plain", value = "d" }
"#;
        let parsed: Config = toml_edit::de::from_str(toml_input).unwrap();
        assert_eq!(parsed.env, Some(EnvMode::Exec));

        let secrets = parsed.get_secrets(&["default".to_string()]).unwrap();
        assert_eq!(secrets["INHERITED"].env_mode(), EnvMode::Exec);
        assert_eq!(secrets["OPTED_IN"].env_mode(), EnvMode::Shell);
        assert_eq!(secrets["HIDDEN"].env_mode(), EnvMode::Never);

        let dev_secrets = parsed
            .get_secrets_with_no_defaults(&["dev".to_string()], false)
            .unwrap();
        assert_eq!(dev_secrets["DEV_INHERITED"].env_mode(), EnvMode::Exec);
        assert_eq!(dev_secrets["INHERITED"].env_mode(), EnvMode::Exec);
    }

    #[test]
    fn test_get_effective_secret_matches_get_secrets() {
        let toml_input = r#"
env = "exec"

[secrets]
INHERITED = { provider = "plain", value = "a" }
HIDDEN = { provider = "plain", value = "c", env = false }
"#;
        let parsed: Config = toml_edit::de::from_str(toml_input).unwrap();
        let profiles = ["default".to_string()];
        let all = parsed.get_secrets(&profiles).unwrap();
        for key in ["INHERITED", "HIDDEN"] {
            let single = parsed.get_effective_secret(&profiles, key).unwrap();
            let single = single.unwrap();
            assert_eq!(
                serde_json::to_string(&single).unwrap(),
                serde_json::to_string(&all[key]).unwrap(),
                "{key}"
            );
        }
    }

    #[test]
    fn test_project_env_default_only_restricts_global_secrets() {
        use EnvMode::{Exec, Never, Shell};
        let profiles = ["dev".to_string()];
        for (global_env, project_env, expected) in [
            ("env = \"exec\"", "env = true", Exec),
            ("env = \"exec\"", "", Exec),
            ("env = \"exec\"", "env = false", Never),
            ("env = false", "env = \"exec\"", Never),
            ("env = true", "env = \"exec\"", Exec),
            ("", "env = \"exec\"", Exec),
            ("", "", Shell),
        ] {
            let mut global: Config = toml_edit::de::from_str(&format!(
                "{global_env}\n[secrets]\nG = {{ default = \"g\" }}\n\
                 OPEN = {{ default = \"o\", env = true }}\n\
                 REDECLARED = {{ default = \"r\" }}\n\
                 [profiles.dev.secrets]\nGP = {{ default = \"gp\" }}"
            ))
            .unwrap();
            global.limit_env_to_default();
            let project: Config = toml_edit::de::from_str(&format!(
                "{project_env}\n[secrets]\nP = {{ default = \"p\" }}\n\
                 REDECLARED = {{ default = \"r2\" }}"
            ))
            .unwrap();
            let merged = Config::merge_configs(global, project).unwrap();
            let secrets = merged
                .get_secrets_with_no_defaults(&profiles, false)
                .unwrap();
            let case = format!("global `{global_env}`, project `{project_env}`");
            assert_eq!(secrets["G"].env_mode(), expected, "{case}");
            assert_eq!(secrets["GP"].env_mode(), expected, "{case}");
            assert_eq!(secrets["OPEN"].env_mode(), Shell, "{case}");
            for key in ["P", "REDECLARED"] {
                assert_eq!(
                    secrets[key].env_mode(),
                    merged.env.unwrap_or_default(),
                    "{case}: {key}"
                );
            }
        }
    }

    #[test]
    fn test_copies_of_global_secrets_keep_the_global_env_limit() {
        use EnvMode::{Exec, Never, Shell};
        for (project_env, copy, expected) in [
            // A sync cache, a metadata-only override, and one with its own `env`
            (
                "true",
                r#"provider = "op", value = "ref", sync = { provider = "age", value = "x" }"#,
                Exec,
            ),
            (
                "false",
                r#"provider = "op", value = "ref", sync = { provider = "age", value = "x" }"#,
                Never,
            ),
            (
                "true",
                r#"provider = "op", value = "ref", description = "d""#,
                Exec,
            ),
            (
                "true",
                r#"provider = "op", value = "ref", env = true"#,
                Shell,
            ),
            // The project's own secret of that name
            ("true", r#"value = "ref""#, Shell),
            ("true", r#"provider = "op", value = "other""#, Shell),
            ("true", r#"provider = "age", value = "ref""#, Shell),
        ] {
            for table in ["secrets", "profiles.dev.secrets"] {
                let mut global: Config = toml_edit::de::from_str(
                    "env = \"exec\"\n[secrets]\nG = { provider = \"op\", value = \"ref\" }",
                )
                .unwrap();
                global.limit_env_to_default();
                let project: Config = toml_edit::de::from_str(&format!(
                    "env = {project_env}\n[{table}]\nG = {{ {copy} }}"
                ))
                .unwrap();
                let merged = Config::merge_configs(global, project).unwrap();
                let profiles = ["dev".to_string()];
                let secrets = merged
                    .get_secrets_with_no_defaults(&profiles, false)
                    .unwrap();
                // The daemon looks up one secret and stores under all of them
                let single = merged.get_effective_secret(&profiles, "G").unwrap();
                assert_eq!(single.unwrap().env_mode(), expected, "[{table}] {copy}");
                assert_eq!(
                    secrets["G"].env_mode(),
                    expected,
                    "project `{project_env}`, [{table}] {copy}"
                );
            }
        }
    }

    #[test]
    fn test_env_mode_serialization_roundtrip() {
        let mut secret = SecretConfig::new();
        secret.set_provider(Some("plain".to_string()));
        secret.set_value(Some("v".to_string()));

        secret.env = Some(EnvMode::Exec);
        assert!(
            secret
                .to_inline_table()
                .to_string()
                .contains("env = \"exec\"")
        );

        secret.env = Some(EnvMode::Never);
        assert!(secret.to_inline_table().to_string().contains("env = false"));

        secret.env = Some(EnvMode::Shell);
        assert!(secret.to_inline_table().to_string().contains("env = true"));

        secret.env = None;
        assert!(!secret.to_inline_table().to_string().contains("env"));
    }

    #[test]
    fn test_for_raw_resolve_preserves_non_post_processing_fields() {
        let mut secret = SecretConfig::new();
        secret.set_provider(Some("plain".to_string()));
        secret.set_value(Some("my-secret".to_string()));
        secret.description = Some("A test secret".to_string());
        secret.if_missing = Some(IfMissing::Warn);
        secret.env = Some(EnvMode::Never);
        secret.as_file = true;
        secret.source_path = Some(PathBuf::from("/tmp/fnox.toml"));
        secret.source_is_profile = true;
        secret.default = Some("default-val".to_string());
        secret.json_path = Some("key".to_string());
        secret.sync = Some(SyncConfig {
            provider: "age".to_string(),
            value: "blob".to_string(),
            local_source: false,
        });

        let raw = secret.for_raw_resolve();

        assert_eq!(raw.provider(), Some("plain"));
        assert_eq!(raw.value(), Some("my-secret"));
        assert_eq!(raw.description.as_deref(), Some("A test secret"));
        assert_eq!(raw.if_missing, Some(IfMissing::Warn));
        assert_eq!(raw.env, Some(EnvMode::Never));
        assert!(raw.as_file);
        assert_eq!(
            raw.source_path.as_deref(),
            Some(Path::new("/tmp/fnox.toml"))
        );
        assert!(raw.source_is_profile);
    }

    #[test]
    fn test_secrets_are_sensitive_unless_marked_false() {
        let mut secret = SecretConfig::new();
        assert!(secret.is_sensitive());
        secret.sensitive = Some(true);
        assert!(secret.is_sensitive());
        secret.sensitive = Some(false);
        assert!(!secret.is_sensitive());
    }

    #[test]
    fn test_sensitive_false_round_trips_through_toml() {
        let config: Config = toml_edit::de::from_str(
            "[secrets]\nLOG_LEVEL = { default = \"INFO\", sensitive = false }\nTOKEN = { default = \"x\" }\n",
        )
        .unwrap();
        assert_eq!(config.secrets["LOG_LEVEL"].sensitive, Some(false));
        assert_eq!(config.secrets["TOKEN"].sensitive, None);
        assert!(
            config.secrets["LOG_LEVEL"]
                .to_inline_table()
                .to_string()
                .contains("sensitive = false")
        );
    }

    #[test]
    fn test_for_raw_resolve_with_no_post_processing_fields() {
        let mut secret = SecretConfig::new();
        secret.set_provider(Some("plain".to_string()));
        secret.set_value(Some("simple-value".to_string()));

        let raw = secret.for_raw_resolve();

        assert_eq!(raw.provider(), Some("plain"));
        assert_eq!(raw.value(), Some("simple-value"));
        assert!(raw.default.is_none());
        assert!(raw.json_path.is_none());
        assert!(raw.sync.is_none());
    }

    #[test]
    fn test_proxy_config_parsing() {
        let config: Config = toml_edit::de::from_str(
            r#"
[proxy]
egress = "strict"

[[proxy.rules]]
secret = "GITHUB_TOKEN"
domain = "api.github.com"
header = "authorization"
methods = ["GET", "POST"]
paths = ["/repos/example/**"]
placeholder = "ghp_placeholder"
"#,
        )
        .unwrap();

        let proxy = config.proxy.unwrap();
        assert_eq!(proxy.egress, ProxyEgress::Strict);
        assert!(proxy.audit);
        assert_eq!(proxy.rules.len(), 1);
        assert_eq!(proxy.rules[0].secret.as_deref(), Some("GITHUB_TOKEN"));
        assert_eq!(proxy.rules[0].domain, "api.github.com");
        assert_eq!(proxy.rules[0].methods, ["GET", "POST"]);
    }

    #[test]
    fn test_read_only_survives_merging_an_already_merged_layer() {
        let parse = |toml: &str| -> Config { toml_edit::de::from_str(toml).unwrap() };
        let parent = parse("[secrets]\nTOKEN = { default = \"parent\" }");
        let project = parse("[secrets]\nTOKEN = { default = \"project\", read_only = true }");
        let local = parse("[secrets]\nTOKEN = { default = \"local\" }");

        let directory = Config::merge_configs(project, local).unwrap();
        let merged = Config::merge_configs(parent, directory).unwrap();

        assert!(merged.secrets["TOKEN"].is_read_only());
    }

    #[test]
    fn test_read_only_cannot_be_lifted_by_an_override() {
        let base: Config = toml_edit::de::from_str(
            r#"
[secrets]
MANAGED = { default = "a", read_only = true }
OWN = { default = "a" }

[profiles.prod.secrets]
OWN = { default = "b", read_only = true }

[profiles.dev.secrets]
MANAGED = { default = "c", read_only = false }
OWN = { default = "c" }
"#,
        )
        .unwrap();
        let overlay: Config = toml_edit::de::from_str(
            r#"
[secrets]
MANAGED = { default = "local", read_only = false }
"#,
        )
        .unwrap();
        let merged = Config::merge_configs(base, overlay).unwrap();

        // The override replaces the entry, keeps the protection, and does not
        // copy the setting into the entry it would be saved as
        let secret = &merged.secrets["MANAGED"];
        assert_eq!(secret.default.as_deref(), Some("local"));
        assert!(secret.is_read_only());
        assert_eq!(secret.read_only, Some(false));

        // A profile's setting applies to that profile alone
        for (profile, key, expected) in [
            ("default", "MANAGED", true),
            ("dev", "MANAGED", true),
            ("default", "OWN", false),
            ("dev", "OWN", false),
            ("prod", "OWN", true),
        ] {
            let profiles = [profile.to_string()];
            let effective = merged
                .get_secrets_with_no_defaults(&profiles, false)
                .unwrap();
            assert_eq!(effective[key].is_read_only(), expected, "{profile} {key}");
            assert_eq!(
                merged
                    .is_secret_read_only_with_no_defaults(&profiles, key, false)
                    .unwrap(),
                expected,
                "{profile} {key}"
            );
        }
        // Without the defaults there is nothing to inherit from
        assert!(
            !merged
                .is_secret_read_only_with_no_defaults(&["dev".to_string()], "MANAGED", true)
                .unwrap()
        );
    }
}
