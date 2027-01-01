use indexmap::IndexMap;
use jdx_err::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::SystemTime;

/// Session state that persists between hook-env invocations
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HookEnvSession {
    /// Current working directory when session was created
    #[serde(default)]
    pub dir: Option<PathBuf>,
    /// Path to fnox.toml file that was loaded (if any)
    #[serde(default)]
    pub config_path: Option<PathBuf>,
    /// Last modification time of fnox.toml (milliseconds since epoch)
    #[serde(default)]
    pub config_mtime: Option<u128>,
    /// BLAKE3 hashes of secret values (for change detection)
    /// Keys of this map are the secret names (used for deactivation)
    /// Hashed with the session's hash_key to prevent offline dictionary attacks
    /// Uses IndexMap to preserve insertion order
    #[serde(default)]
    pub secret_hashes: IndexMap<String, String>,
    /// Random key used for BLAKE3 keyed hashing (unique per session)
    /// This prevents correlation of hashes across different sessions
    #[serde(default)]
    pub hash_key: [u8; 32],
    /// Hash of FNOX_* environment variables for change detection
    #[serde(default)]
    pub env_var_hash: String,
    /// Hash of all config files in the hierarchy for change detection
    #[serde(default)]
    pub config_files_hash: String,
    /// Paths to temporary files for file-based secrets (key -> file_path)
    #[serde(default)]
    pub temp_files: HashMap<String, String>,
    /// Temp directory used to create file-based secrets
    #[serde(default)]
    pub hook_temp_dir: Option<PathBuf>,
    /// Retry incomplete loads even when config and environment are unchanged.
    #[serde(default)]
    pub needs_retry: bool,
    /// Whether the directory alone can change what is loaded, because the
    /// global config ignores the config of some projects.
    #[serde(default)]
    pub depends_on_dir: bool,
    /// Whether the project's config was ignored, so that no value is from it.
    #[serde(default)]
    pub ignored_project: bool,
    /// Loaded secrets whose value the user's environment already had, such as
    /// those without a value in the config.
    #[serde(default)]
    pub from_user: Vec<String>,
}

/// Global previous session state, loaded from __FNOX_SESSION env var
pub static PREV_SESSION: LazyLock<HookEnvSession> = LazyLock::new(|| {
    if let Ok(encoded) = std::env::var("__FNOX_SESSION")
        && let Ok(session) = decode_session(&encoded)
    {
        return session;
    }
    HookEnvSession::default()
});

impl HookEnvSession {
    /// Create a new session from current state
    pub fn new(
        dir: Option<PathBuf>,
        config_path: Option<PathBuf>,
        loaded_secrets: HashMap<String, String>,
        temp_files: HashMap<String, String>,
    ) -> Result<Self> {
        let config_mtime = if let Some(ref path) = config_path {
            std::fs::metadata(path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_millis())
        } else {
            None
        };

        let env_var_hash = hash_fnox_env_vars();

        // Calculate hash of all config files in the hierarchy
        let config_files_hash = if let Some(ref d) = dir {
            let configs = collect_config_files(d);
            hash_config_files(&configs)
        } else {
            String::new()
        };

        // Generate a random key for this session's hashes
        use blake3::Hasher;
        let hash_key = *Hasher::new()
            .update(b"fnox-session-")
            .update(
                &std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos()
                    .to_le_bytes(),
            )
            .update(&std::process::id().to_le_bytes())
            .finalize()
            .as_bytes();

        // Compute hashes (not storing plaintext values)
        // Use IndexMap to preserve insertion order
        let secret_hashes: IndexMap<String, String> = loaded_secrets
            .iter()
            .map(|(k, v)| (k.clone(), hash_secret_with_key(&hash_key, k, v)))
            .collect();
        let hook_temp_dir = temp_files
            .values()
            .find_map(|path| Path::new(path).parent().map(Path::to_path_buf));

        Ok(Self {
            dir,
            config_path,
            config_mtime,
            secret_hashes,
            hash_key,
            env_var_hash,
            config_files_hash,
            temp_files,
            hook_temp_dir,
            needs_retry: false,
            depends_on_dir: false,
            ignored_project: false,
            from_user: Vec::new(),
        })
    }

    /// The variables that fnox put into the shell or changed there, without
    /// those that the user had set to the same value
    pub fn set_by_fnox(&self) -> impl Iterator<Item = &String> {
        self.secret_hashes
            .keys()
            .filter(|name| !self.from_user.contains(name))
    }

    /// Serialize session to base64-encoded msgpack
    pub fn encode(&self) -> Result<String> {
        let bytes = rmp_serde::to_vec(self)?;
        let compressed = miniz_oxide::deflate::compress_to_vec(&bytes, 6);
        Ok(data_encoding::BASE64.encode(&compressed))
    }
}

/// Decode session from base64-encoded msgpack
fn decode_session(encoded: &str) -> Result<HookEnvSession> {
    let compressed = data_encoding::BASE64.decode(encoded.as_bytes())?;
    let bytes = miniz_oxide::inflate::decompress_to_vec(&compressed)
        .map_err(|e| jdx_err::err!("failed to decompress session: {:?}", e))?;
    let session = rmp_serde::from_slice(&bytes)?;
    Ok(session)
}

/// Compute a BLAKE3 keyed hash of a secret value using a session-specific key
/// We use the secret key name as part of the hash to ensure different secrets
/// with the same value have different hashes (domain separation)
fn hash_secret_with_key(hash_key: &[u8; 32], key: &str, value: &str) -> String {
    let mut hasher = blake3::Hasher::new_keyed(hash_key);
    hasher.update(key.as_bytes());
    hasher.update(b"\x00"); // separator
    hasher.update(value.as_bytes());
    hasher.finalize().to_hex().to_string()
}

/// Public API for computing hashes with a given session's key
pub fn hash_secret_value_with_session(session: &HookEnvSession, key: &str, value: &str) -> String {
    hash_secret_with_key(&session.hash_key, key, value)
}

/// Whether `fnox hook-env` can finish before the CLI starts up.
///
/// The shell hooks run `fnox hook-env -s <shell>` before every prompt, and
/// nearly every time nothing has changed. Starting the async runtime (a worker
/// thread per core), parsing the command line and setting up logging cost more
/// than [`should_exit_early`] itself, so `main` asks this first. It only answers
/// for the command line the hooks run, with a supported shell, and leaves debug
/// output (`FNOX_SHELL_OUTPUT=debug`, `RUST_LOG`) to the normal path, which
/// reports why it exited.
pub fn can_exit_before_startup(args: &[std::ffi::OsString]) -> bool {
    let shell_output = crate::env::var("FNOX_SHELL_OUTPUT").ok();
    let rust_log = crate::env::var_os("RUST_LOG").is_some();
    startup_exit_allowed(args, shell_output.as_deref(), rust_log) && should_exit_early()
}

/// The part of [`can_exit_before_startup`] decided by the command line and the
/// output settings alone, before looking at the session.
fn startup_exit_allowed(
    args: &[std::ffi::OsString],
    shell_output: Option<&str>,
    rust_log: bool,
) -> bool {
    let shell = match args {
        [command, flag, shell] if command == "hook-env" && (flag == "-s" || flag == "--shell") => {
            shell
        }
        _ => return false,
    };
    if shell
        .to_str()
        .is_none_or(|shell| crate::shell::get_shell(Some(shell)).is_err())
    {
        return false;
    }
    let debug_output = shell_output
        .is_some_and(|mode| matches!(mode.to_lowercase().as_str(), "debug" | "verbose"));
    !debug_output && !rust_log
}

/// Check if we should exit early (optimization)
/// Returns true if nothing changed and we can skip work
pub fn should_exit_early() -> bool {
    if PREV_SESSION.needs_retry {
        tracing::debug!("previous secret load was incomplete, must run hook-env");
        return false;
    }

    // The same config files can count in one directory and not in the next
    if PREV_SESSION.depends_on_dir && std::env::current_dir().ok() != PREV_SESSION.dir {
        tracing::debug!("directory changed, must run hook-env");
        return false;
    }

    // Check if fnox.toml was modified
    if has_config_been_modified() {
        tracing::debug!("fnox.toml modified, must run hook-env");
        return false;
    }

    // Check if FNOX_* env vars changed
    if has_fnox_env_vars_changed() {
        tracing::debug!("FNOX_* env vars changed, must run hook-env");
        return false;
    }

    tracing::debug!("no changes detected, exiting early");
    true
}

/// Check if any config files in the hierarchy have been modified since last run
/// This checks all fnox.toml and fnox.local.toml files from current directory up to root
fn has_config_been_modified() -> bool {
    let current_dir = match std::env::current_dir() {
        Ok(dir) => dir,
        Err(_) => return true, // If we can't get current dir, force reload
    };

    // Build a hash of all current config files and their mtimes
    let current_configs = collect_config_files(&current_dir);
    let current_hash = hash_config_files(&current_configs);

    // Compare with the stored hash from the previous session
    if PREV_SESSION.config_files_hash.is_empty() {
        // Old session without config_files_hash - use conservative fallback
        // Without the hash, we can't reliably detect changes, so we must be conservative:
        // - Reload if there was a previous config (might have changed or been deleted)
        // - Reload if there's a current config (might be new or changed)
        // - Only skip if neither previous nor current config exists
        let had_config = PREV_SESSION.config_path.is_some();
        let has_config = !current_configs.is_empty();
        return had_config || has_config;
    }

    // Compare the current hash with the stored hash
    current_hash != PREV_SESSION.config_files_hash
}

/// Collect all config files (including dotfile variants) from dir up to root,
/// plus the global config, for change detection.
fn collect_config_files(start_dir: &Path) -> Vec<(PathBuf, u128)> {
    use crate::config::Config;

    let mut configs = Vec::new();
    let mut visited = std::collections::HashSet::new();
    let mut current = start_dir.to_path_buf();

    // Get profile name using Settings system which respects: CLI flag > Env var > Default
    let profile_name = crate::config::Config::get_profiles(&[]);
    let filenames = crate::config::all_config_filenames(&profile_name);

    loop {
        // Check all config filenames (fnox.toml, .fnox.toml, fnox.$PROFILE.toml, etc.)
        for filename in &filenames {
            let config_path = current.join(filename);
            push_config_with_dependencies(&mut configs, &config_path, &mut visited, true);
        }

        // Move to parent directory
        if !current.pop() {
            break;
        }
    }

    // Also check global config for change detection
    let global = Config::global_config_path();
    push_config_with_dependencies(&mut configs, &global, &mut visited, true);

    configs
}

/// Record a config file's mtime, with those of the `source` files of its secrets
/// and of the configs it imports, so that changing any of them is noticed
fn push_config_with_dependencies(
    configs: &mut Vec<(PathBuf, u128)>,
    config_path: &Path,
    visited: &mut std::collections::HashSet<(PathBuf, PathBuf, bool)>,
    follow_imports: bool,
) {
    let mtime = |path: &Path| {
        std::fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|m| m.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map(|d| d.as_millis())
    };
    let Some(config_mtime) = mtime(config_path) else {
        return;
    };
    // Canonical keys make `./` and `..` spellings of one file, and import
    // cycles, stop the walk
    // The parent directory is part of the key because `source` paths resolve
    // against the directory the config was reached through, which differs
    // between symlinks to one file.
    let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let parent = config_path.parent().map(canonical).unwrap_or_default();
    if !visited.insert((canonical(config_path), parent, follow_imports)) {
        return;
    }
    let (sources, imports) = config_dependencies(config_path);
    for source in sources {
        if let Some(m) = mtime(&source) {
            configs.push((source, m));
        }
    }
    configs.push((config_path.to_path_buf(), config_mtime));
    // Loading applies only the direct imports of a config it discovers, never
    // the imports of an imported file. The flag is part of the visited key so
    // a file reached first as an import still has its own imports followed
    // when it is discovered.
    if follow_imports {
        for import in imports {
            push_config_with_dependencies(configs, &import, visited, false);
        }
    }
}

/// The `source` files that the secrets of a config keep their ciphertext in, and
/// the configs it imports, so that changing one without touching the config is
/// noticed
fn config_dependencies(config_path: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let Ok(text) = std::fs::read_to_string(config_path) else {
        return (Vec::new(), Vec::new());
    };
    if !text.contains("source") && !text.contains("import") {
        return (Vec::new(), Vec::new());
    }
    let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
        return (Vec::new(), Vec::new());
    };
    let dir = config_path.parent().unwrap_or(Path::new(""));
    let imports = doc
        .get("import")
        .and_then(|i| i.as_array())
        .into_iter()
        .flatten()
        .filter_map(|i| i.as_str())
        .map(|i| crate::config_path::resolve_relative_to_dir(i, Some(dir)))
        .collect();
    let mut tables = Vec::new();
    if let Some(table) = doc.get("secrets").and_then(|s| s.as_table_like()) {
        tables.push(table);
    }
    if let Some(profiles) = doc.get("profiles").and_then(|p| p.as_table_like()) {
        for (_, profile) in profiles.iter() {
            if let Some(table) = profile.get("secrets").and_then(|s| s.as_table_like()) {
                tables.push(table);
            }
        }
    }
    let sources = tables
        .into_iter()
        .flat_map(|table| table.iter())
        .filter_map(|(_, secret)| secret.get("source")?.as_str())
        .map(|source| dir.join(source))
        .collect();
    (sources, imports)
}

/// Create a hash of config files and their modification times
fn hash_config_files(configs: &[(PathBuf, u128)]) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};

    let mut hasher = DefaultHasher::new();
    for (path, mtime) in configs {
        path.hash(&mut hasher);
        mtime.hash(&mut hasher);
    }
    format!("{:x}", hasher.finish())
}

/// Check if FNOX_* environment variables have changed
fn has_fnox_env_vars_changed() -> bool {
    let current_hash = hash_fnox_env_vars();
    current_hash != PREV_SESSION.env_var_hash
}

/// Calculate hash of all FNOX_* environment variables
fn hash_fnox_env_vars() -> String {
    use std::collections::BTreeMap;
    use std::hash::{Hash, Hasher};

    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    for (key, value) in crate::env::utf8_vars() {
        if key.starts_with("FNOX_") {
            vars.insert(key, value);
        }
    }

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    vars.hash(&mut hasher);
    format!("{:x}", hasher.finish())
}

/// Find fnox.toml, fnox.$FNOX_PROFILE.toml, or fnox.local.toml, searching
/// from the current directory up through parent directories, then falling
/// back to the global config path if no local config is found.
pub fn find_config() -> Option<PathBuf> {
    use crate::config::{Config, all_config_filenames};

    let profile = crate::config::Config::get_profiles(&[]);
    let filenames = all_config_filenames(&profile);

    let mut current = std::env::current_dir().ok()?;

    loop {
        // Check all config files (returns first match)
        for filename in &filenames {
            let path = current.join(filename);
            if path.exists() {
                return Some(path);
            }
        }

        if !current.pop() {
            break;
        }
    }

    // Check global config as fallback
    let global = Config::global_config_path();
    if global.is_file() {
        return Some(global);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::startup_exit_allowed;
    use std::ffi::OsString;

    fn args(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    #[test]
    fn startup_exit_answers_the_shell_hook_command_lines() {
        for shell in ["bash", "zsh", "fish", "nu", "pwsh"] {
            assert!(startup_exit_allowed(
                &args(&["hook-env", "-s", shell]),
                None,
                false
            ));
            assert!(startup_exit_allowed(
                &args(&["hook-env", "--shell", shell]),
                Some("normal"),
                false
            ));
        }
        assert!(startup_exit_allowed(
            &args(&["hook-env", "-s", "bash"]),
            Some("none"),
            false
        ));
    }

    #[test]
    fn startup_exit_leaves_other_command_lines_to_the_cli() {
        assert!(!startup_exit_allowed(&args(&[]), None, false));
        assert!(!startup_exit_allowed(&args(&["hook-env"]), None, false));
        assert!(!startup_exit_allowed(
            &args(&["get", "-s", "bash"]),
            None,
            false
        ));
        assert!(!startup_exit_allowed(
            &args(&["hook-env", "-s", "bash", "--verbose"]),
            None,
            false
        ));
        assert!(!startup_exit_allowed(
            &args(&["hook-env", "--shell=bash"]),
            None,
            false
        ));
        // An unsupported shell reports its error through the normal path.
        assert!(!startup_exit_allowed(
            &args(&["hook-env", "-s", "tcsh"]),
            None,
            false
        ));
    }

    #[test]
    fn startup_exit_leaves_debug_output_to_the_cli() {
        let hook = args(&["hook-env", "-s", "bash"]);
        assert!(!startup_exit_allowed(&hook, Some("debug"), false));
        assert!(!startup_exit_allowed(&hook, Some("VERBOSE"), false));
        assert!(!startup_exit_allowed(&hook, None, true));
    }
}
