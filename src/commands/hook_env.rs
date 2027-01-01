use crate::commands::Cli;
use crate::config::Config;
use crate::daemon::ResolveContext;
use crate::hook_env::{self, HookEnvSession, PREV_SESSION};
use crate::settings::Settings;
use crate::shell;
use crate::temp_file_secrets::create_persistent_secret_file;
use jdx_err::Result;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Output mode for shell integration
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    None,
    Normal,
    Debug,
}

impl OutputMode {
    fn from_string(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "none" | "off" | "false" | "0" => Self::None,
            "debug" | "verbose" => Self::Debug,
            _ => Self::Normal, // default to normal
        }
    }

    fn should_show_summary(self) -> bool {
        matches!(self, Self::Normal | Self::Debug)
    }

    fn should_show_debug(self) -> bool {
        matches!(self, Self::Debug)
    }
}

#[derive(Debug, usage_rs::Args)]
#[usage(about = "Internal command used by shell hooks to load secrets")]
pub struct HookEnvCommand {
    /// Shell type (bash, zsh, fish, nu, pwsh)
    #[usage(short = 's', long)]
    pub shell: Option<String>,
}

impl HookEnvCommand {
    pub async fn run(&self, cli: &Cli) -> Result<()> {
        // Shell hooks run automatically during activation and at each prompt.
        // Missing credentials must never open an interactive provider prompt.
        crate::env::set_non_interactive(true);

        // Get settings for output mode
        let settings =
            Settings::try_get().map_err(|e| jdx_err::err!("Failed to get settings: {}", e))?;
        let output_mode = OutputMode::from_string(&settings.shell_integration_output);

        // Detect shell
        let shell_name = match &self.shell {
            Some(s) => s.clone(),
            None => shell::detect_shell().unwrap_or_else(|| "bash".to_string()),
        };

        let shell = shell::get_shell(Some(&shell_name))?;

        if output_mode.should_show_debug() {
            eprintln!(
                "fnox: hook-env running in {:?}",
                std::env::current_dir().ok()
            );
        }

        // Check if we can exit early (optimization)
        if hook_env::should_exit_early() {
            if output_mode.should_show_debug() {
                eprintln!("fnox: early exit - no changes detected");
            }
            // Nothing changed, no output needed
            return Ok(());
        }

        if output_mode.should_show_debug() {
            eprintln!("fnox: changes detected, loading secrets");
        }

        // Find fnox.toml in current or parent directories
        let config_path = hook_env::find_config();

        // Load secrets if config exists
        let loaded_data = if config_path.is_some() {
            match load_secrets_from_config(cli).await {
                Ok(data) => data,
                Err(e) => {
                    // Log error but don't fail the shell hook
                    tracing::warn!("failed to load secrets: {}", e);
                    LoadedSecrets::incomplete()
                }
            }
        } else {
            LoadedSecrets::default()
        };

        if let Some(project) = &loaded_data.ignored_project
            && output_mode.should_show_debug()
        {
            eprintln!(
                "fnox: ignoring the project's config, because of proxy.projects.\"{project}\""
            );
        }
        let config_path = if loaded_data.ignored_project.is_some() {
            Some(Config::global_config_path())
        } else {
            config_path
        };

        // Clean up old temp files that are no longer needed
        cleanup_old_temp_files(&PREV_SESSION.temp_files, &loaded_data.temp_files);

        // Calculate changes from previous session using hashes
        let (added, removed) = calculate_changes(&PREV_SESSION.secret_hashes, &loaded_data.secrets);

        // Display summary of changes if enabled. PowerShell prints its own
        // summary from `__fnox_print_changes`, so skip stderr there to avoid
        // showing every change twice.
        if output_mode.should_show_summary()
            && shell.to_string() != "pwsh"
            && (!added.is_empty() || !removed.is_empty())
        {
            display_changes(&added, &removed, output_mode);
        }

        // Create new session
        let current_dir = std::env::current_dir().ok();
        let mut session = HookEnvSession::new(
            current_dir,
            config_path,
            loaded_data.secrets,
            loaded_data.temp_files,
        )?;

        session.needs_retry = loaded_data.needs_retry;
        session.depends_on_dir = loaded_data.depends_on_dir;
        session.ignored_project = loaded_data.ignored_project.is_some();
        session.from_user = loaded_data.from_user;

        // Export session state for next invocation
        let session_encoded = session.encode()?;

        // Generate output via the shell's hook_env_output method.
        // Eval-based shells (bash, zsh, fish) produce shell code;
        // structured shells (nushell) produce JSON.
        let output = shell.hook_env_output(&added, &removed, &session_encoded);
        print!("{}", output);

        Ok(())
    }
}

/// Remove hook temp files owned by the current shell session.
///
/// Session data comes from the environment, so only remove files whose paths
/// match the location and prefix used by hook-created secret files.
pub(crate) fn cleanup_session_temp_files() -> Result<()> {
    let temp_dir = PREV_SESSION.hook_temp_dir.as_deref().or_else(|| {
        PREV_SESSION
            .temp_files
            .values()
            .find_map(|path| Path::new(path).parent())
    });
    let mut errors = Vec::new();

    for (key, path) in &PREV_SESSION.temp_files {
        let path = Path::new(path);
        let is_hook_temp_file = path.parent() == temp_dir
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("fnox-hook-"));

        if !is_hook_temp_file {
            errors.push(format!(
                "refusing to clean up invalid temp file path for '{key}': {}",
                path.display()
            ));
            continue;
        }

        match fs::remove_file(path) {
            Ok(()) => tracing::debug!("cleaned up temp file for secret '{}'", key),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => errors.push(format!(
                "failed to clean up temp file for '{key}' at {}: {e}",
                path.display()
            )),
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        jdx_err::bail!("{}", errors.join("; "))
    }
}

/// Calculate which secrets were added/changed or removed by comparing hashes
fn calculate_changes(
    old_hashes: &indexmap::IndexMap<String, String>,
    new_secrets: &HashMap<String, String>,
) -> (Vec<(String, String)>, Vec<String>) {
    use crate::hook_env::{PREV_SESSION, hash_secret_value_with_session};

    let mut added = Vec::new();
    let mut removed = Vec::new();

    // Find additions and changes by comparing hashes
    for (key, new_value) in new_secrets {
        // Use the previous session's hash_key for comparison
        let new_hash = hash_secret_value_with_session(&PREV_SESSION, key, new_value);
        match old_hashes.get(key) {
            Some(old_hash) if old_hash == &new_hash => {
                // Hash matches, no change
            }
            _ => {
                // New or changed value (hash differs or key is new)
                added.push((key.clone(), new_value.clone()));
            }
        }
    }

    // Find removals - keys that were in old session but not in new
    for key in old_hashes.keys() {
        if !new_secrets.contains_key(key) {
            removed.push(key.clone());
        }
    }

    (added, removed)
}

/// Result of loading secrets with file-based information
#[derive(Default)]
struct LoadedSecrets {
    /// Secret values (or file paths for file-based secrets)
    secrets: HashMap<String, String>,
    /// Temp file paths for file-based secrets
    temp_files: HashMap<String, String>,
    /// At least one shell secret could not be loaded.
    needs_retry: bool,
    /// The `[proxy.projects]` entry that has fnox ignore the project's config.
    ignored_project: Option<String>,
    /// See [`HookEnvSession::depends_on_dir`].
    depends_on_dir: bool,
    /// See [`HookEnvSession::from_user`].
    from_user: Vec<String>,
}

impl LoadedSecrets {
    /// Nothing could be loaded, so the next prompt tries again
    fn incomplete() -> Self {
        Self {
            needs_retry: true,
            ..Self::default()
        }
    }
}

/// Which config the hook loads in the working directory
struct HookSource {
    /// The `[proxy.projects]` entry that has fnox ignore the project's config
    ignored_project: Option<String>,
    /// Whether another directory can have another answer
    depends_on_dir: bool,
}

impl HookSource {
    /// Only the global config decides this, so a project can't.
    fn find() -> Result<Self> {
        let global = Config::load_global_only()?;
        let mut ignored_project = None;
        let mut depends_on_dir = false;
        if let Some(proxy) = &global.proxy
            && proxy.projects.values().any(|p| p.ignore_project_config)
        {
            ignored_project = proxy.ignoring_project(&crate::env::current_dir()?)?;
            depends_on_dir = true;
        }
        Ok(Self {
            ignored_project,
            depends_on_dir,
        })
    }
}

/// Take what a project's config may have put into the shell out of this
/// process, where it could redirect or log in a provider of the global config.
/// Returns whether a variable that configures fnox itself was among them: it
/// was already read.
pub(super) fn forget_previous_project() -> bool {
    if PREV_SESSION.ignored_project {
        return false;
    }
    let mut configured_fnox = false;
    for name in PREV_SESSION.secret_hashes.keys() {
        if PREV_SESSION.from_user.contains(name) {
            continue;
        }
        crate::env::remove_var(name);
        configured_fnox |= name.starts_with("FNOX_");
    }
    configured_fnox
}

/// The values that the user's environment has for `names`, leaving out those
/// that an earlier load put there
fn user_values<'a>(names: impl Iterator<Item = &'a String>) -> HashMap<String, String> {
    names
        .filter(|name| {
            !PREV_SESSION.secret_hashes.contains_key(*name)
                || PREV_SESSION.from_user.contains(*name)
        })
        .filter_map(|name| Some((name.clone(), crate::env::var(name).ok()?)))
        .collect()
}

/// Load all secrets from a fnox.toml config file
async fn load_secrets_from_config(cli: &Cli) -> Result<LoadedSecrets> {
    // Use load_smart to ensure provider inheritance from parent configs
    // This handles fnox.toml and fnox.local.toml with proper recursion
    let settings =
        Settings::try_get().map_err(|e| jdx_err::err!("Failed to get settings: {}", e))?;
    let source = HookSource::find()?;
    let mut context = ResolveContext::from_cli(cli);
    let mut needs_retry = false;
    if source.ignored_project.is_some() {
        // The daemon loads the config again, so it has to get this path too
        context.config = Config::global_config_path();
        needs_retry = forget_previous_project();
    } else {
        // A bare default filename triggers full upward discovery (including the
        // `.config/` and local override variants), so one call is authoritative.
        // Trying each filename separately let a later "file not found" error mask
        // the real parse error from the first call.
        context.config = crate::config::DEFAULT_CONFIG_FILENAME.into();
    }
    let config = Config::load_smart(&context.config)?;

    // Get the active profile (settings was already loaded above)
    let profile_name = &settings.profile;
    config
        .validate_profiles(profile_name, None)
        .map_err(jdx_err::Report::diagnostic)?;
    if source.ignored_project.is_some() {
        crate::commands::proxy::check_ignores_project_files(&config, profile_name)?;
    }

    // Get secrets for the profile using the Config method (inherits top-level secrets)
    let profile_secrets = config
        .get_secrets(profile_name)
        .map_err(|e| jdx_err::err!("Failed to get secrets: {}", e))?;

    // Before provider credentials are loaded into the environment
    let user_values = user_values(profile_secrets.keys());

    // A provider may authenticate with a secret kept out of the shell
    let in_shell = profile_secrets
        .iter()
        .filter(|(_, secret)| secret.env_mode().in_shell())
        .map(|(key, secret)| (key.clone(), secret.clone()))
        .collect();
    // The session records a hash of the `FNOX_*` variables to tell when they
    // change. A hidden one loaded here never reaches the shell, so it is put
    // back before the hash is taken, or every prompt would look changed.
    let hidden: Vec<_> = profile_secrets
        .iter()
        .filter(|(key, secret)| key.starts_with("FNOX_") && !secret.env_mode().in_shell())
        .map(|(key, _)| (key.clone(), crate::env::var_os(key)))
        .collect();
    crate::commands::provider_credentials::load_hidden(
        &context,
        &config,
        profile_name,
        &in_shell,
        crate::daemon::Purpose::HookEnv,
    )
    .await;

    // Use batch resolution for better performance.
    let resolved = crate::daemon::resolve_batch_with_context(
        &context,
        &config,
        profile_name,
        &profile_secrets,
        crate::daemon::Purpose::HookEnv,
        false,
    )
    .await;
    for (key, value) in hidden {
        match value {
            Some(value) => crate::env::set_var(key, value),
            None => crate::env::remove_var(key),
        }
    }
    let resolved = match resolved {
        Ok(r) => r,
        Err(e) => {
            // Log error but don't fail the shell hook
            tracing::warn!("failed to resolve secrets: {}", e);
            return Ok(LoadedSecrets {
                depends_on_dir: source.depends_on_dir,
                ..LoadedSecrets::incomplete()
            });
        }
    };

    // Process secrets: create temp files for file-based secrets
    let mut loaded_secrets = HashMap::new();
    let mut temp_files = HashMap::new();

    for (key, value_opt) in resolved {
        // Skip secrets unless their env mode allows shell injection —
        // env=false and env="exec" secrets must never appear in shell
        // integration output.
        if let Some(secret_config) = profile_secrets.get(&key)
            && !secret_config.env_mode().in_shell()
        {
            continue;
        }
        if let Some(value) = value_opt {
            // Check if this secret should be file-based
            if let Some(secret_config) = profile_secrets.get(&key) {
                if secret_config.as_file {
                    // Create a persistent temp file for this secret
                    match create_persistent_secret_file("fnox-hook-", &key, &value) {
                        Ok(file_path) => {
                            // Store the file path as the "value" to set in env
                            loaded_secrets.insert(key.clone(), file_path.clone());
                            temp_files.insert(key, file_path);
                        }
                        Err(e) => {
                            needs_retry = true;
                            tracing::warn!(
                                "failed to create temp file for secret '{}': {}",
                                key,
                                e
                            );
                        }
                    }
                } else {
                    // Regular secret - store value directly
                    loaded_secrets.insert(key, value);
                }
            } else {
                loaded_secrets.insert(key, value);
            }
        } else {
            needs_retry = true;
        }
    }

    let from_user = loaded_secrets
        .iter()
        .filter(|(name, value)| user_values.get(*name) == Some(*value))
        .map(|(name, _)| name.clone())
        .collect();

    Ok(LoadedSecrets {
        secrets: loaded_secrets,
        temp_files,
        needs_retry,
        ignored_project: source.ignored_project,
        depends_on_dir: source.depends_on_dir,
        from_user,
    })
}

/// Clean up old temp files that are no longer needed
fn cleanup_old_temp_files(
    old_files: &HashMap<String, String>,
    new_files: &HashMap<String, String>,
) {
    for (key, old_path) in old_files {
        // Only delete if this secret is no longer file-based or has a different path
        if !new_files.contains_key(key) || new_files.get(key) != Some(old_path) {
            if let Err(e) = fs::remove_file(old_path) {
                // Log but don't fail - file might already be deleted
                tracing::debug!("failed to clean up temp file for '{}': {}", key, e);
            } else {
                tracing::debug!("cleaned up temp file for secret '{}'", key);
            }
        }
    }
}

/// Terminal width in columns: the TTY width when available, otherwise the
/// COLUMNS environment variable (stderr is not a TTY when shell hooks capture
/// it), otherwise 80.
fn terminal_width(tty_width: Option<usize>) -> usize {
    tty_width
        .or_else(|| crate::env::var("COLUMNS").ok().and_then(|v| v.parse().ok()))
        .unwrap_or(80)
}

/// Display a summary of environment changes
fn display_changes(added: &[(String, String)], removed: &[String], mode: OutputMode) {
    use console::{Style, Term};

    let term = Term::stderr();
    let cyan = Style::new().cyan().for_stderr();
    let dim = Style::new().dim().for_stderr();

    let added_keys: Vec<String> = added.iter().map(|(k, _)| k.clone()).collect();
    let removed_keys: Vec<String> = removed.to_vec();

    if mode.should_show_debug() {
        // Debug mode: show each secret on its own line
        if !added_keys.is_empty() {
            let _ = term.write_line(&format!("fnox: loaded {} secret(s):", added_keys.len()));
            for key in &added_keys {
                let _ = term.write_line(&format!("  + {}", cyan.apply_to(key)));
            }
        }
        if !removed_keys.is_empty() {
            let _ = term.write_line(&format!("fnox: unloaded {} secret(s):", removed_keys.len()));
            for key in &removed_keys {
                let _ = term.write_line(&format!("  - {}", cyan.apply_to(key)));
            }
        }
    } else {
        // Normal mode: compact single-line summary with keys
        let term_width = terminal_width(term.size_checked().map(|(_, w)| w as usize));

        let mut parts = Vec::new();

        if !added_keys.is_empty() {
            let count = format!("+{}", added_keys.len());
            let keys = added_keys
                .iter()
                .map(|k| cyan.apply_to(k).to_string())
                .collect::<Vec<_>>()
                .join(", ");
            parts.push((count, keys, added_keys.len()));
        }

        if !removed_keys.is_empty() {
            let count = format!("-{}", removed_keys.len());
            let keys = removed_keys
                .iter()
                .map(|k| cyan.apply_to(k).to_string())
                .collect::<Vec<_>>()
                .join(", ");
            parts.push((count, keys, removed_keys.len()));
        }

        if !parts.is_empty() {
            // Build the full line and truncate if needed
            let counts = parts
                .iter()
                .map(|(c, _, _)| c.clone())
                .collect::<Vec<_>>()
                .join(" ");

            let all_keys = parts
                .iter()
                .map(|(_, k, _)| k.clone())
                .collect::<Vec<_>>()
                .join(", ");

            // "fnox: +N -M " prefix length (without ANSI codes)
            let prefix = format!("fnox: {} ", counts);
            let prefix_len = prefix.len();
            let prefix = console::style(prefix).dim().for_stderr();

            // Calculate available space for keys
            // Reserve some space for potential "..." if we need to truncate
            let available = if term_width > prefix_len + 10 {
                term_width - prefix_len - 4 // Reserve 4 chars for ", ..."
            } else {
                40 // Minimum reasonable width
            };

            // Strip ANSI codes to measure actual length
            let keys_plain: String = added_keys
                .iter()
                .chain(removed_keys.iter())
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(", ");

            if keys_plain.len() <= available {
                // Fits on one line
                let _ = term.write_line(&format!("{}{}", prefix, all_keys));
            } else {
                // Need to truncate
                let mut truncated_keys = Vec::new();
                let mut current_len = 0;

                for key in added_keys.iter().chain(removed_keys.iter()) {
                    let key_len = key.len() + 2; // +2 for ", "
                    if current_len + key_len > available {
                        break;
                    }
                    truncated_keys.push(cyan.apply_to(key).to_string());
                    current_len += key_len;
                }

                if !truncated_keys.is_empty() {
                    let _ = term.write_line(&format!(
                        "{}{}, {}",
                        prefix,
                        truncated_keys.join(", "),
                        dim.apply_to("...")
                    ));
                } else {
                    // Even first key doesn't fit, just show counts
                    let _ = term.write_line(&format!("{}{}", prefix, dim.apply_to("...")));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_terminal_width_fallback() {
        // TTY width wins regardless of COLUMNS
        crate::env::set_var("COLUMNS", "120");
        assert_eq!(terminal_width(Some(100)), 100);

        // No TTY: fall back to COLUMNS
        assert_eq!(terminal_width(None), 120);

        // No TTY and unparseable COLUMNS: fall back to 80
        crate::env::set_var("COLUMNS", "abc");
        assert_eq!(terminal_width(None), 80);

        // No TTY and no COLUMNS: fall back to 80
        crate::env::remove_var("COLUMNS");
        assert_eq!(terminal_width(None), 80);
    }
}
