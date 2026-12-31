use fnox_core::config::SourceBackup;
use std::collections::HashMap;
use std::fs;
use std::io::Write as _;
use std::mem::discriminant;
use std::path::Path;
use std::process::Command;

use indexmap::IndexMap;
use tempfile::NamedTempFile;
use toml_edit::{DocumentMut, Item, Table, Value};

use crate::commands::Cli;
use crate::commands::set::SetCommand;
use crate::config::{Config, ProviderConfig, SecretConfig};
use crate::env;
use crate::error::{FnoxError, Result};
use crate::generate::GenerateKind;
use crate::providers::{
    ProviderCapability, WriteOptions, WriteTarget, get_provider_and_settings, get_provider_resolved,
};
use crate::secret_resolver;
use crate::settings::Settings;
use crate::suggest::{find_similar, format_suggestions};

/// Header added to temporary edit file for user reference
const TEMP_FILE_HEADER: &str = "\
# FNOX EDIT - Decrypted Secrets
# This is a temporary file with decrypted secret values.
# Secrets marked as READ-ONLY cannot be modified (from 1Password, Bitwarden, etc.)
# After you save and close this file, fnox will re-encrypt changed secrets.
# DO NOT share this file as it contains plaintext secrets!

";

/// Edit the config file, or one secret, with values decrypted
///
/// Without KEY, decrypts or fetches every secret in the config file, across all
/// profiles, into a private temporary copy and opens it in `$EDITOR` (then
/// `$VISUAL`, then `vi`, or `notepad` on Windows). An entry without a stored
/// value, such as one with only a `default`, is shown as written. So is an
/// entry that another file such as `fnox.local.toml` overrides: its stored
/// value is not decrypted, and changing its value or provider is refused until
/// the override is removed. When the editor exits, fnox stores each new or
/// changed value with its provider and writes the file back, keeping your
/// comments and formatting. Unchanged values keep their existing ciphertext.
///
/// With KEY, only that secret's resolved value is written, raw and without TOML,
/// to a private temporary file for the active profile. If you change it, fnox
/// stores the new value with the secret's provider as `fnox set --from-file`
/// does, keeping its other settings. The other secrets are not decrypted.
///
/// The editor command may include arguments, such as `EDITOR="code --wait"`.
/// Secrets from read-only providers are shown but cannot be changed. fnox edits
/// the file named by `-c` (default: `fnox.toml` in the current directory).
#[derive(Debug, usage_rs::Args)]
#[usage(
    example("fnox edit", header = "Edit fnox.toml in your editor"),
    example("EDITOR=nano fnox edit", header = "Use a specific editor"),
    example(
        "EDITOR=\"code --wait\" fnox edit",
        header = "Use an editor command with arguments"
    ),
    example(
        "fnox -P work edit KUBECONFIG",
        header = "Edit one secret from the work profile"
    ),
    after_long_help = "See also:\n- Configuration reference: https://fnox.jdx.dev/reference/configuration"
)]
pub struct EditCommand {
    /// Secret to edit on its own; omit to edit the whole config file
    pub key: Option<String>,

    /// Edit the file stored for this path
    ///
    /// Opens its content in the editor and stores the change with the file's
    /// provider, in the profile that declares it.
    #[usage(long, conflicts = "key", value_hint = usage_rs::ValueHint::FilePath)]
    pub file: Option<std::path::PathBuf>,
}

/// Split a Windows editor command on whitespace, where double quotes group words
/// and backslashes stay literal so paths like `C:\Tools\Vim\vim.exe -n` survive.
fn split_windows_words(command: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut in_quotes = false;
    for c in command.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                in_word = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if in_word {
                    words.push(std::mem::take(&mut current));
                    in_word = false;
                }
            }
            c => {
                current.push(c);
                in_word = true;
            }
        }
    }
    if in_quotes {
        return None;
    }
    if in_word {
        words.push(current);
    }
    Some(words)
}

/// Represents a secret with its metadata for tracking during editing
#[derive(Debug, Clone)]
struct SecretEntry {
    /// The profile this secret belongs to ("default" for top-level secrets)
    profile: String,
    /// The secret key (environment variable name)
    key: String,
    /// The entry as written in the edited file
    original_config: SecretConfig,
    /// The decrypted/fetched plaintext value (if available)
    plaintext_value: Option<String>,
    /// Whether this secret is from a read-only provider (can't be modified)
    is_read_only: bool,
    /// The provider name used for this secret
    provider_name: Option<String>,
    /// Whether another file overrides this entry, which is then shown with its
    /// stored value as written
    is_overridden: bool,
}

/// The configs `fnox edit` reads while saving the edited file
#[derive(Clone, Copy)]
struct EditConfigs<'a> {
    /// As loaded before the editor opened, including other files such as a parent's
    opened: &'a Config,
    /// The edited file and its imports, with the providers needed to re-encrypt
    edited: &'a Config,
    /// The same as `edited`, from the file as it was before the edit
    before: &'a Config,
    /// As loading would give it once saved, for read-only checks
    saved: &'a Config,
    /// The profile the edited file's root secrets belong to
    root_profile: &'a str,
    /// What opening the editor left in the environment for each profile
    credentials: &'a Credentials,
}

/// A value that an edit stores in a remote store
struct Destination {
    /// The provider's settings and credentials
    store: String,
    target: WriteTarget,
    /// The secret it is for
    key: String,
    plaintext: String,
}

/// The values of secrets that providers may read from the environment. Opening the
/// editor resolves one profile after another, so the last one's stay set.
#[derive(Default)]
struct Credentials {
    /// Each secret's variable as it was before anything was resolved
    initial: HashMap<String, Option<std::ffi::OsString>>,
    /// What each secret resolved to, by profile
    resolved: HashMap<String, IndexMap<String, Option<String>>>,
}

impl Credentials {
    /// Put back the variables of `secrets` that were set before anything was
    /// resolved. A secret can read its own variable, which an earlier
    /// resolver run replaced, say with a `json_path` selection of it.
    fn restore_initial(&self, secrets: &IndexMap<String, SecretConfig>) {
        for key in secrets.keys() {
            if let Some(Some(value)) = self.initial.get(key) {
                env::set_var(key, value);
            }
        }
    }

    /// Set the environment as it would be with only `profile` resolved
    fn apply(&self, config: &Config, profile: &[String]) {
        let mut profiles = config
            .resolve_profiles(profile)
            .unwrap_or_else(|_| profile.to_vec());
        profiles.retain(|p| p != "default");
        if profiles.is_empty() || !Settings::get().no_defaults {
            profiles.insert(0, "default".to_string());
        }
        for (key, initial) in &self.initial {
            let value = profiles
                .iter()
                .rev()
                .find_map(|p| self.resolved.get(p)?.get(key))
                .and_then(|value| value.as_ref().map(std::ffi::OsString::from));
            match value.as_ref().or(initial.as_ref()) {
                Some(value) => env::set_var(key, value),
                None => env::remove_var(key),
            }
        }
    }
}

impl EditCommand {
    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        if let Some(path) = &self.file {
            return crate::commands::files::edit_file(cli, &config, path).await;
        }
        if let Some(key) = &self.key {
            return self.edit_one(cli, config, key).await;
        }
        let profile = Config::get_profiles(cli.profile.as_slice());
        tracing::debug!(
            "Starting enhanced edit with profile: {}",
            Config::display_profiles(&profile)
        );

        // Step 1: Load raw TOML with toml_edit to preserve formatting
        let toml_content =
            fs::read_to_string(&cli.config).map_err(|source| FnoxError::ConfigReadFailed {
                path: cli.config.clone(),
                source,
            })?;
        let doc = toml_content
            .parse::<DocumentMut>()
            .map_err(|e| FnoxError::Config(format!("Failed to parse TOML: {}", e)))?;

        // Step 2: Collect the secrets of the edited file, across all profiles,
        // as that file writes them. The loaded config may hold another file's
        // entry under the same key, which must not be shown or saved here.
        let file_config = Config::load(&cli.config)?;
        let path = fs::canonicalize(&cli.config).unwrap_or_else(|_| cli.config.clone());
        let mut all_secrets = Vec::new();
        self.collect_secrets(
            &config,
            &path,
            "default",
            &file_config.secrets,
            &mut all_secrets,
        )
        .await?;
        for (profile_name, profile_config) in &file_config.profiles {
            self.collect_secrets(
                &config,
                &path,
                profile_name,
                &profile_config.secrets,
                &mut all_secrets,
            )
            .await?;
        }

        // Step 3: Decrypt/fetch the secrets
        let credentials = self.resolve_file_secrets(&config, &mut all_secrets).await?;

        // The root secrets of a profile file such as `fnox.prod.toml` belong to
        // that profile
        let root_profile = crate::config::profile_name_from_file(&cli.config)
            .unwrap_or_else(|| "default".to_string());

        // Step 4: Create temporary file with decrypted TOML
        let temp_file = self.create_decrypted_temp_file(&doc, &root_profile, &all_secrets)?;
        let temp_path = temp_file.path().to_path_buf();

        // Step 5: Open editor on temp file
        tracing::debug!("Opening editor on temporary file");
        Self::open_editor(&temp_path)?;

        // Step 6: Read and parse modified temp file
        tracing::debug!("Reading modified temporary file");
        let modified_content = fs::read_to_string(&temp_path)
            .map_err(|e| FnoxError::Config(format!("Failed to read temporary file: {}", e)))?;
        let mut modified_doc = modified_content
            .parse::<DocumentMut>()
            .map_err(|e| FnoxError::Config(format!("Invalid TOML after edit: {}", e)))?;

        // Step 7: Re-encrypt secrets in the modified document
        // This preserves all user edits (comments, formatting, non-secret config)
        tracing::debug!("Re-encrypting secrets in modified document");

        // Parse a fresh config from the modified content to recognize new providers
        // Strip the temp header first as it's not valid TOML
        let modified_toml = Self::strip_temp_header(&modified_content);
        let (modified_config, saved) = Self::config_for_saving(&cli.config, &modified_toml)?;
        let (before, _) = Self::config_for_saving(&cli.config, &toml_content)?;

        let configs = EditConfigs {
            opened: &config,
            saved: &saved,
            edited: &modified_config,
            before: &before,
            root_profile: &root_profile,
            credentials: &credentials,
        };
        // Find what can't be saved before anything is written to a remote store,
        // which would stay changed
        self.reencrypt_secrets(
            configs,
            &doc,
            &mut modified_doc.clone(),
            &all_secrets,
            &mut Vec::new(),
            Some(&mut Vec::new()),
        )
        .await?;
        let mut pending_sources = Vec::new();
        self.reencrypt_secrets(
            configs,
            &doc,
            &mut modified_doc,
            &all_secrets,
            &mut pending_sources,
            None,
        )
        .await?;

        // Step 8: Save the modified config (preserves all user edits)
        // Strip the temporary file header comments before saving
        let output = Self::strip_temp_header(&modified_doc.to_string());
        // Source files first, put back if the config cannot be written
        let mut backups = Vec::new();
        for (key, secret) in &pending_sources {
            match secret.write_source_file(key, &cli.config) {
                Ok(Some(backup)) => backups.push(backup),
                Ok(None) => {}
                Err(e) => return Err(SourceBackup::restore_all(backups, e)),
            }
        }
        fs::write(&cli.config, output).map_err(|source| {
            SourceBackup::restore_all(
                backups,
                FnoxError::ConfigWriteFailed {
                    path: cli.config.clone(),
                    source,
                },
            )
        })?;

        let check = console::style("✓").green();
        let styled_config = console::style(cli.config.display()).cyan();
        println!("{check} Configuration file {styled_config} updated with re-encrypted secrets");

        Ok(())
    }

    /// Edit a single secret's raw value in the editor
    async fn edit_one(&self, cli: &Cli, config: Config, key: &str) -> Result<()> {
        let profile = Config::get_profiles(cli.profile.as_slice());
        tracing::debug!(
            "Editing secret '{}' with profile: {}",
            key,
            Config::display_profiles(&profile)
        );

        let profile_secrets = config.get_secrets(&profile)?;
        let secret_config = profile_secrets.get(key).ok_or_else(|| {
            let similar = find_similar(key, profile_secrets.keys().map(|s| s.as_str()));
            FnoxError::SecretNotFound {
                key: key.to_string(),
                profile: Config::display_profiles(&profile),
                config_path: config.secret_sources.get(key).cloned(),
                suggestion: format_suggestions(&similar),
            }
        })?;
        if secret_config.is_read_only() {
            return Err(FnoxError::SecretReadOnly {
                key: key.to_string(),
            });
        }

        let provider_name = match secret_config.provider() {
            Some(name) => Some(name.to_string()),
            None => config.get_default_provider(&profile)?,
        };
        if let Some(provider_name) = &provider_name {
            let providers = config.get_providers(&profile)?;
            if let Some(provider_config) = providers.get(provider_name) {
                let provider =
                    get_provider_resolved(&config, &profile, provider_name, provider_config)
                        .await?;
                let caps = provider.capabilities();
                if caps.contains(&ProviderCapability::RemoteRead)
                    && !caps.contains(&ProviderCapability::Encryption)
                    && !caps.contains(&ProviderCapability::RemoteStorage)
                {
                    return Err(FnoxError::Config(format!(
                        "Cannot modify read-only secret '{key}' from provider '{provider_name}'"
                    )));
                }
            }
        }

        // Edit the full stored value, not a `json_path`/`line` selection of it or a
        // `fnox sync` cache of it, and like `fnox edit` surface the real error
        // instead of applying if_missing. Resolve what the secret interpolates or
        // needs for provider auth too, but nothing unrelated.
        let mut edit_config = secret_config.clone();
        edit_config.if_missing = Some(crate::config::IfMissing::Error);
        edit_config.json_path = None;
        edit_config.line = None;
        edit_config.sync = None;
        let mut all = profile_secrets.clone();
        all.insert(key.to_string(), edit_config);
        let batch =
            secret_resolver::dependency_closure(&config, &profile, &all, &[key.to_string()])?;
        let original = secret_resolver::resolve_secrets_batch(&config, &profile, &batch)
            .await?
            .swap_remove(key)
            .flatten()
            .ok_or_else(|| FnoxError::Config(format!("Secret '{key}' has no value to edit")))?;

        let mut temp_file = tempfile::Builder::new()
            .prefix("fnox-edit-")
            .tempfile()
            .map_err(|e| FnoxError::Config(format!("Failed to create temporary file: {}", e)))?;
        // tempfile creates the file with mode 0600 on Unix
        temp_file
            .write_all(original.as_bytes())
            .and_then(|_| temp_file.flush())
            .map_err(|e| FnoxError::Config(format!("Failed to write to temporary file: {}", e)))?;
        let temp_path = temp_file.path().to_path_buf();

        Self::open_editor(&temp_path)?;

        let mut edited = fs::read_to_string(&temp_path)
            .map_err(|e| FnoxError::Config(format!("Failed to read temporary file: {}", e)))?;
        // Editors often append a final newline the value did not have
        if !original.ends_with('\n')
            && let Some(stripped) = edited.strip_suffix('\n')
        {
            edited = stripped.strip_suffix('\r').unwrap_or(stripped).to_string();
        }

        if edited == original {
            println!("Secret {} unchanged", console::style(key).cyan());
            return Ok(());
        }
        fs::write(&temp_path, &edited)
            .map_err(|e| FnoxError::Config(format!("Failed to write temporary file: {}", e)))?;

        // A `fnox sync --local-file` cache copy lives in the personal override file;
        // the value belongs to the shared definition it caches
        let cache = secret_config
            .sync
            .as_ref()
            .is_some_and(|sync| !sync.local_source)
            .then(|| secret_config.clone());
        let source_path = if cache.is_some() {
            Config::load_smart_without_local_sync(&cli.config)?
                .get_secret(&profile, key)
                .ok()
                .flatten()
                .and_then(|s| s.source_path.clone())
        } else {
            secret_config.source_path.clone()
        };
        let write_profile = Config::resolve_write_profile(&profile, cli.write_profile.as_deref())?;
        let set = SetCommand {
            key: Some(key.to_string()),
            file: None,
            source: None,
            value: None,
            description: None,
            url: None,
            expires: None,
            open: false,
            global: false,
            key_name: None,
            dry_run: false,
            // Store with the provider the value was read from, even when
            // `--write-profile` points at a profile with another default
            provider: provider_name,
            base64_encode: false,
            default: None,
            force: false,
            from_file: Some(temp_path),
            generate: false,
            generate_type: GenerateKind::Password,
            if_missing: None,
            length: None,
            show: false,
            sensitive: None,
            as_file: None,
            max_cache_ttl: None,
            daemon_cache: None,
            cache_ttl: None,
            env: None,
            json_path: None,
            line: None,
            read_only: None,
        };
        // Write the new value back to the file that defines the secret, not the
        // file `fnox set` would pick for the current directory. A profile file such
        // as `fnox.prod.toml` holds its profile's secrets at the top level, so unless
        // it is the write profile's own file `fnox set` picks the file itself.
        match source_path {
            Some(path)
                if !crate::config::is_profile_file(&path)
                    || crate::config::profile_name_from_file(&path).as_deref()
                        == Some(write_profile.as_str()) =>
            {
                let config = Self::config_for_file(cli, config, &path)?;
                set.run_at(cli, config, path).await?;
            }
            _ => set.run(cli, config).await?,
        }

        // The old cache would keep shadowing the new value, including in profiles
        // that inherit the cached secret. It is only a cache: dropping it is safe,
        // and `fnox sync` restores it.
        if let Some(cache) = cache
            && let Some(cache_path) = &cache.source_path
        {
            Self::drop_sync_cache(cache_path, key, &cache)?;
        }
        Ok(())
    }

    /// The config to encrypt a value with when it is stored in `path`: the providers
    /// that file sees, not ones the current directory overrides (say, with other age
    /// recipients), or the value is unreadable wherever that file is used alone.
    pub(crate) fn config_for_file(cli: &Cli, config: Config, path: &Path) -> Result<Config> {
        // The global config is the base of every project
        if path == Config::global_config_path() {
            return Config::load_smart(path);
        }
        // A project's own config or profile file, found from a directory above the
        // current one. Imports are overlays that need the merged config, and so does
        // an explicit `-c` file, which skips discovery.
        if crate::config::uses_config_discovery(&cli.config)
            && (crate::config::local_override_filename(path).is_some()
                || crate::config::is_profile_file(path))
            && let Some(dir) = path.parent().map(|dir| {
                if dir.file_name().is_some_and(|name| name == ".config") {
                    dir.parent().unwrap_or(dir)
                } else {
                    dir
                }
            })
            && let Ok(cwd) = env::current_dir()
            && cwd != dir
            && cwd.starts_with(dir)
        {
            return Config::load_discovered_from(dir, true);
        }
        Ok(config)
    }

    /// Remove the `fnox sync --local-file` cache entry of `key` from `path`
    fn drop_sync_cache(path: &Path, key: &str, cache: &SecretConfig) -> Result<()> {
        let content = fs::read_to_string(path).map_err(|source| FnoxError::ConfigReadFailed {
            path: path.to_path_buf(),
            source,
        })?;
        let mut doc = content
            .parse::<DocumentMut>()
            .map_err(|e| FnoxError::Config(format!("Failed to parse TOML: {}", e)))?;
        let secrets = match &cache.source_profile {
            Some(profile) if cache.source_is_profile => doc
                .get_mut("profiles")
                .and_then(|p| p.get_mut(profile))
                .and_then(|p| p.get_mut("secrets")),
            _ => doc.get_mut("secrets"),
        };
        let Some(secrets) = secrets.and_then(|s| s.as_table_like_mut()) else {
            return Ok(());
        };
        let is_cache = secrets
            .get(key)
            .and_then(|entry| entry.get("sync"))
            .is_some_and(|sync| sync.get("local_source").and_then(|v| v.as_bool()) != Some(true));
        if is_cache {
            secrets.remove(key);
            fs::write(path, doc.to_string()).map_err(|source| FnoxError::ConfigWriteFailed {
                path: path.to_path_buf(),
                source,
            })?;
        }
        Ok(())
    }

    /// Pick the editor command: `$EDITOR`, then `$VISUAL` (each ignored when empty
    /// or blank), then `vi` (`notepad` on Windows).
    fn editor_command() -> String {
        ["EDITOR", "VISUAL"]
            .iter()
            .filter_map(|name| env::var(name).ok())
            .find(|v| !v.trim().is_empty())
            .unwrap_or_else(|| {
                if cfg!(target_os = "windows") {
                    "notepad".to_string()
                } else {
                    "vi".to_string()
                }
            })
    }

    /// Split an editor command such as `code --wait` into the program and its
    /// arguments, using shell quoting rules.
    fn split_editor_command(editor: &str) -> Result<(String, Vec<String>)> {
        // A path to an editor, such as `C:\Program Files\Editor\edit.exe`, is a
        // program on its own, not words to split
        if std::path::Path::new(editor).is_file() {
            return Ok((editor.to_string(), Vec::new()));
        }
        let mut words = if cfg!(windows) {
            split_windows_words(editor)
        } else {
            shlex::split(editor)
        }
        .filter(|w| !w.is_empty())
        .ok_or_else(|| {
            FnoxError::Config(format!("Invalid editor command (check quoting): {editor}"))
        })?;
        let program = words.remove(0);
        Ok((program, words))
    }

    /// Open `path` in the user's editor and wait for it to exit
    pub(crate) fn open_editor(path: &std::path::Path) -> Result<()> {
        let editor = Self::editor_command();
        let (program, args) = Self::split_editor_command(&editor)?;

        #[cfg(windows)]
        let program_path: std::path::PathBuf =
            which::which(&program).unwrap_or_else(|_| program.clone().into());
        #[cfg(not(windows))]
        let program_path = &program;

        let status = Command::new(program_path)
            .args(&args)
            .arg(path)
            .status()
            .map_err(|e| FnoxError::EditorLaunchFailed {
                editor: editor.clone(),
                source: e,
            })?;

        if !status.success() {
            // No exit code means the editor was killed by a signal
            return Err(FnoxError::EditorExitFailed {
                editor,
                status: status.code().unwrap_or(-1),
            });
        }
        Ok(())
    }

    /// Collect secrets from a specific secrets table (top-level or profile)
    async fn collect_secrets(
        &self,
        config: &Config,
        path: &Path,
        profile: &str,
        secrets: &IndexMap<String, SecretConfig>,
        all_secrets: &mut Vec<SecretEntry>,
    ) -> Result<()> {
        let profile_stack = vec![profile.to_string()];
        for (key, secret_config) in secrets {
            if Self::is_overridden(config, path, profile, key) {
                // Nothing is read for it, and its value cannot be changed
                all_secrets.push(SecretEntry {
                    profile: profile.to_string(),
                    key: key.clone(),
                    original_config: secret_config.clone(),
                    plaintext_value: None,
                    is_read_only: false,
                    provider_name: secret_config.provider().map(String::from),
                    is_overridden: true,
                });
                continue;
            }

            // Determine provider and check if read-only
            let provider_name = if let Some(prov) = secret_config.provider() {
                Some(prov.to_string())
            } else {
                config.get_default_provider(&profile_stack)?
            };

            let (is_read_only, resolved_provider_name) = if let Some(ref prov_name) = provider_name
            {
                let providers = config.get_providers(&profile_stack)?;
                if let Some(provider_config) = providers.get(prov_name) {
                    let provider =
                        get_provider_resolved(config, &profile_stack, prov_name, provider_config)
                            .await?;
                    let capabilities = provider.capabilities();
                    let is_read_only = capabilities.contains(&ProviderCapability::RemoteRead)
                        && !capabilities.contains(&ProviderCapability::Encryption)
                        && !capabilities.contains(&ProviderCapability::RemoteStorage);
                    (is_read_only, Some(prov_name.clone()))
                } else {
                    (false, provider_name)
                }
            } else {
                (false, None)
            };

            all_secrets.push(SecretEntry {
                profile: profile.to_string(),
                key: key.clone(),
                original_config: secret_config.clone(),
                plaintext_value: None,
                is_read_only,
                provider_name: resolved_provider_name,
                is_overridden: false,
            });
        }
        Ok(())
    }

    /// The config that re-encrypts the secrets of `content`, the text of the
    /// file at `path`, and the config as loading would give it once saved
    fn config_for_saving(path: &Path, content: &str) -> Result<(Config, Config)> {
        let mut file_config: Config = toml_edit::de::from_str(content)
            .map_err(|e| FnoxError::Config(format!("Invalid configuration after edit: {}", e)))?;
        let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        file_config.record_provider_layers(&absolute, content)?;
        // Resolve the edited file's imports so providers defined there are available
        // for encryption, without keeping settings the user removed in the editor
        let config_dir = std::path::absolute(path)
            .ok()
            .and_then(|p| p.parent().map(|d| d.to_path_buf()))
            .unwrap_or_default();
        let mut config = file_config.with_imports(&config_dir)?;
        // Providers that other files declare or add fields to are still needed to
        // re-encrypt secrets, so take them from the config as it will be saved
        // The config as saved also shows what the edit makes read-only, such as
        // through new imports or inherited profiles
        let saved = config.adopt_saved_providers(path, content)?;
        Ok((config, saved))
    }

    /// Whether the value stored for `secret` before the edit names an entry in
    /// `provider`, as the edited file has it now. It doesn't if it was ciphertext
    /// or plain text, or if the secret or the provider was pointed elsewhere.
    async fn names_entry_in(
        before: &Config,
        profile: &[String],
        secret: &SecretConfig,
        provider_name: &str,
        provider: &ProviderConfig,
    ) -> bool {
        // The edit may be what repairs the old settings, so nothing here fails
        let old_name = match secret.provider() {
            Some(name) => Some(name.to_string()),
            None => before.get_default_provider(profile).ok().flatten(),
        };
        if old_name.as_deref() != Some(provider_name) {
            return false;
        }
        let Ok(providers) = before.get_providers(profile) else {
            return false;
        };
        let Some(old) = providers.get(provider_name) else {
            return false;
        };
        if discriminant(old) != discriminant(provider) {
            return false;
        }
        match get_provider_resolved(before, profile, provider_name, old).await {
            Ok(old) => !old.capabilities().contains(&ProviderCapability::Encryption),
            // The same type as now. A provider that encrypts ignores the name.
            Err(_) => true,
        }
    }

    /// Whether another file's entry stands in the loaded config for the one
    /// `path` writes
    fn is_overridden(config: &Config, path: &Path, profile: &str, key: &str) -> bool {
        let table = if profile == "default" {
            Some(&config.secrets)
        } else {
            config.profiles.get(profile).map(|p| &p.secrets)
        };
        !table
            .and_then(|t| t.get(key))
            .and_then(|s| s.source_path.as_deref())
            .is_some_and(|p| fs::canonicalize(p).is_ok_and(|p| p == path))
    }

    /// Resolve `key` as part of `batch`, which holds it without its `json_path` or
    /// `line`. The resolver puts what it reads in the environment, where a provider
    /// would take the whole value for its credentials, so that is undone for `key`.
    async fn resolve_full_value(
        config: &Config,
        profile: &[String],
        batch: &IndexMap<String, SecretConfig>,
        key: &str,
    ) -> Result<Option<String>> {
        let env_value = env::var_os(key);
        let resolved = secret_resolver::resolve_secrets_batch(config, profile, batch).await;
        match env_value {
            Some(value) => env::set_var(key, value),
            None => env::remove_var(key),
        }
        Ok(resolved?.swap_remove(key).flatten())
    }

    /// Fail if `shown`, the value the editor showed for `key`, came from a
    /// `fnox sync` cache that no longer matches the secret it caches. Saving a
    /// change to it would bring back old values of whatever the user left alone.
    async fn check_sync_cache(
        configs: EditConfigs<'_>,
        profile: &[String],
        key: &str,
        secret: &SecretConfig,
        shown: Option<&str>,
    ) -> Result<()> {
        let (Some(_), Some(reference), Some(shown)) = (&secret.sync, secret.value(), shown) else {
            return Ok(());
        };
        // The file's own settings come first. If they are what the edit repairs, the
        // repaired ones or those that another file overrides them with can still work.
        let mut error = None;
        for config in [configs.before, configs.edited, configs.opened] {
            match Self::read_source(config, profile, secret, reference).await {
                Ok(current) if current == shown => return Ok(()),
                Ok(_) => {
                    return Err(FnoxError::Config(format!(
                        "Cannot save secret '{key}': its `fnox sync` cache, which the editor showed, is out of date. Run `fnox sync` first, or use `fnox edit {key}` to edit the current value"
                    )));
                }
                Err(e) => {
                    tracing::debug!("Cannot read the source of secret '{key}': {e}");
                    error.get_or_insert(e);
                }
            }
        }
        let error = error.map(|e| e.to_string()).unwrap_or_default();
        Err(FnoxError::Config(format!(
            "Cannot save secret '{key}': the editor showed its `fnox sync` cache, and checking that against the source failed: {error}"
        )))
    }

    /// Read what `reference` names now, past any cache. This asks the provider itself,
    /// as the resolver would fall back to the environment variable.
    async fn read_source(
        config: &Config,
        profile: &[String],
        secret: &SecretConfig,
        reference: &str,
    ) -> Result<String> {
        let name = match secret.provider() {
            Some(name) => name.to_string(),
            None => config
                .get_default_provider(profile)?
                .ok_or_else(|| FnoxError::Config("No provider is set".to_string()))?,
        };
        let providers = config.get_providers(profile)?;
        let provider_config = providers
            .get(&name)
            .ok_or_else(|| FnoxError::Config(format!("Provider '{name}' not found")))?;
        let provider = get_provider_resolved(config, profile, &name, provider_config).await?;
        provider.refresh().await?;
        provider.get_secret(reference).await
    }

    /// `secrets` without each `default` that only backs up a stored value and refers
    /// to other secrets. A literal one needs nothing, so it stays.
    fn without_fallbacks(
        config: &Config,
        profile: &[String],
        secrets: &IndexMap<String, SecretConfig>,
    ) -> Result<IndexMap<String, SecretConfig>> {
        let providers = config.get_providers(profile)?;
        let default_provider = config.get_default_provider(profile).ok().flatten();
        let mut secrets = secrets.clone();
        for (key, secret) in secrets.iter_mut() {
            let provider = match &secret.sync {
                Some(sync) => Some(sync.provider.as_str()),
                None if secret.value().is_some() => {
                    secret.provider().or(default_provider.as_deref())
                }
                None => None,
            };
            if provider.is_some_and(|name| providers.contains_key(name))
                && !secret_resolver::interpolated_references(profile, key, secret).is_empty()
            {
                secret.default = None;
            }
        }
        Ok(secrets)
    }

    /// Resolve `batch` for one profile. Returns the values that providers may read
    /// their credentials from, and those to show, which are the full stored ones
    /// for the secrets in `entries`.
    async fn resolve_profile(
        config: &Config,
        credentials: &Credentials,
        profile: &[String],
        mut batch: IndexMap<String, SecretConfig>,
        entries: &[&SecretEntry],
    ) -> Result<(
        IndexMap<String, Option<String>>,
        IndexMap<String, Option<String>>,
    )> {
        // Saving replaces the full stored value, so that is what to show, not a
        // `json_path`/`line` selection of it
        let mut full_values = Vec::new();
        let mut selections = IndexMap::new();
        for entry in entries {
            if entry.is_overridden || entry.original_config.value().is_none() {
                continue;
            }
            let Some(secret) = batch
                .get(&entry.key)
                .filter(|secret| secret.json_path.is_some() || secret.line.is_some())
            else {
                continue;
            };
            let mut full = secret.clone();
            full.json_path = None;
            full.line = None;
            let mut all = batch.clone();
            all.insert(entry.key.clone(), full);
            let closure = secret_resolver::dependency_closure(
                config,
                profile,
                &all,
                std::slice::from_ref(&entry.key),
            )?;
            credentials.restore_initial(&closure);
            let value = Self::resolve_full_value(config, profile, &closure, &entry.key).await?;
            // A provider may take its credentials from the selection. One that fails is
            // left unset, as the user may be here to repair it.
            let selection = value.clone().and_then(|value| {
                secret_resolver::apply_post_processing(value, secret)
                    .inspect_err(|e| tracing::debug!("Secret '{}': {e}", entry.key))
                    .ok()
            });
            if let Some(selection) = &selection {
                env::set_var(&entry.key, selection);
            }
            selections.insert(entry.key.clone(), selection);
            full_values.push((entry.key.clone(), value));
        }
        batch.retain(|key, _| !selections.contains_key(key));
        credentials.restore_initial(&batch);
        let mut resolved = secret_resolver::resolve_secrets_batch_with_pre_resolved(
            config,
            profile,
            &batch,
            &selections,
        )
        .await?;
        let mut values = resolved.clone();
        values.extend(selections);
        resolved.extend(full_values);
        Ok((values, resolved))
    }

    /// Set the plaintext of every secret that stores a value in the edited
    /// file and is not overridden. One that stores none, say only a `default`,
    /// has nothing to show: writing its resolved value into the entry would
    /// store it on save.
    async fn resolve_file_secrets(
        &self,
        config: &Config,
        all_secrets: &mut [SecretEntry],
    ) -> Result<Credentials> {
        let mut credentials = Credentials::default();
        let names = config.profiles.values().flat_map(|p| p.secrets.keys());
        for key in config.secrets.keys().chain(names) {
            credentials.initial.insert(key.clone(), env::var_os(key));
        }
        // Everything the loaded config holds, which also sets the environment
        // variables that providers read their credentials from
        let tables = std::iter::once(("default", &config.secrets)).chain(
            config
                .profiles
                .iter()
                .map(|(name, profile)| (name.as_str(), &profile.secrets)),
        );
        let mut loaded: HashMap<&str, IndexMap<String, Option<String>>> = HashMap::new();
        for (profile_name, secrets) in tables {
            if secrets.is_empty() {
                continue;
            }
            tracing::debug!("Decrypting {} secrets", secrets.len());
            // In edit mode, override if_missing to "error" to get the actual error
            let batch: IndexMap<String, SecretConfig> = secrets
                .iter()
                .map(|(key, secret)| {
                    let mut secret = secret.clone();
                    secret.if_missing = Some(crate::config::IfMissing::Error);
                    (key.clone(), secret)
                })
                .collect();
            let profile_stack = vec![profile_name.to_string()];
            // Add the global and inherited secrets that these ones refer to in a
            // default or read provider credentials from, but nothing unrelated
            let mut effective =
                config.get_secrets_unvalidated(&profile_stack, Settings::get().no_defaults)?;
            for secret in effective.values_mut() {
                secret.if_missing = Some(crate::config::IfMissing::Error);
            }
            effective.extend(batch);
            let own_keys: Vec<String> = secrets.keys().cloned().collect();
            let batch =
                secret_resolver::dependency_closure(config, &profile_stack, &effective, &own_keys)?;
            let needed = Self::without_fallbacks(config, &profile_stack, &effective)?;
            let needed =
                secret_resolver::dependency_closure(config, &profile_stack, &needed, &own_keys)?;
            // What only a fallback refers to must not keep the editor from opening when
            // the stored values can be read. So if resolving everything fails, leave out
            // the secrets that only fallbacks refer to, then those fallbacks themselves,
            // which can also make a cycle.
            let mut attempts = Vec::new();
            if batch.len() > needed.len() {
                let mut fewer = batch.clone();
                fewer.retain(|key, _| needed.contains_key(key));
                attempts.push(fewer);
            }
            if needed
                .iter()
                .any(|(key, secret)| secret.default != effective[key].default)
            {
                attempts.push(needed);
            }
            let entries: Vec<&SecretEntry> = all_secrets
                .iter()
                .filter(|entry| entry.profile == profile_name)
                .collect();
            let mut result =
                Self::resolve_profile(config, &credentials, &profile_stack, batch, &entries).await;
            for attempt in attempts {
                let Err(e) = &result else {
                    break;
                };
                tracing::debug!("Resolving again with fewer fallbacks: {e}");
                result =
                    Self::resolve_profile(config, &credentials, &profile_stack, attempt, &entries)
                        .await;
            }
            let (values, resolved) = result?;
            credentials
                .resolved
                .insert(profile_name.to_string(), values);
            loaded.insert(profile_name, resolved);
        }

        for entry in all_secrets {
            if entry.is_overridden || entry.original_config.value().is_none() {
                continue;
            }
            entry.plaintext_value = loaded
                .get(entry.profile.as_str())
                .and_then(|resolved| resolved.get(&entry.key))
                .cloned()
                .flatten();
        }
        Ok(credentials)
    }

    /// Create a temporary file with decrypted secrets
    fn create_decrypted_temp_file(
        &self,
        doc: &DocumentMut,
        root_profile: &str,
        all_secrets: &[SecretEntry],
    ) -> Result<NamedTempFile> {
        let mut temp_file = tempfile::Builder::new()
            .suffix(".toml")
            .tempfile()
            .map_err(|e| FnoxError::Config(format!("Failed to create temporary file: {}", e)))?;

        // Set restrictive permissions (Unix only)
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = temp_file
                .as_file()
                .metadata()
                .map_err(|e| FnoxError::Config(format!("Failed to get file metadata: {}", e)))?
                .permissions();
            perms.set_mode(0o600);
            temp_file
                .as_file()
                .set_permissions(perms)
                .map_err(|e| FnoxError::Config(format!("Failed to set file permissions: {}", e)))?;
        }

        // Clone the document and replace encrypted values with plaintext
        let mut decrypted_doc = doc.clone();

        // Create a map of secrets by (profile, key) for quick lookup to avoid collisions
        let secrets_map: HashMap<_, _> = all_secrets
            .iter()
            .map(|s| ((s.profile.clone(), s.key.clone()), s))
            .collect();

        // Replace values in [secrets] section
        if let Some(secrets_table) = decrypted_doc
            .get_mut("secrets")
            .and_then(|item| item.as_table_mut())
        {
            self.replace_secrets_in_table(secrets_table, root_profile, &secrets_map)?;
        }

        // Replace values in [profiles.*] sections
        if let Some(profiles_table) = decrypted_doc
            .get_mut("profiles")
            .and_then(|item| item.as_table_mut())
        {
            for (profile_name, profile_item) in profiles_table.iter_mut() {
                if let Some(profile_table) = profile_item.as_table_mut()
                    && let Some(secrets_table) = profile_table
                        .get_mut("secrets")
                        .and_then(|item| item.as_table_mut())
                {
                    self.replace_secrets_in_table(secrets_table, profile_name.get(), &secrets_map)?;
                }
            }
        }

        // Add header comment
        let header = format!("{}{}", TEMP_FILE_HEADER, decrypted_doc);

        temp_file
            .write_all(header.as_bytes())
            .map_err(|e| FnoxError::Config(format!("Failed to write to temporary file: {}", e)))?;

        temp_file
            .flush()
            .map_err(|e| FnoxError::Config(format!("Failed to flush temporary file: {}", e)))?;

        Ok(temp_file)
    }

    /// Replace encrypted secret values with plaintext in a TOML table
    fn replace_secrets_in_table(
        &self,
        secrets_table: &mut Table,
        profile: &str,
        secrets_map: &HashMap<(String, String), &SecretEntry>,
    ) -> Result<()> {
        for (key, value) in secrets_table.iter_mut() {
            // `get()` is the bare name; `to_string()` would keep the quotes of a quoted key
            let lookup_key = (profile.to_string(), key.get().to_string());
            if let Some(secret_entry) = secrets_map.get(&lookup_key) {
                // Try inline table first (KEY = { provider = "...", value = "..." })
                if let Some(inline_table) = value.as_inline_table_mut() {
                    if let Some(plaintext) = &secret_entry.plaintext_value {
                        inline_table.insert("value", Value::from(plaintext.as_str()));
                    }
                } else if let Some(table) = value.as_table_mut() {
                    // Handle regular table format ([secrets.KEY])
                    if let Some(plaintext) = &secret_entry.plaintext_value {
                        table.insert("value", toml_edit::value(plaintext.as_str()));
                    }
                }

                // Note: We can't easily add inline comments to tables in toml_edit
                // The read-only status will be enforced when processing changes
            }
        }
        Ok(())
    }

    /// Re-encrypt secrets in the modified document
    /// This preserves all user edits (comments, formatting, non-secret config)
    ///
    /// With `checks`, only check that the changes can be saved, and store nothing.
    async fn reencrypt_secrets(
        &self,
        configs: EditConfigs<'_>,
        file_doc: &DocumentMut,
        modified_doc: &mut DocumentMut,
        all_secrets: &[SecretEntry],
        pending_sources: &mut Vec<(String, SecretConfig)>,
        mut checks: Option<&mut Vec<Destination>>,
    ) -> Result<()> {
        // Create a map of secrets by (profile, key) to avoid collisions
        let secrets_map: HashMap<_, _> = all_secrets
            .iter()
            .map(|s| ((s.profile.clone(), s.key.clone()), s))
            .collect();

        // Process [secrets] section
        if let Some(secrets_table) = modified_doc
            .get_mut("secrets")
            .and_then(|item| item.as_table_mut())
        {
            self.reencrypt_secrets_table(
                configs,
                file_doc.get("secrets").and_then(Item::as_table),
                secrets_table,
                configs.root_profile,
                &secrets_map,
                pending_sources,
                checks.as_deref_mut(),
            )
            .await?;
        }

        // Process [profiles.*] sections
        if let Some(profiles_table) = modified_doc
            .get_mut("profiles")
            .and_then(|item| item.as_table_mut())
        {
            // Collect profile names first to avoid borrow issues
            let profile_names: Vec<_> = profiles_table.iter().map(|(k, _)| k.to_string()).collect();

            for profile_name in profile_names {
                if let Some(profile_item) = profiles_table.get_mut(&profile_name)
                    && let Some(profile_table) = profile_item.as_table_mut()
                    && let Some(secrets_table) = profile_table
                        .get_mut("secrets")
                        .and_then(|item| item.as_table_mut())
                {
                    let file_table = file_doc
                        .get("profiles")
                        .and_then(|p| p.get(&profile_name))
                        .and_then(|p| p.get("secrets"))
                        .and_then(Item::as_table);
                    self.reencrypt_secrets_table(
                        configs,
                        file_table,
                        secrets_table,
                        &profile_name,
                        &secrets_map,
                        pending_sources,
                        checks.as_deref_mut(),
                    )
                    .await?;
                }
            }
        }

        Ok(())
    }

    /// Fail if the provider can't store `key` under `remote_key`, or if that would undo
    /// another change, as when two secrets select different parts of one entry
    async fn check_destination(
        destinations: &mut Vec<Destination>,
        config: &Config,
        profile: &[String],
        (provider_name, provider_config): (&str, &ProviderConfig),
        remote_key: &str,
        (key, plaintext): (&str, &str),
    ) -> Result<()> {
        let (provider, settings) =
            get_provider_and_settings(config, profile, provider_name, provider_config).await?;
        let capabilities = provider.capabilities();
        if capabilities.contains(&ProviderCapability::Encryption) {
            return Ok(());
        }
        if !capabilities.contains(&ProviderCapability::RemoteStorage) {
            return Err(FnoxError::Config(format!(
                "Cannot save secret '{key}': provider '{provider_name}' is read-only"
            )));
        }
        let target = provider.write_target(remote_key).await?;
        // Other credentials can mean another account, with entries of its own
        let credentials: Vec<_> = provider_config
            .env_dependencies()
            .iter()
            .map(env::var_os)
            .collect();
        let new = Destination {
            store: format!("{settings:?} {credentials:?}"),
            target,
            key: key.to_string(),
            plaintext: plaintext.to_string(),
        };
        let conflict = destinations.iter().find(|other| {
            (other.store == new.store || other.target.names_store && new.target.names_store)
                && other.target.overlaps(&new.target)
                && (other.target != new.target || other.plaintext != new.plaintext)
        });
        if let Some(other) = conflict {
            return Err(FnoxError::Config(format!(
                "Cannot save secrets '{}' and '{key}': both change '{}' in provider '{provider_name}', and one would undo the other. Change only one of them",
                other.key, remote_key
            )));
        }
        destinations.push(new);
        Ok(())
    }

    /// Re-encrypt secrets in a specific secrets table
    #[allow(clippy::too_many_arguments)]
    async fn reencrypt_secrets_table(
        &self,
        configs: EditConfigs<'_>,
        file_table: Option<&Table>,
        secrets_table: &mut Table,
        secret_profile: &str,
        secrets_map: &HashMap<(String, String), &SecretEntry>,
        pending_sources: &mut Vec<(String, SecretConfig)>,
        mut checks: Option<&mut Vec<Destination>>,
    ) -> Result<()> {
        let config = configs.edited;
        let profile_stack = vec![secret_profile.to_string()];
        // The edit may change which profiles this one inherits
        configs.credentials.apply(configs.saved, &profile_stack);
        // Collect keys first to avoid borrow issues when mutating
        let keys: Vec<_> = secrets_table.iter().map(|(k, _)| k.to_string()).collect();

        for key_str in keys {
            let lookup_key = (secret_profile.to_string(), key_str.clone());

            // Get the current value from the table
            let Some(value) = secrets_table.get_mut(&key_str) else {
                continue;
            };

            // Extract plaintext value and provider from the value
            let (plaintext, explicit_provider) = if let Some(inline_table) = value.as_inline_table()
            {
                let plaintext = inline_table.get("value").and_then(|v| v.as_str());
                let provider = inline_table.get("provider").and_then(|v| v.as_str());
                (plaintext, provider.map(String::from))
            } else if let Some(table) = value.as_table() {
                let plaintext = table.get("value").and_then(|v| v.as_str());
                let provider = table.get("provider").and_then(|v| v.as_str());
                (plaintext, provider.map(String::from))
            } else {
                continue;
            };

            // A retargeted `source` is refused even when the injected `value` was
            // dropped, which would otherwise skip the secret altogether
            if let Some(original) = secrets_map
                .get(&lookup_key)
                .and_then(|e| e.original_config.source.as_deref())
            {
                let edited = value
                    .as_inline_table()
                    .and_then(|t| t.get("source"))
                    .or_else(|| {
                        value
                            .as_table()
                            .and_then(|t| t.get("source"))
                            .and_then(|i| i.as_value())
                    })
                    .and_then(|v| v.as_str());
                if edited != Some(original) {
                    return Err(FnoxError::Config(format!(
                        "Cannot change `source` of secret '{key_str}' with `fnox edit`; use `fnox set --source` instead"
                    )));
                }
            }

            let edited_has_source = value
                .as_inline_table()
                .map(|t| t.contains_key("source"))
                .or_else(|| value.as_table().map(|t| t.contains_key("source")))
                .unwrap_or(false);
            let original_has_source = secrets_map
                .get(&lookup_key)
                .is_some_and(|e| e.original_config.source.is_some());
            if edited_has_source && !original_has_source {
                return Err(FnoxError::Config(format!(
                    "Cannot add `source` to secret '{key_str}' with `fnox edit`; use `fnox set --source` instead"
                )));
            }

            if plaintext.is_none()
                && let Some(original) = secrets_map
                    .get(&lookup_key)
                    .map(|e| &e.original_config)
                    .filter(|c| c.source.is_some())
                && explicit_provider.as_deref() != original.provider()
            {
                return Err(FnoxError::Config(format!(
                    "Cannot change the provider of source secret '{key_str}' without its value; keep the value so it can be re-encrypted"
                )));
            }

            // `read_only` holds if the config as opened sets it, which covers
            // other files, or if the edited file does. This comes before entries
            // without a value are skipped, since dropping the value or changing
            // the provider writes the secret too.
            //
            // Compare with and restore from the entry as the edited file writes it.
            let file_entry = file_table
                .and_then(|t| t.get(&key_str))
                .and_then(Item::as_table_like);
            let managed_externally = configs
                .opened
                .is_secret_read_only(&profile_stack, &key_str)?
                || configs
                    .saved
                    .is_secret_read_only(&profile_stack, &key_str)?;
            if managed_externally {
                let Some(file_entry) = file_entry else {
                    // A new entry may declare the secret, but not store a value
                    if plaintext.is_some() {
                        return Err(FnoxError::SecretReadOnly { key: key_str });
                    }
                    continue;
                };
                let stored = file_entry.get("value").and_then(|v| v.as_str());
                let value_unchanged = match plaintext {
                    // The editor showed the resolved value, or the stored one
                    // when nothing resolved
                    Some(plaintext) => {
                        let resolved = secrets_map
                            .get(&lookup_key)
                            .and_then(|e| e.plaintext_value.as_deref());
                        Some(plaintext) == resolved.or(stored)
                    }
                    // Nothing is missing if the file never held it inline
                    None => stored.is_none(),
                };
                let stored_provider = file_entry.get("provider").and_then(|v| v.as_str());
                if !value_unchanged || explicit_provider.as_deref() != stored_provider {
                    return Err(FnoxError::SecretReadOnly { key: key_str });
                }
                // Put back what the file held, dropping the value shown in the editor
                match stored {
                    Some(stored) => Self::set_secret_value(value, stored),
                    None => Self::clear_secret_value(value),
                }
                continue;
            }

            // An overridden entry was shown as written. Which provider a new
            // value would belong to depends on files this entry does not see,
            // so its value and provider stay as they are.
            if let Some(entry) = secrets_map.get(&lookup_key)
                && entry.is_overridden
            {
                let original = &entry.original_config;
                // A `source` value lives in its own file, never in the entry
                let written = original.value().filter(|_| original.source.is_none());
                if plaintext != written || explicit_provider.as_deref() != original.provider() {
                    return Err(FnoxError::Config(format!(
                        "Cannot change the value or provider of secret '{key_str}' while another file such as `fnox.local.toml` overrides it; remove the override first"
                    )));
                }
                continue;
            }

            let Some(plaintext) = plaintext else {
                continue;
            };

            // The edited entry decides, so changing `sensitive` and the value
            // together takes effect at once
            let sensitive = value
                .as_inline_table()
                .and_then(|t| t.get("sensitive"))
                .or_else(|| {
                    value
                        .as_table()
                        .and_then(|t| t.get("sensitive"))
                        .and_then(|i| i.as_value())
                })
                .and_then(|v| v.as_bool());
            let options = WriteOptions {
                sensitive: sensitive.unwrap_or(true),
            };

            let has_source = value
                .as_inline_table()
                .map(|t| t.contains_key("source"))
                .or_else(|| value.as_table().map(|t| t.contains_key("source")))
                .unwrap_or(false);
            let from_source = has_source
                && secrets_map
                    .get(&lookup_key)
                    .is_some_and(|e| e.original_config.source.is_some());
            if has_source && !from_source && secrets_map.contains_key(&lookup_key) {
                return Err(FnoxError::Config(format!(
                    "Cannot add `source` to existing secret '{key_str}' with `fnox edit`; use `fnox set --source` instead"
                )));
            }
            if from_source {
                let edited = value
                    .as_inline_table()
                    .and_then(|t| t.get("source"))
                    .or_else(|| {
                        value
                            .as_table()
                            .and_then(|t| t.get("source"))
                            .and_then(|i| i.as_value())
                    })
                    .and_then(|v| v.as_str());
                let original = secrets_map
                    .get(&lookup_key)
                    .and_then(|e| e.original_config.source.as_deref());
                if edited != original {
                    return Err(FnoxError::Config(format!(
                        "Cannot change `source` of secret '{key_str}' with `fnox edit`; use `fnox set --source` instead"
                    )));
                }
            }

            // Check if this is an existing secret or a new one
            if let Some(secret_entry) = secrets_map.get(&lookup_key) {
                // The editor showed the plaintext, or left the stored value when
                // nothing resolved (say, `--if-missing warn`)
                let shown = secret_entry
                    .plaintext_value
                    .as_deref()
                    .or_else(|| secret_entry.original_config.value());
                // Existing secret - check if read-only
                if secret_entry.is_read_only {
                    // Verify it wasn't changed
                    if Some(plaintext) != shown {
                        return Err(FnoxError::Config(format!(
                            "Cannot modify read-only secret '{}' from provider '{}'",
                            key_str,
                            secret_entry
                                .provider_name
                                .as_ref()
                                .unwrap_or(&"unknown".to_string())
                        )));
                    }
                    // Read-only and unchanged - restore original encrypted value
                    if from_source {
                        Self::clear_secret_value(value);
                    } else if let Some(original_value) = secret_entry.original_config.value() {
                        Self::set_secret_value(value, original_value);
                    }
                    continue;
                }

                // Check if the value or provider changed
                // Compare explicit provider fields (not resolved provider names)
                // to avoid false positives when secrets use default provider
                let value_changed = Some(plaintext) != shown;
                let provider_changed =
                    explicit_provider.as_deref() != secret_entry.original_config.provider();

                if !value_changed && !provider_changed {
                    // Nothing changed - restore original encrypted value to avoid version control churn
                    if from_source {
                        Self::clear_secret_value(value);
                    } else if let Some(original_value) = secret_entry.original_config.value() {
                        Self::set_secret_value(value, original_value);
                    }
                    continue;
                }

                // Re-encrypting the stored value would encrypt it a second time
                if !value_changed
                    && secret_entry.plaintext_value.is_none()
                    && secret_entry.provider_name.is_some()
                {
                    return Err(FnoxError::Config(format!(
                        "Cannot change the provider of secret '{key_str}' while its value is not decrypted; enter a new value as well"
                    )));
                }

                // Value or provider changed - re-encrypt
                // If explicit provider is set, use it; otherwise use default provider for this secret's profile
                tracing::debug!("Secret '{}' changed, re-encrypting", key_str);
                if checks.is_some() && secret_entry.original_config.sync.is_some() {
                    configs.credentials.apply(configs.opened, &profile_stack);
                    Self::check_sync_cache(
                        configs,
                        &profile_stack,
                        &key_str,
                        &secret_entry.original_config,
                        secret_entry.plaintext_value.as_deref(),
                    )
                    .await?;
                    configs.credentials.apply(configs.saved, &profile_stack);
                }
                let provider_to_use = if let Some(ref prov) = explicit_provider {
                    Some(prov.clone())
                } else {
                    config.get_default_provider(&profile_stack)?
                };
                let encrypted_value = if let Some(provider_name) = provider_to_use {
                    let providers = config.get_providers(&profile_stack)?;
                    if let Some(provider_config) = providers.get(&provider_name) {
                        // The stored value of a remote secret names the entry that holds it.
                        // Another provider has its own entries, so there the name starts over.
                        let keeps_entry = Self::names_entry_in(
                            configs.before,
                            &profile_stack,
                            &secret_entry.original_config,
                            &provider_name,
                            provider_config,
                        )
                        .await;
                        let remote_key = secret_entry
                            .original_config
                            .value()
                            .filter(|_| keeps_entry)
                            .unwrap_or(&key_str);
                        if let Some(destinations) = checks.as_deref_mut() {
                            Self::check_destination(
                                destinations,
                                config,
                                &profile_stack,
                                (&provider_name, provider_config),
                                remote_key,
                                (&key_str, plaintext),
                            )
                            .await?;
                            continue;
                        }
                        let provider = get_provider_resolved(
                            config,
                            &profile_stack,
                            &provider_name,
                            provider_config,
                        )
                        .await?;
                        provider
                            .put_secret_with_options(remote_key, plaintext, options)
                            .await?
                    } else {
                        return Err(FnoxError::Config(format!(
                            "Provider '{}' not found for secret '{}'",
                            provider_name, key_str
                        )));
                    }
                } else {
                    plaintext.to_string()
                };

                // The cache would keep hiding the new value, as in `fnox set`
                if let Some(table) = value.as_table_like_mut() {
                    table.remove("sync");
                }

                if from_source {
                    // The ciphertext goes to the secret's source file, not the config
                    let mut stored = secret_entry.original_config.clone();
                    stored.set_value(Some(encrypted_value));
                    pending_sources.push((key_str.clone(), stored));
                    Self::clear_secret_value(value);
                } else {
                    Self::set_secret_value(value, &encrypted_value);
                }
            } else {
                if has_source {
                    return Err(FnoxError::Config(format!(
                        "Secret '{key_str}' is new and sets `source`; add it with `fnox set --source`"
                    )));
                }
                // New secret added by user
                tracing::debug!("New secret '{}' detected, encrypting", key_str);

                // Determine provider to use (from this secret's profile)
                let provider_name = if let Some(prov) = explicit_provider {
                    prov
                } else if let Some(default_prov) = config.get_default_provider(&profile_stack)? {
                    default_prov
                } else {
                    // No provider - keep as plaintext
                    if checks.is_none() {
                        tracing::warn!(
                            "No provider specified for new secret '{}', storing as plaintext",
                            key_str
                        );
                    }
                    continue;
                };

                // Encrypt with the provider from this secret's profile
                let providers = config.get_providers(&profile_stack)?;
                let Some(provider_config) = providers.get(&provider_name) else {
                    return Err(FnoxError::Config(format!(
                        "Provider '{}' not found for new secret '{}'",
                        provider_name, key_str
                    )));
                };

                if let Some(destinations) = checks.as_deref_mut() {
                    Self::check_destination(
                        destinations,
                        config,
                        &profile_stack,
                        (&provider_name, provider_config),
                        &key_str,
                        (&key_str, plaintext),
                    )
                    .await?;
                    continue;
                }
                let provider =
                    get_provider_resolved(config, &profile_stack, &provider_name, provider_config)
                        .await?;
                let encrypted_value = provider
                    .put_secret_with_options(&key_str, plaintext, options)
                    .await?;

                Self::set_secret_value(value, &encrypted_value);
            }
        }

        Ok(())
    }

    /// Remove the value field of a secret that keeps its value in a source file
    fn clear_secret_value(item: &mut toml_edit::Item) {
        if let Some(inline_table) = item.as_inline_table_mut() {
            inline_table.remove("value");
        } else if let Some(table) = item.as_table_mut() {
            table.remove("value");
        }
    }

    /// Helper to set the value field in a secret (handles both inline table and table formats)
    fn set_secret_value(item: &mut toml_edit::Item, value: &str) {
        if let Some(inline_table) = item.as_inline_table_mut() {
            inline_table.insert("value", Value::from(value));
        } else if let Some(table) = item.as_table_mut() {
            table.insert("value", toml_edit::value(value));
        }
    }

    /// Strip the temporary file header that was added for user reference
    fn strip_temp_header(content: &str) -> String {
        // Only strip if the content starts with our exact header
        // This avoids accidentally removing user comments that happen to match patterns
        content
            .strip_prefix(TEMP_FILE_HEADER)
            .unwrap_or(content)
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_editor_command_into_program_and_args() {
        let (program, args) = EditCommand::split_editor_command("code --wait").unwrap();
        assert_eq!(program, "code");
        assert_eq!(args, ["--wait"]);

        let quoted = if cfg!(windows) {
            r#"vim -n -c "set ft=toml""#
        } else {
            "vim -n -c 'set ft=toml'"
        };
        let (program, args) = EditCommand::split_editor_command(quoted).unwrap();
        assert_eq!(program, "vim");
        assert_eq!(args, ["-n", "-c", "set ft=toml"]);
    }

    #[test]
    fn windows_split_keeps_backslashes_and_honors_quotes() {
        assert_eq!(
            split_windows_words(r#"C:\Tools\Vim\vim.exe -n"#).unwrap(),
            [r"C:\Tools\Vim\vim.exe", "-n"]
        );
        assert_eq!(
            split_windows_words(r#""C:\Program Files\Code\code.exe" --wait"#).unwrap(),
            [r"C:\Program Files\Code\code.exe", "--wait"]
        );
    }

    #[test]
    fn rejects_unbalanced_quotes_in_editor_command() {
        let unbalanced = if cfg!(windows) {
            r#"vim "oops"#
        } else {
            "vim 'oops"
        };
        assert!(EditCommand::split_editor_command(unbalanced).is_err());
    }
}
