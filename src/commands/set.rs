use crate::commands::Cli;
use crate::config::{self, Config, IfMissing};
use crate::error::{FnoxError, Result};
use crate::generate::{self, GenerateKind};
use crate::providers::{ProviderCapability, WriteOptions};
use fnox_core::expiry::Expires;
use std::io::IsTerminal;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Value of `--env`: where the secret is injected as an environment variable
#[derive(Clone, Copy, Debug, PartialEq, Eq, usage_rs::ValueEnum)]
pub enum EnvFlag {
    /// Shell integration and `fnox exec`
    True,
    /// Only `fnox exec` subprocesses
    Exec,
    /// Never injected; only `fnox get`
    False,
}

impl From<EnvFlag> for config::EnvMode {
    fn from(flag: EnvFlag) -> Self {
        match flag {
            EnvFlag::True => Self::Shell,
            EnvFlag::Exec => Self::Exec,
            EnvFlag::False => Self::Never,
        }
    }
}

/// Resolve a remote key without carrying a reference across providers. As in a
/// read, `default_provider` holds the value of a secret that names no provider.
fn resolve_remote_key_name<'a>(
    key: &'a str,
    key_name: Option<&'a str>,
    existing_secret: Option<&'a config::SecretConfig>,
    default_provider: Option<&str>,
    provider_name: &str,
) -> &'a str {
    key_name
        .or_else(|| {
            existing_secret
                .filter(|secret| secret.provider().or(default_provider) == Some(provider_name))
                .and_then(config::SecretConfig::value)
        })
        .unwrap_or(key)
}

/// What `SetCommand::store_at` wrote
pub(crate) struct Stored {
    pub write_profile: String,
    pub secret: config::SecretConfig,
    pub generated: Option<String>,
    /// The `expires` date kept with a new value, when it is already due
    pub stale_expires: Option<Expires>,
}

impl Stored {
    /// The reminder to record a new `expires` date, when the value just stored
    /// in `target` kept a date that is already due
    pub fn expires_reminder(&self, key: &str, target: &Path) -> Option<String> {
        self.stale_expires
            .map(|expires| expires_reminder(key, expires, &self.write_profile, target))
    }
}

/// Name the profile and config that were just written, so following the hint
/// updates this entry and not another one
fn expires_reminder(key: &str, expires: Expires, write_profile: &str, target: &Path) -> String {
    format!(
        "{key} still records expires = {expires} from the old value; record the new value's date with `{}`",
        set_command(key, write_profile, target, "<date>")
    )
}

/// `fnox set KEY --expires DATE` with the flags that write `write_profile`'s
/// entry in `target`, run from the current directory
pub(crate) fn set_command(key: &str, write_profile: &str, target: &Path, date: &str) -> String {
    use crate::shell::posix_quote;
    let mut command = "fnox".to_string();
    // A bare command writes the default profile only when FNOX_PROFILE selects
    // no other; `Settings` would also count this process's own `-P`
    let bare = &*crate::env::FNOX_PROFILE;
    let selects_default = bare.is_empty() || *bare == ["default"];
    if write_profile != "default" || !selects_default {
        command.push_str(&format!(" -P {}", posix_quote(write_profile)));
    }
    if target == Config::global_config_path() {
        command.push_str(" set -g");
    } else {
        let default_target = local_target_path(
            Path::new(config::DEFAULT_CONFIG_FILENAME),
            &[write_profile.to_string()],
            Some(write_profile),
            false,
        );
        if default_target.ok().as_deref() != Some(target) {
            let cwd = std::env::current_dir().unwrap_or_default();
            let shown = target.strip_prefix(&cwd).unwrap_or(target);
            command.push_str(&format!(" -c {}", posix_quote(&shown.to_string_lossy())));
        }
        command.push_str(" set");
    }
    command.push_str(&format!(" {} --expires {date}", posix_quote(key)));
    command
}

/// The project config file `fnox set` writes to without `--global`.
///
/// `config_arg` is the `--config` value: the default name searches the current
/// directory for the write profile's file, and any other value is that file.
/// With `walk_up`, a directory without a config of its own uses the nearest
/// parent's instead.
pub(crate) fn local_target_path(
    config_arg: &Path,
    profile: &[String],
    write_profile: Option<&str>,
    walk_up: bool,
) -> Result<PathBuf> {
    let current_dir = std::env::current_dir()
        .map_err(|e| FnoxError::Config(format!("Failed to get current directory: {}", e)))?;
    // Only use auto-detection when --config is the clap default ("fnox.toml").
    // Any other value means the user explicitly chose a config file.
    if config_arg == Path::new(config::DEFAULT_CONFIG_FILENAME) {
        let write_profile = Config::resolve_write_profile(profile, write_profile)?;
        Ok(find_default_config(
            &current_dir,
            profile,
            &write_profile,
            walk_up,
        ))
    } else {
        Ok(current_dir.join(config_arg))
    }
}

/// The config file in `dir` that write commands target for `write_profile`,
/// searching parent directories too when `walk_up` is set.
pub(crate) fn find_default_config(
    dir: &Path,
    active: &[String],
    write_profile: &str,
    walk_up: bool,
) -> PathBuf {
    if walk_up {
        config::find_local_config_walk_up(dir, active, write_profile)
    } else {
        config::find_local_config(dir, &[write_profile.to_string()])
    }
}

/// The provider `fnox set` stores a value with: `explicit`, else the secret's
/// current provider, else `default_provider`. `None` means plain text.
pub(crate) fn storage_provider(
    config: &Config,
    write_profile: &str,
    explicit: Option<&str>,
    effective_secret: Option<&config::SecretConfig>,
) -> Result<Option<String>> {
    if let Some(provider) = explicit.or_else(|| effective_secret.and_then(|s| s.provider())) {
        return Ok(Some(provider.to_string()));
    }
    config.get_default_provider(&[write_profile.to_string()])
}

/// Whether a provider keeps a new value out of the config in plain text, by
/// encrypting it or storing it remotely
pub(crate) fn stores_securely(
    provider_config: &config::ProviderConfig,
    capabilities: &[ProviderCapability],
) -> bool {
    // The plain provider reports Encryption but stores values as they are
    !matches!(provider_config, config::ProviderConfig::Plain { .. })
        && (capabilities.contains(&ProviderCapability::Encryption)
            || capabilities.contains(&ProviderCapability::RemoteStorage))
}

/// Return whether a loaded secret came from the table this command will update.
fn secret_belongs_to_target(
    secret: &config::SecretConfig,
    target_path: &Path,
    write_profile: &str,
) -> bool {
    if secret.source_path.as_deref() != Some(target_path) {
        return false;
    }

    if write_profile == "default" {
        !secret.source_is_profile
    } else {
        secret.source_profile.as_deref() == Some(write_profile)
    }
}

/// Whether writing `key` to `write_profile` in `target` must be refused: the
/// active config protects it, or the file that receives the write does
pub(crate) fn is_write_refused(
    config: &Config,
    active: &[String],
    write_profile: &str,
    target: &Path,
    key: &str,
) -> Result<bool> {
    Ok(
        config.is_secret_write_protected(active, write_profile, key)?
            || config.target_protects_secret(target, write_profile, key)?,
    )
}

/// Store a secret and add it to the config
///
/// Stores the value with a provider and records KEY in the config file in the
/// current directory, or the global config with `--global`. With an encryption
/// provider such as age, the ciphertext goes in the config. With a remote
/// provider such as 1Password or AWS Secrets Manager, the value is written to
/// the provider and the config records its key there. With no provider, the
/// value is stored in plain text.
///
/// The provider is `--provider`, else the secret's current provider, else
/// `default_provider`. When you omit VALUE, fnox reads piped stdin (trimming
/// surrounding whitespace) or prompts with hidden input. `--from-file` reads a
/// file verbatim, including trailing newlines. Passing only `--description`,
/// `--default`, or `--if-missing` updates those settings without asking for a
/// value.
#[derive(Debug, usage_rs::Args)]
#[usage(alias("s"))]
#[usage(
    example(
        "fnox set DATABASE_URL",
        header = "Prompt for a value with hidden input"
    ),
    example(
        "fnox set API_TOKEN --provider op",
        header = "Store a value with a specific provider"
    ),
    example(
        "fnox set SSH_KEY --from-file ~/.ssh/id_ed25519",
        header = "Store a file's contents verbatim"
    ),
    example(
        "printf '%s' \"$TOKEN\" | fnox set API_TOKEN",
        header = "Read the value from stdin"
    ),
    example(
        "fnox set API_TOKEN --generate --length 48",
        header = "Generate and store a random value"
    ),
    example(
        "fnox -P staging set DATABASE_URL",
        header = "Write to the staging profile"
    ),
    after_long_help = "See also:\n- Quick start: https://fnox.jdx.dev/guide/quick-start\n- Configuration reference: https://fnox.jdx.dev/reference/configuration"
)]
pub struct SetCommand {
    /// Secret name, used as the environment variable name
    pub key: Option<String>,

    /// Value to store; omit to read stdin or prompt
    ///
    /// A value passed as an argument appears in shell history and process
    /// listings. Prefer stdin or the prompt for sensitive values.
    pub value: Option<String>,

    /// Description to record with the secret
    #[usage(short = 'd', long)]
    pub description: Option<String>,

    /// Write to the global config file (`~/.config/fnox/config.toml`)
    #[usage(short = 'g', long)]
    pub global: bool,

    /// Name to store the value under at a remote provider (default: KEY)
    #[usage(short = 'k', long)]
    pub key_name: Option<String>,

    /// Show what would be written without storing anything
    #[usage(short = 'n', long)]
    pub dry_run: bool,

    /// Provider to store the value with (default: the secret's current provider,
    /// then `default_provider`)
    #[usage(short = 'p', long)]
    pub provider: Option<String>,

    /// Write the secret to a temporary file and set the variable to its path: `true` or `false`
    #[usage(long)]
    pub as_file: Option<bool>,

    /// Base64-encode the value before storing it
    ///
    /// Use this to store binary data, such as a keystore read with `--from-file`
    /// or piped on stdin. Without it, the value must be valid UTF-8.
    #[usage(long)]
    pub base64_encode: bool,

    /// Sliding daemon-cache TTL, such as `5m`; each read restarts it
    #[usage(long, value_name = "DURATION")]
    pub cache_ttl: Option<String>,

    /// Whether the per-user daemon may cache this secret: `true` or `false`
    #[usage(long)]
    pub daemon_cache: Option<bool>,

    /// Fallback value to use when the secret cannot be resolved
    #[usage(long)]
    pub default: Option<String>,

    /// Where the secret is injected as an environment variable: `true`, `exec` or `false`
    ///
    /// `exec` limits it to `fnox exec` subprocesses and keeps it out of the
    /// interactive shell. `false` leaves it to `fnox get`.
    #[usage(long, value_enum)]
    pub env: Option<EnvFlag>,

    /// Day the new value stops working, such as a token's expiration date
    ///
    /// A date like 2027-03-01. `fnox check`, `fnox list` and `fnox tui` warn as
    /// it nears, 14 days ahead unless the config sets `expires_warn_days`.
    #[usage(long, value_name = "DATE")]
    pub expires: Option<String>,

    /// Store a file under the path it belongs at, instead of a secret
    ///
    /// Reads the current content of PATH (or `--from-file`) and records it under
    /// `[files]` in the global config, keyed by PATH. A file is never an
    /// environment variable; `fnox files write` puts it back at PATH.
    #[usage(long, conflicts = "key", value_hint = usage_rs::ValueHint::FilePath)]
    pub file: Option<PathBuf>,

    /// Replace an existing secret when generating
    #[usage(long, requires = "generate")]
    pub force: bool,

    /// Read the value from a file, verbatim (UTF-8 text, or any bytes with `--base64-encode`)
    #[usage(
        long,
        conflicts = "value",
        value_hint = usage_rs::ValueHint::FilePath
    )]
    pub from_file: Option<PathBuf>,

    /// Generate a random value instead of reading one
    ///
    /// Uses the OS random number generator. The value is stored through the
    /// normal provider path and is not printed unless you pass `--show`.
    /// Refuses to replace an existing secret unless you pass `--force`.
    #[usage(long, conflicts = "value", conflicts = "from_file")]
    pub generate: bool,

    /// Kind of value `--generate` creates
    #[usage(long, value_enum, default_value_t = GenerateKind::Password, default = "password", requires = "generate")]
    pub generate_type: GenerateKind,

    /// What to do when the secret cannot be resolved: `error`, `warn`, or `ignore`
    #[usage(long, value_enum)]
    pub if_missing: Option<IfMissing>,

    /// Path to extract from a JSON value, such as `nested.key`
    #[usage(long, conflicts = "line")]
    pub json_path: Option<String>,

    /// Length in characters of a generated value (default: 32; ignored for uuid; base64 cannot be 1 more than a multiple of 4)
    #[usage(long, requires = "generate")]
    pub length: Option<usize>,

    /// 1-indexed line of the value to use
    #[usage(long)]
    pub line: Option<usize>,

    /// Daemon-cache entry limit counted from storage, such as `1h`; reads never extend it
    #[usage(long, value_name = "DURATION")]
    pub max_cache_ttl: Option<String>,

    /// Open the secret's URL in a browser, then prompt for the new value
    ///
    /// Needs an interactive terminal and a `url` on the secret (or `--url`). The
    /// URL is printed before the browser opens, so you can open it yourself over
    /// SSH. Without a URL, fnox warns and still prompts for the value.
    #[usage(
        long,
        conflicts = "value",
        conflicts = "from_file",
        conflicts = "generate"
    )]
    pub open: bool,

    /// Mark the secret as managed outside fnox, so `set` and `edit` refuse to write it: `true` or `false`
    #[usage(long)]
    pub read_only: Option<bool>,

    /// Whether redacted output hides this secret: `true` or `false`
    ///
    /// Recorded with the secret. With `non_sensitive_as_string` on an `aws-ps`
    /// provider, `false` also stores the next value as a `String` parameter.
    #[usage(long)]
    pub sensitive: Option<bool>,

    /// Print the generated value after storing it
    #[usage(long, requires = "generate")]
    pub show: bool,

    /// Keep the stored ciphertext in this file instead of in the config
    ///
    /// The path is relative to the directory of the config that holds the entry
    /// (the global config directory with `--file`) and cannot leave it. Without
    /// `--file` it needs an encryption provider such as age.
    #[usage(long)]
    pub source: Option<String>,

    /// Page where a new value can be created (http or https)
    ///
    /// Recorded with the secret, shown by `fnox list`, and opened by `--open`.
    #[usage(long)]
    pub url: Option<String>,
}

impl SetCommand {
    /// `fnox set KEY VALUE` with every flag left off, for callers that already
    /// hold the value, such as `fnox tui`
    pub(crate) fn with_value(key: &str, value: String) -> Self {
        Self {
            key: Some(key.to_string()),
            value: Some(value),
            description: None,
            url: None,
            expires: None,
            open: false,
            global: false,
            key_name: None,
            dry_run: false,
            provider: None,
            base64_encode: false,
            default: None,
            file: None,
            force: false,
            from_file: None,
            generate: false,
            generate_type: GenerateKind::Password,
            if_missing: None,
            length: None,
            show: false,
            sensitive: None,
            source: None,
            as_file: None,
            max_cache_ttl: None,
            daemon_cache: None,
            cache_ttl: None,
            env: None,
            json_path: None,
            line: None,
            read_only: None,
        }
    }

    /// `--expires`, checked before anything is written
    fn expires(&self) -> Result<Option<Expires>> {
        self.expires
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(FnoxError::Config)
    }

    /// Check the per-secret field flags before anything is written
    fn validate_fields(&self) -> Result<()> {
        if self.line == Some(0) {
            return Err(FnoxError::Config("--line starts at 1".into()));
        }
        if self.line.is_some_and(|line| i64::try_from(line).is_err()) {
            return Err(FnoxError::Config(
                "--line is too large to store in the config".into(),
            ));
        }
        if self.json_path.as_deref().is_some_and(str::is_empty) {
            return Err(FnoxError::Config("--json-path must not be empty".into()));
        }
        for (flag, ttl) in [
            ("--cache-ttl", &self.cache_ttl),
            ("--max-cache-ttl", &self.max_cache_ttl),
        ] {
            if let Some(ttl) = ttl {
                crate::daemon::parse_duration(ttl)
                    .map_err(|e| FnoxError::Config(format!("{flag}: {e}")))?;
            }
        }
        Ok(())
    }

    /// The secret name; `run_at` checks that it is set before anything reads it
    fn key(&self) -> &str {
        self.key.as_deref().unwrap_or_default()
    }

    /// `fnox set --file PATH`
    async fn run_file(&self, cli: &Cli, config: &Config, path: &Path) -> Result<()> {
        let unsupported = [
            ("VALUE", self.value.is_some()),
            ("--generate", self.generate),
            ("--base64-encode", self.base64_encode),
            ("--default", self.default.is_some()),
            ("--if-missing", self.if_missing.is_some()),
            ("--url", self.url.is_some()),
            ("--expires", self.expires.is_some()),
            ("--sensitive", self.sensitive.is_some()),
            ("--open", self.open),
            ("--as-file", self.as_file.is_some()),
            ("--cache-ttl", self.cache_ttl.is_some()),
            ("--max-cache-ttl", self.max_cache_ttl.is_some()),
            ("--daemon-cache", self.daemon_cache.is_some()),
            ("--env", self.env.is_some()),
            ("--json-path", self.json_path.is_some()),
            ("--line", self.line.is_some()),
            ("--read-only", self.read_only.is_some()),
        ];
        if let Some((flag, _)) = unsupported.iter().find(|(_, set)| *set) {
            return Err(FnoxError::Config(format!(
                "{flag} does not apply to --file; a file is stored as it is"
            )));
        }
        crate::commands::files::set_file(
            cli,
            config,
            path,
            self.from_file.as_deref(),
            crate::commands::files::PutOptions {
                provider: self.provider.clone(),
                source: self.source.clone(),
                key_name: self.key_name.clone(),
                description: self.description.clone(),
                dry_run: self.dry_run,
            },
        )
        .await
    }

    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        if let Some(path) = &self.file {
            return self.run_file(cli, &config, path).await;
        }
        let target_path = if self.global {
            Config::global_config_path()
        } else {
            let profile = Config::get_profiles(cli.profile.as_slice());
            local_target_path(
                &cli.config,
                &profile,
                cli.write_profile.as_deref(),
                cli.walk_up,
            )?
        };
        self.run_at(cli, config, target_path).await
    }

    /// Store the secret in `target_path` instead of the file `run` would pick
    pub async fn run_at(&self, cli: &Cli, config: Config, target_path: PathBuf) -> Result<()> {
        let profile = Config::get_profiles(cli.profile.as_slice());
        let stored = self
            .store_at(
                config,
                &profile,
                cli.write_profile.as_deref(),
                &target_path,
                false,
            )
            .await?;
        self.report(&stored, &target_path);
        Ok(())
    }

    /// Store the secret in `target_path` without printing anything.
    ///
    /// `profile` is the active profile list, as `Config::get_profiles` returns
    /// it. With `require_provider`, a value that would be stored in plain text
    /// (no provider, or one that neither encrypts nor stores remotely) is
    /// refused instead.
    pub(crate) async fn store_at(
        &self,
        mut config: Config,
        profile: &[String],
        write_profile: Option<&str>,
        target_path: &Path,
        require_provider: bool,
    ) -> Result<Stored> {
        if self.key.is_none() {
            return Err(FnoxError::Config(
                "Provide a secret name, or --file PATH to store a file".into(),
            ));
        }
        config::validate_secret_name(self.key())?;

        let write_profile = Config::resolve_write_profile(profile, write_profile)?;
        tracing::debug!(
            "Setting secret '{}' in profile '{}'",
            self.key(),
            write_profile
        );

        let write_profile_stack = vec![write_profile.clone()];

        // Check if we're only setting metadata (no actual secret value)
        let has_metadata = self.description.is_some()
            || self.url.is_some()
            || self.expires.is_some()
            || self.if_missing.is_some()
            || self.sensitive.is_some()
            || self.default.is_some()
            || self.as_file.is_some()
            || self.cache_ttl.is_some()
            || self.max_cache_ttl.is_some()
            || self.daemon_cache.is_some()
            || self.env.is_some()
            || self.json_path.is_some()
            || self.line.is_some()
            || self.read_only.is_some();
        self.validate_fields()?;
        if let Some(url) = &self.url {
            config::validate_secret_url(url).map_err(FnoxError::Config)?;
        }
        let expires = self.expires()?;

        if self.open && (!std::io::stdin().is_terminal() || fnox_core::env::is_non_interactive()) {
            return Err(FnoxError::Config(
                "--open needs an interactive terminal to prompt for the new value".into(),
            ));
        }

        // Refuse a read-only secret before asking for its value. Only changes to
        // metadata, which leave the value and where it is stored alone, pass.
        let read_only =
            is_write_refused(&config, profile, &write_profile, target_path, self.key())?;
        let writes_value = !has_metadata
            || self.value.is_some()
            || self.generate
            || self.from_file.is_some()
            || self.open
            || self.provider.is_some()
            || self.key_name.is_some()
            || self.source.is_some();
        if read_only && writes_value {
            return Err(FnoxError::SecretReadOnly {
                key: self.key().to_string(),
            });
        }

        // Get the secret value if provided. It stays bytes until it is encoded below,
        // so `--base64-encode` can store binary data read from a file or stdin.
        let mut generated: Option<String> = None;
        let secret_value: Option<Vec<u8>> = if self.generate {
            let value = generate::generate(
                self.generate_type,
                self.length.unwrap_or(generate::DEFAULT_LENGTH),
            )?;
            generated = Some(value.clone());
            Some(value.into_bytes())
        } else if let Some(ref path) = self.from_file {
            Some(
                std::fs::read(path).map_err(|source| FnoxError::SecretFileReadFailed {
                    path: path.clone(),
                    source,
                })?,
            )
        } else if let Some(ref v) = self.value {
            // Value provided as argument
            Some(v.clone().into_bytes())
        } else if !std::io::stdin().is_terminal() {
            // Read from stdin if piped
            tracing::debug!("Reading secret value from stdin");
            let mut buffer = Vec::new();
            io::stdin()
                .read_to_end(&mut buffer)
                .map_err(|source| FnoxError::StdinReadFailed { source })?;
            // Text is trimmed as it always was; binary data being base64-encoded is
            // kept byte for byte, even when it happens to be valid UTF-8
            let value = if self.base64_encode && super::get::as_text(&buffer).is_none() {
                buffer
            } else {
                match std::str::from_utf8(&buffer) {
                    Ok(text) => text.trim().as_bytes().to_vec(),
                    Err(_) => buffer,
                }
            };
            if value.is_empty() && has_metadata && self.key_name.is_none() {
                // Nothing piped and only metadata is being set
                None
            } else {
                Some(value)
            }
        } else if has_metadata
            && !self.open
            && self.key_name.is_none()
            && (read_only
                || fnox_core::env::is_non_interactive()
                || config
                    .get_secret(&write_profile_stack, self.key())?
                    .is_some()
                || Config::target_has_secret(self.key(), &write_profile, target_path)?)
        {
            // Only metadata is being set on a secret that already exists (or the
            // run is non-interactive, so there is nobody to ask), so no value is
            // needed (`--open` always asks for a value, even alongside
            // `--url` or `--description`). A new secret still gets the prompt.
            None
        } else {
            // Interactive terminal - prompt for value
            if self.open {
                self.open_secret_url(&config, &write_profile_stack, profile)?;
            }
            let value = demand::Input::new("Enter secret value")
                .prompt("Secret value: ")
                .password(true)
                .run()
                .map_err(|e| FnoxError::Config(format!("Failed to read input: {}", e)))?;
            Some(value.into_bytes())
        };

        // A value piped in alongside metadata
        if read_only && secret_value.is_some() {
            return Err(FnoxError::SecretReadOnly {
                key: self.key().to_string(),
            });
        }

        // Check if secret should be base64 encoded; otherwise it has to be text
        let secret_value = secret_value
            .map(|bytes| {
                if self.base64_encode {
                    Ok(data_encoding::BASE64.encode(&bytes))
                } else {
                    String::from_utf8(bytes).map_err(|_| {
                        FnoxError::Config(format!(
                            "The value for '{}' is not valid UTF-8; pass --base64-encode to store binary data",
                            self.key()
                        ))
                    })
                }
            })
            .transpose()?;

        let effective_secret = config
            .get_secret(&write_profile_stack, self.key())?
            .cloned();
        let existing_secret = effective_secret
            .as_ref()
            .filter(|secret| secret_belongs_to_target(secret, target_path, &write_profile))
            .cloned();

        if self.generate
            && !self.force
            && (effective_secret.is_some()
                || Config::target_has_secret(self.key(), &write_profile, target_path)?)
        {
            return Err(FnoxError::Config(format!(
                "Secret '{}' already exists; pass --force to replace it with a generated value",
                self.key()
            )));
        }

        let provider_name_to_use = storage_provider(
            &config,
            &write_profile,
            self.provider.as_deref(),
            effective_secret.as_ref(),
        )?;
        if require_provider && provider_name_to_use.is_none() {
            return Err(FnoxError::Config(format!(
                "Secret '{}' has no provider and no default_provider is set; refusing to store it in plain text",
                self.key()
            )));
        }

        // Read before anything is written, so that failing to is a clean failure
        let target_secret = Config::target_secret(target_path, &write_profile, self.key())?;

        // Set once a remote provider holds the new value, which a later failure
        // cannot undo
        let mut stored_in: Option<String> = None;

        // Handle provider-specific behavior (before we get mutable borrow)
        let (encrypted_value, remote_key_name) = if let Some(ref value) = secret_value {
            if let Some(ref provider_name) = provider_name_to_use {
                // Get the provider config
                let providers = config.get_providers(&write_profile_stack)?;
                if let Some(provider_config) = providers.get(provider_name) {
                    // Get the provider (resolving any secret refs) and check its capabilities
                    let provider = crate::providers::get_provider_resolved(
                        &config,
                        &write_profile_stack,
                        provider_name,
                        provider_config,
                    )
                    .await?;
                    let capabilities = provider.capabilities();

                    // Ensure the provider has at least one capability
                    if capabilities.is_empty() {
                        return Err(FnoxError::Config(format!(
                            "Provider '{}' has no capabilities defined",
                            provider_name
                        )));
                    }

                    if require_provider && !stores_securely(provider_config, &capabilities) {
                        return Err(FnoxError::Config(format!(
                            "Provider '{provider_name}' would leave '{}' in plain text in the config; refusing to store it",
                            self.key()
                        )));
                    }

                    let is_encryption_provider =
                        capabilities.contains(&crate::providers::ProviderCapability::Encryption);
                    let is_remote_storage_provider =
                        capabilities.contains(&crate::providers::ProviderCapability::RemoteStorage);

                    if self.source.is_some()
                        && (!is_encryption_provider
                            || matches!(provider_config, config::ProviderConfig::Plain { .. }))
                    {
                        return Err(FnoxError::Config(format!(
                            "--source needs an encryption provider such as age; '{provider_name}' does not encrypt '{}'",
                            self.key()
                        )));
                    }

                    if is_encryption_provider {
                        tracing::debug!(
                            "Encrypting secret value with provider '{}'",
                            provider_name
                        );

                        if self.dry_run {
                            // In dry-run mode, skip actual encryption
                            (Some("<encrypted>".to_string()), None)
                        } else {
                            // Encrypt with the provider — fail on error rather than
                            // silently storing plaintext
                            let encrypted = provider.encrypt(value).await?;
                            (Some(encrypted), None)
                        }
                    } else if is_remote_storage_provider {
                        tracing::debug!(
                            "Storing secret '{}' in remote provider '{}'",
                            self.key(),
                            provider_name
                        );

                        // With `--provider`, a value without one may be plain
                        // text that is moving there, so it is not a reference
                        let names_provider = self.provider.is_some()
                            || existing_secret
                                .as_ref()
                                .is_some_and(|secret| secret.provider().is_some());
                        let default_provider = if names_provider {
                            None
                        } else {
                            config.get_default_provider(&write_profile_stack)?
                        };
                        let key_name = resolve_remote_key_name(
                            self.key(),
                            self.key_name.as_deref(),
                            existing_secret.as_ref(),
                            default_provider.as_deref(),
                            provider_name,
                        );

                        if self.dry_run {
                            // In dry-run mode, skip actual remote storage
                            (None, Some(key_name.to_string()))
                        } else {
                            // Use the already-resolved provider to store the secret
                            let options = WriteOptions {
                                sensitive: self.sensitive.unwrap_or_else(|| {
                                    effective_secret
                                        .as_ref()
                                        .is_none_or(config::SecretConfig::is_sensitive)
                                }),
                            };
                            let stored_key = provider
                                .put_secret_with_options(key_name, value, options)
                                .await?;
                            stored_in = Some(provider_name.clone());

                            // Store just the key name (without prefix) in config
                            (None, Some(stored_key))
                        }
                    } else {
                        // Not an encryption or remote storage provider
                        (None, None)
                    }
                } else {
                    return Err(FnoxError::Config(format!(
                        "Provider '{}' not found in configuration",
                        provider_name
                    )));
                }
            } else {
                // No provider specified or available
                (None, None)
            }
        } else {
            (None, None)
        };

        // A profile entry gets the limit of the global one it copies only once
        // they are merged
        let env_limited = config
            .get_effective_secret(&write_profile_stack, self.key())?
            .is_some_and(|secret| secret.has_env_limit());

        // Now update the config — use the resolved write_profile, not the
        // full stack, so the secret lands in the correct TOML section.
        let profile_secrets = config.get_secrets_mut(&write_profile_stack);

        // Updating an inherited secret creates a local override. Seed it from
        // the effective secret so the override retains the inherited settings
        // (and the value/provider, for a metadata-only update) instead of
        // shadowing it with an empty entry.
        let inherited_secret = existing_secret
            .is_none()
            .then(|| effective_secret.clone())
            .flatten();
        let secret_config = profile_secrets
            .entry(self.key().to_string())
            .or_insert_with(|| inherited_secret.unwrap_or_default());

        // A change to metadata alone starts from the entry the target file
        // has, so another file's value or provider is never copied into it
        let metadata_only = secret_value.is_none()
            && self.provider.is_none()
            && self.key_name.is_none()
            && self.source.is_none();
        let updates_in_place = metadata_only && target_secret.is_some();
        // In a project, naming the default provider would stop the copy from
        // matching the global entry it came from, and lose the global `env`
        // limit. The global config may have another default, so name it there.
        let copies_limited = metadata_only && !self.global && env_limited;
        if let Some(target_secret) = target_secret.as_ref().filter(|_| metadata_only) {
            *secret_config = target_secret.clone();
        }

        // An entry from another config keeps its file there; this one gets the
        // value inline instead, so the two never share a file
        let from_target = metadata_only
            && target_secret
                .as_ref()
                .is_some_and(|secret| secret.source_path.as_deref() == Some(target_path));
        if existing_secret.is_none() && !from_target && secret_config.source.is_some() {
            secret_config.set_source(None);
        }

        if let Some(ref source) = self.source {
            if encrypted_value.is_none() {
                return Err(FnoxError::Config(format!(
                    "--source needs an encryption provider such as age to store '{}'",
                    self.key()
                )));
            }
            secret_config.set_source(Some(source.clone()));
        }

        // Update metadata
        if let Some(ref desc) = self.description {
            secret_config.description = Some(desc.clone());
        }

        if let Some(ref url) = self.url {
            secret_config.url = Some(url.clone());
        }

        if expires.is_some() {
            secret_config.expires = expires;
        }

        if let Some(if_missing) = self.if_missing {
            secret_config.if_missing = Some(if_missing);
        }

        if let Some(sensitive) = self.sensitive {
            secret_config.sensitive = Some(sensitive);
        }

        if let Some(ref default) = self.default {
            secret_config.default = Some(default.clone());
        }

        if let Some(env) = self.env {
            secret_config.env = Some(env.into());
        }
        if let Some(as_file) = self.as_file {
            secret_config.as_file = as_file;
        }
        if let Some(read_only) = self.read_only {
            secret_config.read_only = Some(read_only);
        }
        if let Some(ref json_path) = self.json_path {
            secret_config.json_path = Some(json_path.clone());
            // `line` and `json_path` exclude each other, so the newer one wins
            secret_config.line = None;
        }
        if let Some(line) = self.line {
            secret_config.line = Some(line);
            secret_config.json_path = None;
        }
        if let Some(daemon_cache) = self.daemon_cache {
            secret_config.daemon_cache = Some(daemon_cache);
        }
        if let Some(ref ttl) = self.cache_ttl {
            secret_config.cache_ttl = Some(ttl.trim().to_string());
        }
        if let Some(ref ttl) = self.max_cache_ttl {
            secret_config.max_cache_ttl = Some(ttl.trim().to_string());
        }

        // Set the provider if explicitly specified
        if let Some(ref provider) = self.provider {
            secret_config.set_provider(Some(provider.clone()));
        } else if !updates_in_place
            && !copies_limited
            && provider_name_to_use.is_some()
            && secret_config.provider().is_none()
        {
            // If we have a default provider and the secret doesn't already have one,
            // store it explicitly for clarity
            secret_config.set_provider(provider_name_to_use.clone());
        }

        if secret_value.is_some() {
            // A new value must not leave a stale `fnox sync` cache that would
            // take precedence over it.
            secret_config.sync = None;
        }

        if let Some(ref value) = secret_value {
            // Priority order: remote key name, encrypted value, then plaintext
            if let Some(remote_key) = remote_key_name {
                // Store the key name for remote storage providers
                secret_config.set_value(Some(remote_key));
            } else if let Some(encrypted) = encrypted_value {
                // Store encrypted value for encryption providers
                secret_config.set_value(Some(encrypted));
            } else if provider_name_to_use.is_some() {
                // Provider specified or default provider available (but not an encryption/remote provider)
                secret_config.set_value(Some(value.clone()));
            } else {
                // No provider specified or available, store as default value
                secret_config.set_value(Some(value.clone()));
                secret_config.default = Some(value.clone());
            }
        }

        let secret_config = profile_secrets.get(self.key()).unwrap().clone();
        let _ = profile_secrets; // Release the mutable borrow

        // A new value for a secret whose recorded date is due most likely comes
        // with a new date; without one, the warnings would go on
        let stale_expires = secret_config.expires.filter(|recorded| {
            secret_value.is_some()
                && expires.is_none()
                && recorded
                    .status(
                        fnox_core::expiry::today(),
                        config.expires_warn_days(&secret_config),
                    )
                    .is_due()
        });

        // Save the secret to the appropriate config file
        // Configs selected explicitly may live under `.config/`. Create the
        // target's parent before writing, including for project configs.
        if !self.dry_run {
            let save = || -> Result<()> {
                if let Some(parent) = target_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        FnoxError::Config(format!(
                            "Failed to create config directory '{}': {}",
                            parent.display(),
                            e
                        ))
                    })?;
                }
                config.save_secret_to_source(
                    self.key(),
                    &secret_config,
                    &write_profile,
                    target_path,
                )?;
                Ok(())
            };
            save().map_err(|e| match stored_in {
                Some(provider) => FnoxError::RemoteWriteNotRecorded {
                    key: self.key().to_string(),
                    provider,
                    source: Box::new(e),
                },
                None => e,
            })?;
        }

        Ok(Stored {
            write_profile,
            secret: secret_config,
            generated,
            stale_expires,
        })
    }

    /// Print the secret's URL and try to open it in the default browser.
    ///
    /// Without a URL this only warns, so the value prompt still follows. A
    /// launcher that fails (no browser over SSH) is not an error either: the
    /// printed URL is the fallback.
    fn open_secret_url(
        &self,
        config: &Config,
        write_profile_stack: &[String],
        profile: &[String],
    ) -> Result<()> {
        // The secret `set` will write comes first; otherwise the one `fnox list`
        // shows for the active profiles. Pick the secret first, then its url: a
        // write-target secret without a url must not borrow another profile's.
        // Lookup errors (such as a broken profile) surface before any prompt.
        let url = match &self.url {
            Some(url) => Some(url.clone()),
            None => match config.get_secret(write_profile_stack, self.key())? {
                Some(secret) => secret.url.clone(),
                None => config
                    .get_secret(profile, self.key())?
                    .and_then(|secret| secret.url.clone()),
            },
        };
        let Some(url) = url else {
            eprintln!(
                "{} {} has no url; add one with --url or `url = \"...\"` in the config",
                console::style("warning:").yellow().bold(),
                self.key()
            );
            return Ok(());
        };
        eprintln!("Opening {}", console::style(&url).underlined());
        if let Err(err) = fnox_core::browser::open_browser(&url) {
            tracing::debug!("Failed to open browser: {err}");
        }
        Ok(())
    }

    /// Print what `store_at` did, or would do with `--dry-run`
    fn report(&self, stored: &Stored, target_path: &Path) {
        let Stored {
            write_profile,
            secret: secret_config,
            generated,
            stale_expires,
        } = stored;
        if self.dry_run {
            // Show what would be done
            let dry_run_label = console::style("[dry-run]").yellow().bold();
            let styled_key = console::style(self.key()).cyan();
            let styled_profile = console::style(write_profile).magenta();
            let styled_path = console::style(target_path.display()).dim();
            let global_suffix = if self.global { " (global)" } else { "" };

            if write_profile == "default" {
                println!(
                    "{dry_run_label} Would set secret {styled_key}{global_suffix} in {styled_path}"
                );
            } else {
                println!(
                    "{dry_run_label} Would set secret {styled_key} in profile {styled_profile}{global_suffix} in {styled_path}"
                );
            }

            // Show the config that would be written
            if let Some(provider) = secret_config.provider() {
                println!("  provider: {}", console::style(provider).green());
            }
            if let Some(value) = secret_config.value().filter(|_| generated.is_none()) {
                // Use character-aware truncation to avoid panicking on multi-byte UTF-8
                let display_value = if value.chars().count() > 50 {
                    format!("{}...", value.chars().take(50).collect::<String>())
                } else {
                    value.to_string()
                };
                println!("  value: {}", console::style(display_value).dim());
            }
            if let Some(value) = generated.as_ref().filter(|_| self.show) {
                println!("  generated: {}", console::style(value).dim());
            }
            if let Some(ref desc) = secret_config.description {
                println!("  description: {}", console::style(desc).dim());
            }
            if let Some(ref url) = secret_config.url {
                println!("  url: {}", console::style(url).dim());
            }
            if let Some(expires) = secret_config.expires {
                println!("  expires: {}", console::style(expires).dim());
            }
            if let Some(default) = secret_config
                .default
                .as_ref()
                .filter(|_| generated.is_none())
            {
                println!("  default: {}", console::style(default).dim());
            }
            if let Some(if_missing) = secret_config.if_missing {
                println!(
                    "  if_missing: {}",
                    console::style(format!("{:?}", if_missing).to_lowercase()).dim()
                );
            }
            if self.env.is_some()
                && let Some(env) = secret_config.env
            {
                println!(
                    "  env: {}",
                    console::style(env.to_toml_value().to_string().trim()).dim()
                );
            }
            if self.as_file.is_some() {
                println!("  as_file: {}", console::style(secret_config.as_file).dim());
            }
            if self.read_only.is_some()
                && let Some(read_only) = secret_config.read_only
            {
                println!("  read_only: {}", console::style(read_only).dim());
            }
            if let Some(ref json_path) = secret_config.json_path {
                println!("  json_path: {}", console::style(json_path).dim());
            }
            if let Some(line) = secret_config.line {
                println!("  line: {}", console::style(line).dim());
            }
            if let Some(daemon_cache) = secret_config.daemon_cache {
                println!("  daemon_cache: {}", console::style(daemon_cache).dim());
            }
            if let Some(ref ttl) = secret_config.cache_ttl {
                println!("  cache_ttl: {}", console::style(ttl).dim());
            }
            if let Some(ref ttl) = secret_config.max_cache_ttl {
                println!("  max_cache_ttl: {}", console::style(ttl).dim());
            }
        } else {
            let check = console::style("✓").green();
            let styled_key = console::style(self.key()).cyan();
            let styled_profile = console::style(write_profile).magenta();
            let global_suffix = if self.global { " (global)" } else { "" };
            if write_profile == "default" {
                println!("{check} Set secret {styled_key}{global_suffix}");
            } else {
                println!(
                    "{check} Set secret {styled_key} in profile {styled_profile}{global_suffix}"
                );
            }
            if let Some(value) = generated {
                if self.show {
                    println!("{value}");
                } else {
                    println!(
                        "  generated a random {} value (use --show to print it)",
                        self.generate_type
                    );
                }
            }
            if let Some(expires) = stale_expires {
                eprintln!(
                    "{} {}",
                    console::style("warning:").yellow().bold(),
                    expires_reminder(self.key(), *expires, write_profile, target_path),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expires_reminder_names_the_profile_and_config_written() {
        let stored = |write_profile: &str, stale: Option<&str>| Stored {
            write_profile: write_profile.to_string(),
            secret: config::SecretConfig::default(),
            generated: None,
            stale_expires: stale.map(|date| date.parse().unwrap()),
        };
        let cwd = std::env::current_dir().unwrap();
        let reminder = |write_profile: &str, target: &Path| {
            stored(write_profile, Some("2026-12-01"))
                .expires_reminder("TOKEN", target)
                .unwrap()
        };

        assert_eq!(
            stored("default", None).expires_reminder("TOKEN", &cwd.join("fnox.toml")),
            None
        );
        assert!(
            reminder("default", &Config::global_config_path())
                .ends_with("record the new value's date with `fnox set -g TOKEN --expires <date>`")
        );
        assert!(
            reminder("my prod", &Config::global_config_path())
                .ends_with("`fnox -P 'my prod' set -g TOKEN --expires <date>`")
        );
        assert!(
            reminder("default", &cwd.join("fnox.local.toml"))
                .ends_with("`fnox -c fnox.local.toml set TOKEN --expires <date>`")
        );
    }

    fn secret(provider: &str, value: &str) -> config::SecretConfig {
        let mut secret = config::SecretConfig::default();
        secret.set_provider(Some(provider.to_string()));
        secret.set_value(Some(value.to_string()));
        secret
    }

    #[test]
    fn remote_key_name_prefers_explicit_key_name() {
        let existing = secret("gcp", "existing-name");

        assert_eq!(
            resolve_remote_key_name(
                "ENV_NAME",
                Some("explicit-name"),
                Some(&existing),
                None,
                "gcp"
            ),
            "explicit-name"
        );
    }

    #[test]
    fn remote_key_name_reuses_existing_value_for_same_provider() {
        let existing = secret("gcp", "existing-name");

        assert_eq!(
            resolve_remote_key_name("ENV_NAME", None, Some(&existing), None, "gcp"),
            "existing-name"
        );
    }

    #[test]
    fn remote_key_name_reuses_existing_value_of_the_default_provider() {
        let mut existing = secret("gcp", "existing-name");
        existing.set_provider(None);

        assert_eq!(
            resolve_remote_key_name("ENV_NAME", None, Some(&existing), Some("gcp"), "gcp"),
            "existing-name"
        );
        assert_eq!(
            resolve_remote_key_name("ENV_NAME", None, Some(&existing), Some("aws"), "gcp"),
            "ENV_NAME"
        );
    }

    #[test]
    fn remote_key_name_uses_env_key_when_switching_providers() {
        let existing = secret("aws", "existing-name");

        assert_eq!(
            resolve_remote_key_name("ENV_NAME", None, Some(&existing), None, "gcp"),
            "ENV_NAME"
        );
    }

    #[test]
    fn inherited_secret_does_not_supply_remote_key_name() {
        let mut existing = secret("gcp", "shared-name");
        existing.source_path = Some("/parent/fnox.toml".into());

        assert!(!secret_belongs_to_target(
            &existing,
            Path::new("/child/fnox.toml"),
            "default"
        ));
    }

    #[test]
    fn profile_file_secret_belongs_to_named_profile_target() {
        let mut existing = secret("plain", "value");
        existing.source_path = Some("/project/fnox.app.toml".into());
        existing.source_is_profile = true;
        existing.source_profile = Some("app".to_string());

        assert!(secret_belongs_to_target(
            &existing,
            Path::new("/project/fnox.app.toml"),
            "app"
        ));
    }
}
