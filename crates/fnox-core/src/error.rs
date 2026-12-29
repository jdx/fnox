use jdx_err::{Diagnostic, Label, Source, Span};
use std::borrow::Cow;
use thiserror::Error;

/// A single validation issue (used with #[related] for multiple error reporting)
#[derive(Error, Debug, Diagnostic)]
#[error("{message}")]
#[diagnostic(code(fnox::config::validation_issue))]
pub struct ValidationIssue {
    pub message: String,
    #[help]
    pub help: Option<String>,
}

impl ValidationIssue {
    pub fn with_help(message: impl Into<String>, help: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            help: Some(help.into()),
        }
    }
}

#[derive(Error, Debug)]
pub enum FnoxError {
    // ========================================================================
    // Configuration Errors
    // ========================================================================
    #[error("Configuration file not found: {}", path.display())]
    ConfigFileNotFound { path: std::path::PathBuf },

    #[error("Failed to read configuration file: {}", path.display())]
    ConfigReadFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to write configuration file: {}", path.display())]
    ConfigWriteFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Invalid TOML in configuration file")]
    ConfigParseError {
        #[source]
        source: toml_edit::de::Error,
    },

    /// TOML parse error with source code context for precise error location display.
    #[error("{message}")]
    ConfigParseErrorWithSource {
        message: String,
        src: Source,
        span: Span,
    },

    #[error("Failed to serialize configuration to TOML")]
    ConfigSerializeError {
        #[source]
        source: toml_edit::ser::Error,
    },

    /// Configuration validation failed with one or more issues.
    /// Reports all validation issues together via `Diagnostic::related`.
    #[error("Configuration validation failed ({})", pluralizer::pluralize("issue", std::cmp::min(issues.len(), isize::MAX as usize) as isize, true))]
    ConfigValidationFailed { issues: Vec<ValidationIssue> },

    /// Backward compatibility for ConfigNotFound with custom message/help
    #[error("{message}")]
    ConfigNotFound { message: String, help: String },

    /// A remote provider took a new value, but the config pointing to it could
    /// not be updated
    #[error("Stored '{key}' in provider '{provider}', but failed to update the config: {source}")]
    RemoteWriteNotRecorded {
        key: String,
        provider: String,
        #[source]
        source: Box<FnoxError>,
    },

    /// A write failed, and a `source` file it had already replaced could not be
    /// put back
    #[error("{source}; {} could not be restored and may hold the new value: {restore}", path.display())]
    SourceNotRestored {
        path: std::path::PathBuf,
        #[source]
        source: Box<FnoxError>,
        restore: Box<FnoxError>,
    },

    /// An error the daemon reported, already formatted where it happened
    #[error("{0}")]
    Daemon(String),

    /// Generic config error for cases not covered by specific variants
    #[error("Configuration error: {0}")]
    Config(String),

    // ========================================================================
    // Plugin Errors
    // ========================================================================
    #[error("plugin '{plugin}': {details}")]
    Plugin {
        plugin: String,
        details: String,
        help: String,
    },

    // ========================================================================
    // Profile Errors
    // ========================================================================
    #[error("Profile '{profile}' not found")]
    ProfileNotFound {
        profile: String,
        available_profiles: Vec<String>,
    },

    #[error("Profile inheritance cycle detected: {cycle}")]
    ProfileInheritanceCycle { cycle: String },

    // ========================================================================
    // Secret Errors
    // ========================================================================
    #[error("Secret '{key}' is read-only, so fnox will not write it")]
    SecretReadOnly { key: String },

    #[error("Secret '{key}' not found in profile '{profile}'{}",
        config_path.as_ref()
            .map(|p| format!("\n  Config file: {}", p.display()))
            .unwrap_or_else(|| "\n  (not defined in any config file)".to_string())
    )]
    SecretNotFound {
        key: String,
        profile: String,
        config_path: Option<std::path::PathBuf>,
        suggestion: Option<String>,
    },

    #[error("Failed to decode secret: {details}")]
    SecretDecodeFailed { details: String },

    #[error(
        "fnox env cannot provide: {}",
        env_keys_rejected_summary(unknown, not_injectable)
    )]
    EnvKeysRejected {
        unknown: Vec<String>,
        not_injectable: Vec<String>,
        help: String,
    },

    // ========================================================================
    // Provider Errors
    // ========================================================================
    #[error("Provider '{provider}' not configured in profile '{profile}'{}",
        config_path.as_ref()
            .map(|p| format!("\n  Config file: {}", p.display()))
            .unwrap_or_else(|| "\n  (provider not defined in any config file)".to_string())
    )]
    ProviderNotConfigured {
        provider: String,
        profile: String,
        config_path: Option<std::path::PathBuf>,
        suggestion: Option<String>,
    },

    /// A provider, lease backend or push target type that this build of fnox
    /// was compiled without. See [`FnoxError::not_in_build`].
    #[error("{kind} type '{name}' is not included in this build of fnox")]
    NotInBuild {
        kind: &'static str,
        name: String,
        help: String,
    },

    /// Provider not configured error with source code context showing where the provider is referenced.
    #[error("Provider '{provider}' not configured in profile '{profile}'")]
    ProviderNotConfiguredWithSource {
        provider: String,
        profile: String,
        suggestion: Option<String>,
        src: Source,
        span: Span,
    },

    /// Default provider not found error with source code context showing where it was configured.
    #[error("Default provider '{provider}' not found in profile '{profile}'")]
    DefaultProviderNotFoundWithSource {
        provider: String,
        profile: String,
        src: Source,
        span: Span,
    },

    /// Generic provider error for cases not covered by specific variants
    #[error("Provider error: {0}")]
    Provider(String),

    #[error("{provider}: CLI tool '{cli}' not found")]
    ProviderCliNotFound {
        provider: String,
        cli: String,
        install_hint: String,
        url: String,
    },

    #[error("{provider}: command failed: {details}")]
    ProviderCliFailed {
        provider: String,
        details: String,
        hint: String,
        url: String,
    },

    #[error("{provider}: authentication failed: {details}")]
    ProviderAuthFailed {
        provider: String,
        details: String,
        hint: String,
        url: String,
    },

    #[error("{provider}: secret '{secret}' not found")]
    ProviderSecretNotFound {
        provider: String,
        secret: String,
        hint: String,
        url: String,
    },

    #[error("{provider}: invalid response: {details}")]
    ProviderInvalidResponse {
        provider: String,
        details: String,
        hint: String,
        url: String,
    },

    #[error("{provider}: API error: {details}")]
    ProviderApiError {
        provider: String,
        details: String,
        hint: String,
        url: String,
    },

    #[error("{what} did not answer within {timeout}")]
    TimedOut { what: String, timeout: String },

    #[error("Circular dependency detected in provider configuration for '{provider}'")]
    ProviderConfigCycle { provider: String, cycle: String },

    #[error(
        "Failed to resolve secret '{secret}' for provider '{provider}' configuration: {details}"
    )]
    ProviderConfigResolutionFailed {
        provider: String,
        secret: String,
        details: String,
    },

    // ========================================================================
    // Encryption Errors
    // ========================================================================
    #[error("Age encryption is not configured")]
    AgeNotConfigured,

    #[error("Age identity file not found: {}", path.display())]
    AgeIdentityNotFound { path: std::path::PathBuf },

    #[error("Failed to read age identity file: {}", path.display())]
    AgeIdentityReadFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to parse age identity: {details}")]
    AgeIdentityParseFailed { details: String },

    #[error("Age encryption failed: {details}")]
    AgeEncryptionFailed { details: String },

    #[error("Age decryption failed: {details}")]
    AgeDecryptionFailed { details: String },

    // ========================================================================
    // Editor Errors
    // ========================================================================
    #[error("Failed to launch editor: {editor}")]
    EditorLaunchFailed {
        editor: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Editor exited with non-zero status: {status}")]
    EditorExitFailed { editor: String, status: i32 },

    // ========================================================================
    // Lease Errors
    // ========================================================================
    #[error("Lease '{lease}' produced credentials but key '{key}' was absent")]
    LeaseContractViolation { lease: String, key: String },

    // ========================================================================
    // Command Execution Errors
    // ========================================================================
    #[error("No command specified")]
    CommandNotSpecified,

    #[error("Command execution failed: {command}")]
    CommandExecutionFailed {
        command: String,
        #[source]
        source: std::io::Error,
    },

    #[error("--replace cannot be used with file-based secrets: {secrets}")]
    ExecReplaceFileSecrets { secrets: String },

    #[error("--replace cannot be used with credential leases")]
    ExecReplaceLeases,

    #[error("output redaction cannot be combined with --replace")]
    ExecReplaceRedact,

    #[error("Failed to configure signal handling for --replace")]
    ExecReplaceSignalSetup {
        #[source]
        source: std::io::Error,
    },

    // ========================================================================
    // Import Errors
    // ========================================================================
    #[error("Cannot import over read-only secrets: {keys}")]
    ImportReadOnlySecrets { keys: String },

    #[error("When importing from stdin, --force or --dry-run is required")]
    ImportStdinRequiresForce,

    #[error("Invalid regex filter pattern: {pattern}: {details}")]
    InvalidRegexFilter { pattern: String, details: String },

    #[error("Failed to read import source: {}", path.display())]
    ImportReadFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to encrypt secret '{key}' with provider '{provider}': {details}")]
    ImportEncryptionFailed {
        key: String,
        provider: String,
        details: String,
    },

    /// Import parse error with source code context for precise error location display.
    #[error("Failed to parse {format} input: {details}")]
    ImportParseErrorWithSource {
        format: String,
        details: String,
        src: Source,
        span: Span,
    },

    #[error("Provider '{provider}' cannot be used for import")]
    ImportProviderUnsupported { provider: String, help: String },

    // ========================================================================
    // Scan Errors
    // ========================================================================
    #[error("Potential secrets found during scan")]
    ScanSecretsFound,

    // ========================================================================
    // Sync Errors
    // ========================================================================
    #[error("Provider '{provider}' cannot be used as a sync target")]
    SyncTargetProviderUnsupported { provider: String },

    #[error("Failed to encrypt secret '{key}' with provider '{provider}': {details}")]
    SyncEncryptionFailed {
        key: String,
        provider: String,
        details: String,
    },

    // ========================================================================
    // Re-encrypt Errors
    // ========================================================================
    #[error("Failed to re-encrypt secret '{key}' with provider '{provider}': {details}")]
    ReencryptEncryptionFailed {
        key: String,
        provider: String,
        details: String,
    },

    #[error("Failed to decrypt secret '{key}' — cannot re-encrypt: {details}")]
    ReencryptDecryptFailed { key: String, details: String },

    #[error("Failed to create directory: {}", path.display())]
    CreateDirFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    // ========================================================================
    // Input/Output Errors
    // ========================================================================
    #[error("Failed to write export to file: {}", path.display())]
    ExportWriteFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to read from stdin")]
    StdinReadFailed {
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to read secret file: {}", path.display())]
    SecretFileReadFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    // ========================================================================
    // Generic I/O Errors (fallback)
    // ========================================================================
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    // ========================================================================
    // JSON/YAML Errors
    // ========================================================================
    #[error("JSON error")]
    Json {
        #[source]
        source: serde_json::Error,
    },

    #[error("YAML error")]
    Yaml {
        #[source]
        source: serde_yaml::Error,
    },

    #[error("TOML serialization error")]
    Toml {
        #[source]
        source: toml_edit::ser::Error,
    },
}

impl Diagnostic for FnoxError {
    fn code(&self) -> Option<Cow<'_, str>> {
        let code = match self {
            Self::ConfigFileNotFound { .. } => "fnox::config::not_found",
            Self::ConfigReadFailed { .. } => "fnox::config::read_failed",
            Self::ConfigWriteFailed { .. } => "fnox::config::write_failed",
            Self::ConfigParseError { .. } | Self::ConfigParseErrorWithSource { .. } => {
                "fnox::config::invalid_toml"
            }
            Self::ConfigSerializeError { .. } => "fnox::config::serialize_failed",
            Self::ConfigValidationFailed { .. } => "fnox::config::validation_failed",
            Self::ConfigNotFound { .. } => return None,
            Self::RemoteWriteNotRecorded { .. } => "fnox::config::remote_write_not_recorded",
            Self::SourceNotRestored { .. } => "fnox::config::source_not_restored",
            Self::Daemon(_) => "fnox::daemon::error",
            Self::Config(_) => "fnox::config::error",
            Self::Plugin { .. } => "fnox::plugin::error",
            Self::ProfileNotFound { .. } => "fnox::profile::not_found",
            Self::ProfileInheritanceCycle { .. } => "fnox::profile::inheritance_cycle",
            Self::SecretReadOnly { .. } => "fnox::secret::read_only",
            Self::SecretNotFound { .. } => "fnox::secret::not_found",
            Self::SecretDecodeFailed { .. } => "fnox::secret::decode_failed",
            Self::EnvKeysRejected { .. } => "fnox::env::keys_rejected",
            Self::ProviderNotConfigured { .. } | Self::ProviderNotConfiguredWithSource { .. } => {
                "fnox::provider::not_configured"
            }
            Self::NotInBuild { .. } => "fnox::not_in_build",
            Self::DefaultProviderNotFoundWithSource { .. } => {
                "fnox::config::default_provider_not_found"
            }
            Self::Provider(_) => "fnox::provider::error",
            Self::ProviderCliNotFound { .. } => "fnox::provider::cli_not_found",
            Self::ProviderCliFailed { .. } => "fnox::provider::cli_failed",
            Self::ProviderAuthFailed { .. } => "fnox::provider::auth_failed",
            Self::ProviderSecretNotFound { .. } => "fnox::provider::secret_not_found",
            Self::ProviderInvalidResponse { .. } => "fnox::provider::invalid_response",
            Self::ProviderApiError { .. } => "fnox::provider::api_error",
            Self::TimedOut { .. } => "fnox::provider::timed_out",
            Self::ProviderConfigCycle { .. } => "fnox::provider::config_cycle",
            Self::ProviderConfigResolutionFailed { .. } => {
                "fnox::provider::config_resolution_failed"
            }
            Self::AgeNotConfigured => "fnox::encryption::age::not_configured",
            Self::AgeIdentityNotFound { .. } => "fnox::encryption::age::identity_not_found",
            Self::AgeIdentityReadFailed { .. } => "fnox::encryption::age::identity_read_failed",
            Self::AgeIdentityParseFailed { .. } => "fnox::encryption::age::identity_parse_failed",
            Self::AgeEncryptionFailed { .. } => "fnox::encryption::age::encrypt_failed",
            Self::AgeDecryptionFailed { .. } => "fnox::encryption::age::decrypt_failed",
            Self::EditorLaunchFailed { .. } => "fnox::editor::launch_failed",
            Self::EditorExitFailed { .. } => "fnox::editor::exit_failed",
            Self::LeaseContractViolation { .. } => "fnox::lease::contract_violation",
            Self::CommandNotSpecified => "fnox::command::not_specified",
            Self::CommandExecutionFailed { .. } => "fnox::command::execution_failed",
            Self::ExecReplaceFileSecrets { .. } => "fnox::command::replace_with_file_secrets",
            Self::ExecReplaceLeases => "fnox::command::replace_with_leases",
            Self::ExecReplaceRedact => "fnox::command::replace_with_redact",
            Self::ExecReplaceSignalSetup { .. } => "fnox::command::replace_signal_setup",
            Self::ImportReadOnlySecrets { .. } => "fnox::import::read_only",
            Self::ImportStdinRequiresForce => "fnox::import::stdin_requires_force",
            Self::InvalidRegexFilter { .. } => "fnox::filter::invalid_regex",
            Self::ImportReadFailed { .. } => "fnox::import::read_failed",
            Self::ImportEncryptionFailed { .. } => "fnox::import::encryption_failed",
            Self::ImportParseErrorWithSource { .. } => "fnox::import::parse_failed",
            Self::ImportProviderUnsupported { .. } => "fnox::import::provider_unsupported",
            Self::ScanSecretsFound => "fnox::scan::secrets_found",
            Self::SyncTargetProviderUnsupported { .. } => "fnox::sync::target_unsupported",
            Self::SyncEncryptionFailed { .. } => "fnox::sync::encryption_failed",
            Self::ReencryptEncryptionFailed { .. } => "fnox::reencrypt::encryption_failed",
            Self::ReencryptDecryptFailed { .. } => "fnox::reencrypt::decrypt_failed",
            Self::CreateDirFailed { .. } => "fnox::io::create_dir_failed",
            Self::ExportWriteFailed { .. } => "fnox::export::write_failed",
            Self::StdinReadFailed { .. } => "fnox::io::stdin_read_failed",
            Self::SecretFileReadFailed { .. } => "fnox::io::secret_file_read_failed",
            Self::Io(_) => "fnox::io::error",
            Self::Json { .. } => "fnox::json::error",
            Self::Yaml { .. } => "fnox::yaml::error",
            Self::Toml { .. } => "fnox::toml::error",
        };
        Some(Cow::Borrowed(code))
    }

    fn help(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::ConfigFileNotFound { .. } => Some(Cow::Borrowed(
                "Run 'fnox init' to create a new configuration file",
            )),
            Self::ConfigReadFailed { .. } => Some(Cow::Borrowed(
                "Ensure the config file exists and you have read permissions",
            )),
            Self::ConfigWriteFailed { .. } => Some(Cow::Borrowed(
                "Check that you have write permissions for the config directory",
            )),
            Self::ConfigParseError { .. } => Some(Cow::Borrowed(
                "Check the TOML syntax in your fnox.toml file",
            )),
            Self::ConfigParseErrorWithSource { .. } => Some(Cow::Borrowed(
                "Check the TOML syntax in your configuration file",
            )),
            Self::ConfigValidationFailed { .. } => {
                Some(Cow::Borrowed("Fix the issues above in your fnox.toml file"))
            }
            Self::ConfigNotFound { help, .. }
            | Self::Plugin { help, .. }
            | Self::EnvKeysRejected { help, .. }
            | Self::NotInBuild { help, .. }
            | Self::ImportProviderUnsupported { help, .. } => {
                (!help.is_empty()).then_some(Cow::Borrowed(help.as_str()))
            }
            Self::ProfileNotFound {
                available_profiles, ..
            } => Some(Cow::Owned(format!(
                "Available profiles: {}",
                available_profiles.join(", ")
            ))),
            Self::ProfileInheritanceCycle { .. } => Some(Cow::Borrowed(
                "Remove one of the inherits entries in the cycle",
            )),
            Self::SecretReadOnly { .. } => Some(Cow::Borrowed(
                "A config entry sets `read_only = true` because the value is managed outside fnox. Change it there, or remove that setting to let fnox write it",
            )),
            Self::SecretNotFound {
                key,
                profile,
                config_path,
                suggestion,
            } => {
                let suggestion = suggestion
                    .as_ref()
                    .map(|s| format!("{s}\n\n"))
                    .unwrap_or_default();
                let init_help = if config_path.is_none() {
                    "No configuration file found. Create one with:\n  • fnox init\n\n"
                } else {
                    ""
                };
                let file_suggest = config_path
                    .as_ref()
                    .map(|p| format!("\n  • Edit config file: {}", p.display()))
                    .unwrap_or_default();
                Some(Cow::Owned(format!(
                    "{suggestion}{init_help}Available actions:\n  • View defined secrets: fnox list -P {profile} --sources\n  • Add this secret: fnox set {key} <value> -P {profile}{file_suggest}"
                )))
            }
            Self::ProviderNotConfigured {
                provider,
                profile,
                config_path,
                suggestion,
            } => {
                let suggestion = suggestion
                    .as_ref()
                    .map(|s| format!("{s}\n\n"))
                    .unwrap_or_default();
                let file = config_path
                    .as_ref()
                    .map(|p| format!("\n  Edit: {}", p.display()))
                    .unwrap_or_default();
                Some(Cow::Owned(format!(
                    "{suggestion}To configure this provider:\n  \
                    1. Add provider configuration to your fnox.toml:\n     \
                    [profiles.{profile}.providers.{provider}]\n     \
                    type = \"age\"  # or other provider type\n  \
                    2. Or configure it globally:\n     \
                    [providers.{provider}]\n     \
                    type = \"age\"{file}"
                )))
            }
            Self::ProviderNotConfiguredWithSource {
                provider,
                suggestion,
                ..
            } => {
                let suggestion = suggestion
                    .as_ref()
                    .map(|s| format!("{s}\n\n"))
                    .unwrap_or_default();
                Some(Cow::Owned(format!(
                    "{suggestion}Add the provider to your config:\n  \
                    [providers.{provider}]\n  \
                    type = \"age\"  # or other provider type"
                )))
            }
            Self::DefaultProviderNotFoundWithSource { provider, .. } => Some(Cow::Owned(format!(
                "The configured default_provider references a provider that doesn't exist.\n\
                Add the provider to your config:\n  \
                [providers.{provider}]\n  \
                type = \"age\"  # or other provider type"
            ))),
            Self::ProviderCliNotFound {
                cli, install_hint, ..
            } => Some(Cow::Owned(format!(
                "Install the {cli} CLI tool:\n  {install_hint}"
            ))),
            Self::ProviderCliFailed { hint, .. }
            | Self::ProviderAuthFailed { hint, .. }
            | Self::ProviderInvalidResponse { hint, .. }
            | Self::ProviderApiError { hint, .. } => {
                (!hint.is_empty()).then_some(Cow::Borrowed(hint.as_str()))
            }
            Self::ProviderSecretNotFound {
                provider,
                secret,
                hint,
                ..
            } => Some(Cow::Owned(format!(
                "The secret '{secret}' does not exist in {provider}.\n{hint}"
            ))),
            Self::TimedOut { .. } => Some(Cow::Borrowed(
                "fnox stopped waiting after --timeout / FNOX_TIMEOUT. The provider may be waiting \
                for an approval or sign-in; complete it and try again, or raise the timeout.",
            )),
            Self::ProviderConfigCycle { cycle, .. } => Some(Cow::Owned(format!(
                "Resolution path: {cycle}\n\
                Break the cycle by using a literal value or environment variable for one provider."
            ))),
            Self::ProviderConfigResolutionFailed { secret, .. } => Some(Cow::Owned(format!(
                "Ensure the secret '{secret}' is defined in your config or as an environment variable"
            ))),
            Self::AgeNotConfigured => Some(Cow::Borrowed(
                "Add age encryption to your config:\n  [encryption]\n  type = \"age\"\n  key_file = \"age.txt\"",
            )),
            Self::AgeIdentityNotFound { .. } => Some(Cow::Owned(format!(
                "Create an age identity with: age-keygen -o {}",
                crate::env::FNOX_CONFIG_DIR.join("age.txt").display()
            ))),
            Self::AgeIdentityReadFailed { .. } => Some(Cow::Borrowed(
                "Ensure the identity file exists and is readable",
            )),
            Self::AgeIdentityParseFailed { .. } => Some(Cow::Borrowed(
                "Ensure the identity file contains a valid age secret key",
            )),
            Self::AgeEncryptionFailed { .. } => Some(Cow::Borrowed(
                "Ensure your age public key is configured correctly",
            )),
            Self::AgeDecryptionFailed { .. } => Some(Cow::Borrowed(
                "Ensure you have the correct age identity file or FNOX_AGE_KEY environment variable set",
            )),
            Self::LeaseContractViolation { lease, key } => Some(Cow::Owned(format!(
                "The lease backend '{lease}' declared it would produce env var '{key}' \
                 (via produces_env_var()), but the credential map returned at runtime \
                 did not contain it. For Vault backends, verify that the remote secret \
                 path contains the key specified in your env_map configuration. For \
                 other backends, this may indicate a bug in the backend implementation."
            ))),
            Self::CommandNotSpecified => Some(Cow::Borrowed(
                "Provide a command to run with your secrets. Example: fnox exec -- npm start",
            )),
            Self::ExecReplaceFileSecrets { .. } => Some(Cow::Borrowed(
                "Run without --replace so fnox can remove temporary secret files after the command exits",
            )),
            Self::ExecReplaceLeases => Some(Cow::Borrowed(
                "Run without --replace so fnox can manage the lease lifecycle",
            )),
            Self::ExecReplaceRedact => Some(Cow::Borrowed(
                "fnox cannot filter output after --replace hands the process to the command; pass --no-redact to run it unfiltered",
            )),
            Self::ImportReadOnlySecrets { .. } => Some(Cow::Borrowed(
                "Nothing was imported. Leave these keys out of the input, or exclude them with --filter",
            )),
            Self::ImportStdinRequiresForce => Some(Cow::Borrowed(
                "Stdin is consumed during import and cannot be used for the confirmation prompt.\n\n\
                Use: fnox import --force < input.env\n\
                Or:  fnox import --dry-run < input.env  (to preview without changes)\n\
                Or:  cat input.env | fnox import --force",
            )),
            Self::InvalidRegexFilter { .. } => Some(Cow::Borrowed(
                "Ensure the filter is a valid regular expression",
            )),
            Self::ImportReadFailed { .. } => Some(Cow::Borrowed(
                "Ensure the file exists and you have read permissions",
            )),
            Self::ImportEncryptionFailed { .. } | Self::SyncEncryptionFailed { .. } => {
                Some(Cow::Borrowed(
                    "Check the provider configuration and ensure the encryption key is available",
                ))
            }
            Self::ImportParseErrorWithSource { format, .. } => Some(Cow::Owned(format!(
                "Check the {format} syntax in the input file"
            ))),
            Self::ScanSecretsFound => Some(Cow::Borrowed(
                "Review the findings above and remove or move secrets into a provider",
            )),
            Self::SyncTargetProviderUnsupported { .. } => Some(Cow::Borrowed(
                "The target provider must support encryption (e.g., 'age', 'aws-kms'). Remote storage providers cannot be used as sync targets.",
            )),
            Self::ReencryptEncryptionFailed { .. } => Some(Cow::Borrowed(
                "Check the provider configuration and ensure the encryption key/recipients are available",
            )),
            Self::ReencryptDecryptFailed { .. } => Some(Cow::Borrowed(
                "Ensure you have the correct private key for the current recipients",
            )),
            Self::CreateDirFailed { .. } => Some(Cow::Borrowed(
                "Ensure you have write permissions for the parent directory",
            )),
            Self::ExportWriteFailed { .. } => Some(Cow::Borrowed(
                "Ensure you have write permissions for the output path",
            )),
            Self::SecretFileReadFailed { .. } => Some(Cow::Borrowed(
                "Ensure the file exists, contains valid UTF-8, and you have read permissions",
            )),
            Self::ConfigSerializeError { .. }
            | Self::RemoteWriteNotRecorded { .. }
            | Self::SourceNotRestored { .. }
            | Self::Daemon(_)
            | Self::Config(_)
            | Self::SecretDecodeFailed { .. }
            | Self::Provider(_)
            | Self::EditorLaunchFailed { .. }
            | Self::EditorExitFailed { .. }
            | Self::CommandExecutionFailed { .. }
            | Self::ExecReplaceSignalSetup { .. }
            | Self::StdinReadFailed { .. }
            | Self::Io(_)
            | Self::Json { .. }
            | Self::Yaml { .. }
            | Self::Toml { .. } => None,
        }
    }

    fn url(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::ConfigFileNotFound { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/guide/quick-start"))
            }
            Self::ConfigReadFailed { .. }
            | Self::ConfigWriteFailed { .. }
            | Self::ConfigParseError { .. }
            | Self::ConfigParseErrorWithSource { .. }
            | Self::ConfigSerializeError { .. }
            | Self::ConfigValidationFailed { .. } => Some(Cow::Borrowed(
                "https://fnox.jdx.dev/reference/configuration",
            )),
            Self::Plugin { .. } => Some(Cow::Borrowed("https://fnox.jdx.dev/providers/lua")),
            Self::ProfileNotFound { .. } | Self::ProfileInheritanceCycle { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/guide/profiles"))
            }
            Self::SecretReadOnly { .. } | Self::ImportReadOnlySecrets { .. } => Some(
                Cow::Borrowed("https://fnox.jdx.dev/reference/configuration#read-only"),
            ),
            Self::SecretNotFound { .. }
            | Self::ProviderConfigCycle { .. }
            | Self::ProviderConfigResolutionFailed { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/guide/what-is-fnox"))
            }
            Self::ProviderNotConfigured { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/providers/overview"))
            }
            Self::NotInBuild { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/guide/installation"))
            }
            Self::ProviderNotConfiguredWithSource { .. }
            | Self::DefaultProviderNotFoundWithSource { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/providers"))
            }
            Self::ProviderCliNotFound { url, .. }
            | Self::ProviderCliFailed { url, .. }
            | Self::ProviderAuthFailed { url, .. }
            | Self::ProviderSecretNotFound { url, .. }
            | Self::ProviderInvalidResponse { url, .. }
            | Self::ProviderApiError { url, .. } => {
                (!url.is_empty()).then_some(Cow::Borrowed(url.as_str()))
            }
            Self::AgeNotConfigured
            | Self::AgeIdentityReadFailed { .. }
            | Self::AgeIdentityParseFailed { .. }
            | Self::AgeEncryptionFailed { .. }
            | Self::AgeDecryptionFailed { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/providers/age"))
            }
            Self::AgeIdentityNotFound { .. } => {
                Some(Cow::Borrowed("https://github.com/FiloSottile/age"))
            }
            Self::CommandNotSpecified => Some(Cow::Borrowed("https://fnox.jdx.dev/cli/exec")),
            Self::ImportStdinRequiresForce
            | Self::ImportReadFailed { .. }
            | Self::ImportEncryptionFailed { .. }
            | Self::ImportParseErrorWithSource { .. }
            | Self::ImportProviderUnsupported { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/cli/import"))
            }
            Self::ScanSecretsFound => Some(Cow::Borrowed("https://fnox.jdx.dev/cli/scan")),
            Self::SyncTargetProviderUnsupported { .. } | Self::SyncEncryptionFailed { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/cli/sync"))
            }
            Self::ReencryptEncryptionFailed { .. } | Self::ReencryptDecryptFailed { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/cli/reencrypt"))
            }
            Self::ExportWriteFailed { .. } => {
                Some(Cow::Borrowed("https://fnox.jdx.dev/cli/export"))
            }
            _ => None,
        }
    }

    fn source_code(&self) -> Option<&Source> {
        match self {
            Self::ConfigParseErrorWithSource { src, .. }
            | Self::ProviderNotConfiguredWithSource { src, .. }
            | Self::DefaultProviderNotFoundWithSource { src, .. }
            | Self::ImportParseErrorWithSource { src, .. } => Some(src),
            _ => None,
        }
    }

    fn labels(&self) -> Vec<Label> {
        match self {
            Self::ConfigParseErrorWithSource { span, .. }
            | Self::ImportParseErrorWithSource { span, .. } => {
                vec![Label::primary(*span, "parse error here")]
            }
            Self::ProviderNotConfiguredWithSource { provider, span, .. } => {
                vec![Label::primary(
                    *span,
                    format!("provider '{provider}' referenced here"),
                )]
            }
            Self::DefaultProviderNotFoundWithSource { provider, span, .. } => {
                vec![Label::primary(
                    *span,
                    format!("default_provider '{provider}' set here, but no such provider exists"),
                )]
            }
            _ => Vec::new(),
        }
    }

    fn related(&self) -> Vec<&dyn Diagnostic> {
        match self {
            Self::ConfigValidationFailed { issues } => {
                issues.iter().map(|i| i as &dyn Diagnostic).collect()
            }
            _ => Vec::new(),
        }
    }
}

// Implement conversions for common error types
impl From<serde_json::Error> for FnoxError {
    fn from(source: serde_json::Error) -> Self {
        FnoxError::Json { source }
    }
}

impl From<serde_yaml::Error> for FnoxError {
    fn from(source: serde_yaml::Error) -> Self {
        FnoxError::Yaml { source }
    }
}

impl From<toml_edit::de::Error> for FnoxError {
    fn from(source: toml_edit::de::Error) -> Self {
        FnoxError::ConfigParseError { source }
    }
}

impl From<toml_edit::ser::Error> for FnoxError {
    fn from(source: toml_edit::ser::Error) -> Self {
        FnoxError::ConfigSerializeError { source }
    }
}

impl From<jdx_err::Report> for FnoxError {
    fn from(err: jdx_err::Report) -> Self {
        FnoxError::Config(format!("{}", err))
    }
}

impl FnoxError {
    /// The error for using a `kind` (such as "provider") of type `name` whose
    /// code sits behind the Cargo feature `feature`, which this build lacks.
    pub fn not_in_build(kind: &'static str, name: &str, feature: &'static str) -> Self {
        let help = if feature == "fido2" && cfg!(target_env = "musl") {
            "FIDO2 needs libudev, which Linux musl builds cannot link. Use a glibc \
             (linux-gnu) build of fnox for FIDO2."
                .to_string()
        } else {
            format!(
                "This build was compiled without the `{feature}` Cargo feature. Use a \
                 full release build of fnox, or rebuild with \
                 `cargo install fnox --locked --features {feature}`."
            )
        };
        FnoxError::NotInBuild {
            kind,
            name: name.to_string(),
            help,
        }
    }

    /// Returns true if this error represents a provider authentication failure.
    pub fn is_auth_error(&self) -> bool {
        matches!(self, FnoxError::ProviderAuthFailed { .. })
    }

    /// Clone a provider error variant (all fields are `String`, so always cloneable).
    ///
    /// Returns `None` for non-provider error variants.
    pub fn clone_provider_error(&self) -> Option<FnoxError> {
        Some(match self {
            FnoxError::NotInBuild { .. } => return self.clone_not_in_build(),
            FnoxError::ProviderAuthFailed {
                provider,
                details,
                hint,
                url,
            } => FnoxError::ProviderAuthFailed {
                provider: provider.clone(),
                details: details.clone(),
                hint: hint.clone(),
                url: url.clone(),
            },
            FnoxError::ProviderCliNotFound {
                provider,
                cli,
                install_hint,
                url,
            } => FnoxError::ProviderCliNotFound {
                provider: provider.clone(),
                cli: cli.clone(),
                install_hint: install_hint.clone(),
                url: url.clone(),
            },
            FnoxError::ProviderInvalidResponse {
                provider,
                details,
                hint,
                url,
            } => FnoxError::ProviderInvalidResponse {
                provider: provider.clone(),
                details: details.clone(),
                hint: hint.clone(),
                url: url.clone(),
            },
            FnoxError::ProviderApiError {
                provider,
                details,
                hint,
                url,
            } => FnoxError::ProviderApiError {
                provider: provider.clone(),
                details: details.clone(),
                hint: hint.clone(),
                url: url.clone(),
            },
            FnoxError::ProviderCliFailed {
                provider,
                details,
                hint,
                url,
            } => FnoxError::ProviderCliFailed {
                provider: provider.clone(),
                details: details.clone(),
                hint: hint.clone(),
                url: url.clone(),
            },
            FnoxError::TimedOut { what, timeout } => FnoxError::TimedOut {
                what: what.clone(),
                timeout: timeout.clone(),
            },
            FnoxError::Plugin {
                plugin,
                details,
                help,
            } => FnoxError::Plugin {
                plugin: plugin.clone(),
                details: details.clone(),
                help: help.clone(),
            },
            _ => return None,
        })
    }

    /// True when a provider's own settings could not be resolved, so the
    /// provider cannot serve any of its secrets whatever their `if_missing`.
    pub fn is_provider_config_failure(&self) -> bool {
        matches!(
            self,
            FnoxError::ProviderConfigResolutionFailed { .. }
                | FnoxError::ProviderConfigCycle { .. }
        )
    }

    /// Clones a provider-config failure (unresolved or circular settings),
    /// keeping its variant.
    pub fn clone_provider_config_failure(&self) -> Option<FnoxError> {
        match self {
            FnoxError::ProviderConfigResolutionFailed {
                provider,
                secret,
                details,
            } => Some(FnoxError::ProviderConfigResolutionFailed {
                provider: provider.clone(),
                secret: secret.clone(),
                details: details.clone(),
            }),
            FnoxError::ProviderConfigCycle { provider, cycle } => {
                Some(FnoxError::ProviderConfigCycle {
                    provider: provider.clone(),
                    cycle: cycle.clone(),
                })
            }
            _ => None,
        }
    }

    /// Clone a `NotInBuild` error, keeping its help text. Returns `None` for any
    /// other variant.
    pub fn clone_not_in_build(&self) -> Option<FnoxError> {
        match self {
            FnoxError::NotInBuild { kind, name, help } => Some(FnoxError::NotInBuild {
                kind,
                name: name.clone(),
                help: help.clone(),
            }),
            _ => None,
        }
    }

    /// Map a batch-level error to a per-secret error, preserving structured variants.
    ///
    /// If the error is `ProviderSecretNotFound`, the secret name is replaced with the given name.
    /// Other provider error variants are cloned as-is. Non-provider errors fall back to
    /// `ProviderCliFailed` with the given provider name, hint, and URL.
    pub fn map_batch_error(
        &self,
        secret_name: &str,
        fallback_provider: &str,
        fallback_hint: &str,
        fallback_url: &str,
    ) -> FnoxError {
        if let FnoxError::ProviderSecretNotFound {
            provider,
            hint,
            url,
            ..
        } = self
        {
            return FnoxError::ProviderSecretNotFound {
                provider: provider.clone(),
                secret: secret_name.to_string(),
                hint: hint.clone(),
                url: url.clone(),
            };
        }

        self.clone_provider_error()
            .unwrap_or_else(|| FnoxError::ProviderCliFailed {
                provider: fallback_provider.to_string(),
                details: self.to_string(),
                hint: fallback_hint.to_string(),
                url: fallback_url.to_string(),
            })
    }
}

pub type Result<T> = std::result::Result<T, FnoxError>;

fn env_keys_rejected_summary(unknown: &[String], not_injectable: &[String]) -> String {
    let mut parts = Vec::new();
    if !unknown.is_empty() {
        parts.push(format!("unknown keys: {}", unknown.join(", ")));
    }
    if !not_injectable.is_empty() {
        parts.push(format!("not injectable: {}", not_injectable.join(", ")));
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_errors_keep_not_in_build_help() {
        let err = FnoxError::not_in_build("Provider", "aws-sm", "aws");
        let FnoxError::NotInBuild { help, .. } = &err else {
            unreachable!()
        };
        for copy in [
            err.clone_not_in_build().unwrap(),
            err.clone_provider_error().unwrap(),
            err.map_batch_error("DB", "sm", "hint", "https://example.com"),
        ] {
            assert!(
                matches!(&copy, FnoxError::NotInBuild { kind: "Provider", name, help: h } if name == "aws-sm" && h == help),
                "{copy:?}"
            );
        }
        assert!(
            FnoxError::Provider("x".into())
                .clone_not_in_build()
                .is_none()
        );
    }

    #[test]
    fn is_auth_error_returns_true_for_provider_auth_failed() {
        let err = FnoxError::ProviderAuthFailed {
            provider: "test".to_string(),
            details: "unauthorized".to_string(),
            hint: "login".to_string(),
            url: "https://example.com".to_string(),
        };
        assert!(err.is_auth_error());
    }

    #[test]
    fn is_auth_error_returns_false_for_other_variants() {
        let cases: Vec<FnoxError> = vec![
            FnoxError::ProviderSecretNotFound {
                provider: "test".to_string(),
                secret: "MY_SECRET".to_string(),
                hint: "check".to_string(),
                url: "https://example.com".to_string(),
            },
            FnoxError::ProviderCliFailed {
                provider: "test".to_string(),
                details: "exit 1".to_string(),
                hint: "check".to_string(),
                url: "https://example.com".to_string(),
            },
            FnoxError::ProviderInvalidResponse {
                provider: "test".to_string(),
                details: "bad json".to_string(),
                hint: "check".to_string(),
                url: "https://example.com".to_string(),
            },
            FnoxError::ProviderCliNotFound {
                provider: "test".to_string(),
                cli: "op".to_string(),
                install_hint: "brew install".to_string(),
                url: "https://example.com".to_string(),
            },
            FnoxError::Provider("generic error".to_string()),
        ];

        for err in cases {
            assert!(!err.is_auth_error(), "Expected false for {:?}", err);
        }
    }

    #[test]
    fn clone_provider_error_clones_auth_failed() {
        let err = FnoxError::ProviderAuthFailed {
            provider: "test".to_string(),
            details: "unauthorized".to_string(),
            hint: "login".to_string(),
            url: "https://example.com".to_string(),
        };
        assert!(matches!(
            err.clone_provider_error(),
            Some(FnoxError::ProviderAuthFailed { .. })
        ));
    }

    #[test]
    fn clone_provider_error_returns_none_for_non_provider() {
        let err = FnoxError::Provider("generic".to_string());
        assert!(err.clone_provider_error().is_none());
    }

    #[test]
    fn map_batch_error_replaces_secret_name() {
        let err = FnoxError::ProviderSecretNotFound {
            provider: "test".to_string(),
            secret: "original".to_string(),
            hint: "check".to_string(),
            url: "https://example.com".to_string(),
        };
        let mapped = err.map_batch_error("new_secret", "test", "hint", "url");
        match mapped {
            FnoxError::ProviderSecretNotFound { secret, .. } => {
                assert_eq!(secret, "new_secret");
            }
            other => panic!("Expected ProviderSecretNotFound, got {:?}", other),
        }
    }

    #[test]
    fn map_batch_error_falls_back_for_non_provider() {
        let err = FnoxError::Provider("generic".to_string());
        let mapped = err.map_batch_error("secret", "MyProvider", "check config", "https://x.com");
        match mapped {
            FnoxError::ProviderCliFailed { provider, hint, .. } => {
                assert_eq!(provider, "MyProvider");
                assert_eq!(hint, "check config");
            }
            other => panic!("Expected ProviderCliFailed, got {:?}", other),
        }
    }

    #[test]
    fn diagnostic_dynamic_help_and_urls() {
        let profile_err = FnoxError::ProfileNotFound {
            profile: "prod".into(),
            available_profiles: vec!["default".into(), "staging".into()],
        };
        assert_eq!(
            profile_err.code().as_deref(),
            Some("fnox::profile::not_found")
        );
        assert_eq!(
            profile_err.help().as_deref(),
            Some("Available profiles: default, staging")
        );
        assert_eq!(
            profile_err.url().as_deref(),
            Some("https://fnox.jdx.dev/guide/profiles")
        );

        let secret_err = FnoxError::SecretNotFound {
            key: "API_KEY".into(),
            profile: "dev".into(),
            config_path: None,
            suggestion: Some("Did you mean 'API_TOKEN'?".into()),
        };
        let secret_help = secret_err.help().expect("SecretNotFound has help");
        assert!(secret_help.contains("Did you mean 'API_TOKEN'?"));
        assert!(secret_help.contains("fnox init"));
        assert!(secret_help.contains("fnox set API_KEY <value> -P dev"));

        let provider_err = FnoxError::ProviderNotConfigured {
            provider: "vault".into(),
            profile: "prod".into(),
            config_path: Some(std::path::PathBuf::from("/tmp/fnox.toml")),
            suggestion: Some("Did you mean 'age'?".into()),
        };
        let provider_help = provider_err.help().expect("ProviderNotConfigured has help");
        assert!(provider_help.contains("Did you mean 'age'?"));
        assert!(provider_help.contains("[profiles.prod.providers.vault]"));
        assert!(provider_help.contains("Edit: /tmp/fnox.toml"));

        let age_err = FnoxError::AgeIdentityNotFound {
            path: std::path::PathBuf::from("/tmp/age.txt"),
        };
        assert!(
            age_err
                .help()
                .expect("AgeIdentityNotFound has help")
                .contains("age-keygen -o ")
        );
        assert_eq!(
            age_err.url().as_deref(),
            Some("https://github.com/FiloSottile/age")
        );

        let empty_hint = FnoxError::ProviderApiError {
            provider: "test".into(),
            details: "boom".into(),
            hint: String::new(),
            url: String::new(),
        };
        assert!(empty_hint.help().is_none());
        assert!(empty_hint.url().is_none());
    }

    #[test]
    fn diagnostic_source_backed_variants_expose_source_and_labels() {
        let src = Source::new("fnox.toml", "default_provider = \"missing\"\n");
        let span = Span::new(20, 7);

        let cases: Vec<(FnoxError, &str, &str)> = vec![
            (
                FnoxError::ConfigParseErrorWithSource {
                    message: "bad toml".into(),
                    src: src.clone(),
                    span,
                },
                "fnox::config::invalid_toml",
                "parse error here",
            ),
            (
                FnoxError::ProviderNotConfiguredWithSource {
                    provider: "missing".into(),
                    profile: "default".into(),
                    suggestion: None,
                    src: src.clone(),
                    span,
                },
                "fnox::provider::not_configured",
                "provider 'missing' referenced here",
            ),
            (
                FnoxError::DefaultProviderNotFoundWithSource {
                    provider: "missing".into(),
                    profile: "default".into(),
                    src: src.clone(),
                    span,
                },
                "fnox::config::default_provider_not_found",
                "default_provider 'missing' set here, but no such provider exists",
            ),
            (
                FnoxError::ImportParseErrorWithSource {
                    format: "JSON".into(),
                    details: "unexpected token".into(),
                    src: src.clone(),
                    span,
                },
                "fnox::import::parse_failed",
                "parse error here",
            ),
        ];

        for (err, expected_code, expected_label) in cases {
            assert_eq!(err.code().as_deref(), Some(expected_code));
            assert_eq!(
                err.source_code().map(Source::name),
                Some("fnox.toml"),
                "expected source_code for {expected_code}"
            );
            let labels = err.labels();
            assert_eq!(labels.len(), 1);
            assert_eq!(labels[0].span, span);
            assert!(labels[0].primary);
            assert_eq!(labels[0].message.as_deref(), Some(expected_label));
        }
    }

    #[test]
    fn diagnostic_validation_failed_exposes_related_issues() {
        let err = FnoxError::ConfigValidationFailed {
            issues: vec![
                ValidationIssue::with_help("first issue", "fix first"),
                ValidationIssue::with_help("second issue", "fix second"),
            ],
        };
        assert_eq!(
            err.code().as_deref(),
            Some("fnox::config::validation_failed")
        );
        let related = err.related();
        assert_eq!(related.len(), 2);
        assert_eq!(related[0].to_string(), "first issue");
        assert_eq!(related[0].help().as_deref(), Some("fix first"));
        assert_eq!(related[1].to_string(), "second issue");
        assert_eq!(related[1].help().as_deref(), Some("fix second"));
    }
}
