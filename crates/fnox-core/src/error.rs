#![allow(unused_assignments)] // Fields are used by thiserror/miette macros but clippy doesn't see it

use miette::{Diagnostic, NamedSource, SourceSpan};
use std::sync::Arc;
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

#[derive(Error, Debug, Diagnostic)]
pub enum FnoxError {
    // ========================================================================
    // Configuration Errors
    // ========================================================================
    #[error("Configuration file not found: {}", path.display())]
    #[diagnostic(
        code(fnox::config::not_found),
        help("Run 'fnox init' to create a new configuration file"),
        url("https://fnox.jdx.dev/guide/quick-start")
    )]
    ConfigFileNotFound { path: std::path::PathBuf },

    #[error("Failed to read configuration file: {}", path.display())]
    #[diagnostic(
        code(fnox::config::read_failed),
        help("Ensure the config file exists and you have read permissions"),
        url("https://fnox.jdx.dev/reference/configuration")
    )]
    ConfigReadFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to write configuration file: {}", path.display())]
    #[diagnostic(
        code(fnox::config::write_failed),
        help("Check that you have write permissions for the config directory"),
        url("https://fnox.jdx.dev/reference/configuration")
    )]
    ConfigWriteFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Invalid TOML in configuration file")]
    #[diagnostic(
        code(fnox::config::invalid_toml),
        help("Check the TOML syntax in your fnox.toml file"),
        url("https://fnox.jdx.dev/reference/configuration")
    )]
    ConfigParseError {
        #[source]
        source: toml_edit::de::Error,
    },

    /// TOML parse error with source code context for precise error location display.
    #[error("{message}")]
    #[diagnostic(
        code(fnox::config::invalid_toml),
        help("Check the TOML syntax in your configuration file"),
        url("https://fnox.jdx.dev/reference/configuration")
    )]
    ConfigParseErrorWithSource {
        message: String,
        #[source_code]
        src: Arc<NamedSource<Arc<String>>>,
        #[label("parse error here")]
        span: SourceSpan,
    },

    #[error("Failed to serialize configuration to TOML")]
    #[diagnostic(
        code(fnox::config::serialize_failed),
        url("https://fnox.jdx.dev/reference/configuration")
    )]
    ConfigSerializeError {
        #[source]
        source: toml_edit::ser::Error,
    },

    /// Configuration validation failed with one or more issues.
    /// Uses #[related] to display all validation issues together.
    #[error("Configuration validation failed ({})", pluralizer::pluralize("issue", std::cmp::min(issues.len(), isize::MAX as usize) as isize, true))]
    #[diagnostic(
        code(fnox::config::validation_failed),
        help("Fix the issues above in your fnox.toml file"),
        url("https://fnox.jdx.dev/reference/configuration")
    )]
    ConfigValidationFailed {
        #[related]
        issues: Vec<ValidationIssue>,
    },

    /// Backward compatibility for ConfigNotFound with custom message/help
    #[error("{message}")]
    #[diagnostic(help("{help}"))]
    ConfigNotFound { message: String, help: String },

    /// A remote provider took a new value, but the config pointing to it could
    /// not be updated
    #[error("Stored '{key}' in provider '{provider}', but failed to update the config: {source}")]
    #[diagnostic(code(fnox::config::remote_write_not_recorded))]
    RemoteWriteNotRecorded {
        key: String,
        provider: String,
        #[source]
        source: Box<FnoxError>,
    },

    /// A write failed, and a `source` file it had already replaced could not be
    /// put back
    #[error("{source}; {} could not be restored and may hold the new value: {restore}", path.display())]
    #[diagnostic(code(fnox::config::source_not_restored))]
    SourceNotRestored {
        path: std::path::PathBuf,
        #[source]
        source: Box<FnoxError>,
        restore: Box<FnoxError>,
    },

    /// An error the daemon reported, already formatted where it happened
    #[error("{0}")]
    #[diagnostic(code(fnox::daemon::error))]
    Daemon(String),

    /// Generic config error for cases not covered by specific variants
    #[error("Configuration error: {0}")]
    #[diagnostic(code(fnox::config::error))]
    Config(String),

    // ========================================================================
    // Plugin Errors
    // ========================================================================
    #[error("plugin '{plugin}': {details}")]
    #[diagnostic(
        code(fnox::plugin::error),
        help("{help}"),
        url("https://fnox.jdx.dev/providers/lua")
    )]
    Plugin {
        plugin: String,
        details: String,
        help: String,
    },

    // ========================================================================
    // Profile Errors
    // ========================================================================
    #[error("Profile '{profile}' not found")]
    #[diagnostic(
        code(fnox::profile::not_found),
        help("Available profiles: {}", available_profiles.join(", ")),
        url("https://fnox.jdx.dev/guide/profiles")
    )]
    ProfileNotFound {
        profile: String,
        available_profiles: Vec<String>,
    },

    #[error("Profile inheritance cycle detected: {cycle}")]
    #[diagnostic(
        code(fnox::profile::inheritance_cycle),
        help("Remove one of the inherits entries in the cycle"),
        url("https://fnox.jdx.dev/guide/profiles")
    )]
    ProfileInheritanceCycle { cycle: String },

    // ========================================================================
    // Secret Errors
    // ========================================================================
    #[error("Secret '{key}' is read-only, so fnox will not write it")]
    #[diagnostic(
        code(fnox::secret::read_only),
        help(
            "A config entry sets `read_only = true` because the value is managed outside fnox. Change it there, or remove that setting to let fnox write it"
        ),
        url("https://fnox.jdx.dev/reference/configuration#read-only")
    )]
    SecretReadOnly { key: String },

    #[error("Secret '{key}' not found in profile '{profile}'{}",
        config_path.as_ref()
            .map(|p| format!("\n  Config file: {}", p.display()))
            .unwrap_or_else(|| "\n  (not defined in any config file)".to_string())
    )]
    #[diagnostic(
        code(fnox::secret::not_found),
        help(
            "{suggestion}{init_help}Available actions:\n  • View defined secrets: fnox list -P {profile} --sources\n  • Add this secret: fnox set {key} <value> -P {profile}{file_suggest}",
            suggestion = suggestion.as_ref()
                .map(|s| format!("{}\n\n", s))
                .unwrap_or_default(),
            init_help = if config_path.is_none() {
                "No configuration file found. Create one with:\n  • fnox init\n\n"
            } else {
                ""
            },
            file_suggest = config_path.as_ref()
                .map(|p| format!("\n  • Edit config file: {}", p.display()))
                .unwrap_or_default()
        ),
        url("https://fnox.jdx.dev/guide/what-is-fnox")
    )]
    SecretNotFound {
        key: String,
        profile: String,
        config_path: Option<std::path::PathBuf>,
        suggestion: Option<String>,
    },

    #[error("Failed to decode secret: {details}")]
    #[diagnostic(code(fnox::secret::decode_failed))]
    SecretDecodeFailed { details: String },

    #[error(
        "fnox env cannot provide: {}",
        env_keys_rejected_summary(unknown, not_injectable)
    )]
    #[diagnostic(code(fnox::env::keys_rejected), help("{help}"))]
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
    #[diagnostic(
        code(fnox::provider::not_configured),
        help(
            "{suggestion}To configure this provider:\n  \
            1. Add provider configuration to your fnox.toml:\n     \
            [profiles.{profile}.providers.{provider}]\n     \
            type = \"age\"  # or other provider type\n  \
            2. Or configure it globally:\n     \
            [providers.{provider}]\n     \
            type = \"age\"{file}",
            suggestion = suggestion.as_ref()
                .map(|s| format!("{}\n\n", s))
                .unwrap_or_default(),
            file = config_path.as_ref()
                .map(|p| format!("\n  Edit: {}", p.display()))
                .unwrap_or_default()
        ),
        url("https://fnox.jdx.dev/providers/overview")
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
    #[diagnostic(
        code(fnox::not_in_build),
        url("https://fnox.jdx.dev/guide/installation")
    )]
    NotInBuild {
        kind: &'static str,
        name: String,
        #[help]
        help: String,
    },

    /// Provider not configured error with source code context showing where the provider is referenced.
    #[error("Provider '{provider}' not configured in profile '{profile}'")]
    #[diagnostic(
        code(fnox::provider::not_configured),
        help(
            "{suggestion}Add the provider to your config:\n  \
            [providers.{provider}]\n  \
            type = \"age\"  # or other provider type",
            suggestion = suggestion.as_ref()
                .map(|s| format!("{}\n\n", s))
                .unwrap_or_default()
        ),
        url("https://fnox.jdx.dev/providers")
    )]
    ProviderNotConfiguredWithSource {
        provider: String,
        profile: String,
        suggestion: Option<String>,
        #[source_code]
        src: Arc<NamedSource<Arc<String>>>,
        #[label("provider '{provider}' referenced here")]
        span: SourceSpan,
    },

    /// Default provider not found error with source code context showing where it was configured.
    #[error("Default provider '{provider}' not found in profile '{profile}'")]
    #[diagnostic(
        code(fnox::config::default_provider_not_found),
        help(
            "The configured default_provider references a provider that doesn't exist.\n\
            Add the provider to your config:\n  \
            [providers.{provider}]\n  \
            type = \"age\"  # or other provider type"
        ),
        url("https://fnox.jdx.dev/providers")
    )]
    DefaultProviderNotFoundWithSource {
        provider: String,
        profile: String,
        #[source_code]
        src: Arc<NamedSource<Arc<String>>>,
        #[label("default_provider '{provider}' set here, but no such provider exists")]
        span: SourceSpan,
    },

    /// Generic provider error for cases not covered by specific variants
    #[error("Provider error: {0}")]
    #[diagnostic(code(fnox::provider::error))]
    Provider(String),

    #[error("{provider}: CLI tool '{cli}' not found")]
    #[diagnostic(
        code(fnox::provider::cli_not_found),
        help(
            "Install the {cli} CLI tool:\n  \
            {install_hint}"
        ),
        url("{url}")
    )]
    ProviderCliNotFound {
        provider: String,
        cli: String,
        install_hint: String,
        url: String,
    },

    #[error("{provider}: command failed: {details}")]
    #[diagnostic(code(fnox::provider::cli_failed), help("{hint}"), url("{url}"))]
    ProviderCliFailed {
        provider: String,
        details: String,
        hint: String,
        url: String,
    },

    #[error("{provider}: authentication failed: {details}")]
    #[diagnostic(code(fnox::provider::auth_failed), help("{hint}"), url("{url}"))]
    ProviderAuthFailed {
        provider: String,
        details: String,
        hint: String,
        url: String,
    },

    #[error("{provider}: secret '{secret}' not found")]
    #[diagnostic(
        code(fnox::provider::secret_not_found),
        help(
            "The secret '{secret}' does not exist in {provider}.\n\
            {hint}"
        ),
        url("{url}")
    )]
    ProviderSecretNotFound {
        provider: String,
        secret: String,
        hint: String,
        url: String,
    },

    #[error("{provider}: invalid response: {details}")]
    #[diagnostic(code(fnox::provider::invalid_response), help("{hint}"), url("{url}"))]
    ProviderInvalidResponse {
        provider: String,
        details: String,
        hint: String,
        url: String,
    },

    #[error("{provider}: API error: {details}")]
    #[diagnostic(code(fnox::provider::api_error), help("{hint}"), url("{url}"))]
    ProviderApiError {
        provider: String,
        details: String,
        hint: String,
        url: String,
    },

    #[error("{what} did not answer within {timeout}")]
    #[diagnostic(
        code(fnox::provider::timed_out),
        help(
            "fnox stopped waiting after --timeout / FNOX_TIMEOUT. The provider may be waiting \
            for an approval or sign-in; complete it and try again, or raise the timeout."
        )
    )]
    TimedOut { what: String, timeout: String },

    #[error("Circular dependency detected in provider configuration for '{provider}'")]
    #[diagnostic(
        code(fnox::provider::config_cycle),
        help(
            "Resolution path: {cycle}\n\
            Break the cycle by using a literal value or environment variable for one provider."
        ),
        url("https://fnox.jdx.dev/guide/what-is-fnox")
    )]
    ProviderConfigCycle { provider: String, cycle: String },

    #[error(
        "Failed to resolve secret '{secret}' for provider '{provider}' configuration: {details}"
    )]
    #[diagnostic(
        code(fnox::provider::config_resolution_failed),
        help(
            "Ensure the secret '{secret}' is defined in your config or as an environment variable"
        ),
        url("https://fnox.jdx.dev/guide/what-is-fnox")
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
    #[diagnostic(
        code(fnox::encryption::age::not_configured),
        help(
            "Add age encryption to your config:\n  [encryption]\n  type = \"age\"\n  key_file = \"age.txt\""
        ),
        url("https://fnox.jdx.dev/providers/age")
    )]
    AgeNotConfigured,

    #[error("Age identity file not found: {}", path.display())]
    #[diagnostic(
        code(fnox::encryption::age::identity_not_found),
        help("Create an age identity with: age-keygen -o {}", crate::env::FNOX_CONFIG_DIR.join("age.txt").display()),
        url("https://github.com/FiloSottile/age")
    )]
    AgeIdentityNotFound { path: std::path::PathBuf },

    #[error("Failed to read age identity file: {}", path.display())]
    #[diagnostic(
        code(fnox::encryption::age::identity_read_failed),
        help("Ensure the identity file exists and is readable"),
        url("https://fnox.jdx.dev/providers/age")
    )]
    AgeIdentityReadFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to parse age identity: {details}")]
    #[diagnostic(
        code(fnox::encryption::age::identity_parse_failed),
        help("Ensure the identity file contains a valid age secret key"),
        url("https://fnox.jdx.dev/providers/age")
    )]
    AgeIdentityParseFailed { details: String },

    #[error("Age encryption failed: {details}")]
    #[diagnostic(
        code(fnox::encryption::age::encrypt_failed),
        help("Ensure your age public key is configured correctly"),
        url("https://fnox.jdx.dev/providers/age")
    )]
    AgeEncryptionFailed { details: String },

    #[error("Age decryption failed: {details}")]
    #[diagnostic(
        code(fnox::encryption::age::decrypt_failed),
        help(
            "Ensure you have the correct age identity file or FNOX_AGE_KEY environment variable set"
        ),
        url("https://fnox.jdx.dev/providers/age")
    )]
    AgeDecryptionFailed { details: String },

    // ========================================================================
    // Editor Errors
    // ========================================================================
    #[error("Failed to launch editor: {editor}")]
    #[diagnostic(code(fnox::editor::launch_failed))]
    EditorLaunchFailed {
        editor: String,
        #[source]
        source: std::io::Error,
    },

    #[error("Editor exited with non-zero status: {status}")]
    #[diagnostic(code(fnox::editor::exit_failed))]
    EditorExitFailed { editor: String, status: i32 },

    // ========================================================================
    // Lease Errors
    // ========================================================================
    #[error("Lease '{lease}' produced credentials but key '{key}' was absent")]
    #[diagnostic(
        code(fnox::lease::contract_violation),
        help(
            "The lease backend '{lease}' declared it would produce env var '{key}' \
             (via produces_env_var()), but the credential map returned at runtime \
             did not contain it. For Vault backends, verify that the remote secret \
             path contains the key specified in your env_map configuration. For \
             other backends, this may indicate a bug in the backend implementation."
        )
    )]
    LeaseContractViolation { lease: String, key: String },

    // ========================================================================
    // Command Execution Errors
    // ========================================================================
    #[error("No command specified")]
    #[diagnostic(
        code(fnox::command::not_specified),
        help("Provide a command to run with your secrets. Example: fnox exec -- npm start"),
        url("https://fnox.jdx.dev/cli/exec")
    )]
    CommandNotSpecified,

    #[error("Command execution failed: {command}")]
    #[diagnostic(code(fnox::command::execution_failed))]
    CommandExecutionFailed {
        command: String,
        #[source]
        source: std::io::Error,
    },

    #[error("--replace cannot be used with file-based secrets: {secrets}")]
    #[diagnostic(
        code(fnox::command::replace_with_file_secrets),
        help(
            "Run without --replace so fnox can remove temporary secret files after the command exits"
        )
    )]
    ExecReplaceFileSecrets { secrets: String },

    #[error("--replace cannot be used with credential leases")]
    #[diagnostic(
        code(fnox::command::replace_with_leases),
        help("Run without --replace so fnox can manage the lease lifecycle")
    )]
    ExecReplaceLeases,

    #[error("output redaction cannot be combined with --replace")]
    #[diagnostic(
        code(fnox::command::replace_with_redact),
        help(
            "fnox cannot filter output after --replace hands the process to the command; pass --no-redact to run it unfiltered"
        )
    )]
    ExecReplaceRedact,

    #[error("Failed to configure signal handling for --replace")]
    #[diagnostic(code(fnox::command::replace_signal_setup))]
    ExecReplaceSignalSetup {
        #[source]
        source: std::io::Error,
    },

    // ========================================================================
    // Import Errors
    // ========================================================================
    #[error("Cannot import over read-only secrets: {keys}")]
    #[diagnostic(
        code(fnox::import::read_only),
        help(
            "Nothing was imported. Leave these keys out of the input, or exclude them with --filter"
        ),
        url("https://fnox.jdx.dev/reference/configuration#read-only")
    )]
    ImportReadOnlySecrets { keys: String },

    #[error("When importing from stdin, --force or --dry-run is required")]
    #[diagnostic(
        code(fnox::import::stdin_requires_force),
        help(
            "Stdin is consumed during import and cannot be used for the confirmation prompt.\n\n\
            Use: fnox import --force < input.env\n\
            Or:  fnox import --dry-run < input.env  (to preview without changes)\n\
            Or:  cat input.env | fnox import --force"
        ),
        url("https://fnox.jdx.dev/cli/import")
    )]
    ImportStdinRequiresForce,

    #[error("Invalid regex filter pattern: {pattern}: {details}")]
    #[diagnostic(
        code(fnox::filter::invalid_regex),
        help("Ensure the filter is a valid regular expression")
    )]
    InvalidRegexFilter { pattern: String, details: String },

    #[error("Failed to read import source: {}", path.display())]
    #[diagnostic(
        code(fnox::import::read_failed),
        help("Ensure the file exists and you have read permissions"),
        url("https://fnox.jdx.dev/cli/import")
    )]
    ImportReadFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to encrypt secret '{key}' with provider '{provider}': {details}")]
    #[diagnostic(
        code(fnox::import::encryption_failed),
        help("Check the provider configuration and ensure the encryption key is available"),
        url("https://fnox.jdx.dev/cli/import")
    )]
    ImportEncryptionFailed {
        key: String,
        provider: String,
        details: String,
    },

    /// Import parse error with source code context for precise error location display.
    #[error("Failed to parse {format} input: {details}")]
    #[diagnostic(
        code(fnox::import::parse_failed),
        help("Check the {format} syntax in the input file"),
        url("https://fnox.jdx.dev/cli/import")
    )]
    ImportParseErrorWithSource {
        format: String,
        details: String,
        #[source_code]
        src: Arc<NamedSource<Arc<String>>>,
        #[label("parse error here")]
        span: SourceSpan,
    },

    #[error("Provider '{provider}' cannot be used for import")]
    #[diagnostic(
        code(fnox::import::provider_unsupported),
        help("{help}"),
        url("https://fnox.jdx.dev/cli/import")
    )]
    ImportProviderUnsupported { provider: String, help: String },

    // ========================================================================
    // Scan Errors
    // ========================================================================
    #[error("Potential secrets found during scan")]
    #[diagnostic(
        code(fnox::scan::secrets_found),
        help("Review the findings above and remove or move secrets into a provider"),
        url("https://fnox.jdx.dev/cli/scan")
    )]
    ScanSecretsFound,

    // ========================================================================
    // Sync Errors
    // ========================================================================
    #[error("Provider '{provider}' cannot be used as a sync target")]
    #[diagnostic(
        code(fnox::sync::target_unsupported),
        help(
            "The target provider must support encryption (e.g., 'age', 'aws-kms'). Remote storage providers cannot be used as sync targets."
        ),
        url("https://fnox.jdx.dev/cli/sync")
    )]
    SyncTargetProviderUnsupported { provider: String },

    #[error("Failed to encrypt secret '{key}' with provider '{provider}': {details}")]
    #[diagnostic(
        code(fnox::sync::encryption_failed),
        help("Check the provider configuration and ensure the encryption key is available"),
        url("https://fnox.jdx.dev/cli/sync")
    )]
    SyncEncryptionFailed {
        key: String,
        provider: String,
        details: String,
    },

    // ========================================================================
    // Re-encrypt Errors
    // ========================================================================
    #[error("Failed to re-encrypt secret '{key}' with provider '{provider}': {details}")]
    #[diagnostic(
        code(fnox::reencrypt::encryption_failed),
        help(
            "Check the provider configuration and ensure the encryption key/recipients are available"
        ),
        url("https://fnox.jdx.dev/cli/reencrypt")
    )]
    ReencryptEncryptionFailed {
        key: String,
        provider: String,
        details: String,
    },

    #[error("Failed to decrypt secret '{key}' — cannot re-encrypt: {details}")]
    #[diagnostic(
        code(fnox::reencrypt::decrypt_failed),
        help("Ensure you have the correct private key for the current recipients"),
        url("https://fnox.jdx.dev/cli/reencrypt")
    )]
    ReencryptDecryptFailed { key: String, details: String },

    #[error("Failed to create directory: {}", path.display())]
    #[diagnostic(
        code(fnox::io::create_dir_failed),
        help("Ensure you have write permissions for the parent directory")
    )]
    CreateDirFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    // ========================================================================
    // Input/Output Errors
    // ========================================================================
    #[error("Failed to write export to file: {}", path.display())]
    #[diagnostic(
        code(fnox::export::write_failed),
        help("Ensure you have write permissions for the output path"),
        url("https://fnox.jdx.dev/cli/export")
    )]
    ExportWriteFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to read from stdin")]
    #[diagnostic(code(fnox::io::stdin_read_failed))]
    StdinReadFailed {
        #[source]
        source: std::io::Error,
    },

    #[error("Failed to read secret file: {}", path.display())]
    #[diagnostic(
        code(fnox::io::secret_file_read_failed),
        help("Ensure the file exists, contains valid UTF-8, and you have read permissions")
    )]
    SecretFileReadFailed {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },

    // ========================================================================
    // Generic I/O Errors (fallback)
    // ========================================================================
    #[error("I/O error: {0}")]
    #[diagnostic(code(fnox::io::error))]
    Io(#[from] std::io::Error),

    // ========================================================================
    // JSON/YAML Errors
    // ========================================================================
    #[error("JSON error")]
    #[diagnostic(code(fnox::json::error))]
    Json {
        #[source]
        source: serde_json::Error,
    },

    #[error("YAML error")]
    #[diagnostic(code(fnox::yaml::error))]
    Yaml {
        #[source]
        source: serde_yaml::Error,
    },

    #[error("TOML serialization error")]
    #[diagnostic(code(fnox::toml::error))]
    Toml {
        #[source]
        source: toml_edit::ser::Error,
    },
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

// Keep this for backward compatibility with existing miette::miette!() calls
// We'll phase these out in Phase 2
impl From<miette::ErrReport> for FnoxError {
    fn from(err: miette::ErrReport) -> Self {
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
}
