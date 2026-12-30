use crate::error::{FnoxError, Result};
use async_trait::async_trait;
use std::collections::HashMap;
use std::path::PathBuf;

// Provider implementation modules
// Modules behind a Cargo feature are listed with `feature` in their
// providers/*.toml, which gates the generated code that uses them.
pub mod age;
#[cfg(feature = "aws")]
pub mod aws_kms;
#[cfg(feature = "aws")]
pub mod aws_ps;
#[cfg(feature = "aws")]
mod aws_shared;
#[cfg(feature = "aws")]
pub mod aws_sm;
#[cfg(feature = "azure")]
pub mod azure_ac;
#[cfg(all(test, feature = "azure"))]
mod azure_fake;
#[cfg(feature = "azure")]
pub mod azure_kms;
pub(crate) mod azure_shared;
#[cfg(feature = "azure")]
pub mod azure_sm;
pub mod bitwarden;
pub mod bitwarden_sm;
pub mod discovery;
pub mod doppler;
#[cfg(feature = "enpass")]
pub mod enpass;
#[cfg(all(feature = "fido2", not(target_env = "musl")))]
pub mod fido2;
pub mod foks;
#[cfg(all(test, feature = "gcp"))]
pub(crate) mod gcp_fake;
#[cfg(feature = "gcp")]
pub mod gcp_kms;
#[cfg(feature = "gcp")]
pub mod gcp_sm;
pub mod gopass;
pub mod hw_encrypt;
pub mod infisical;
pub mod keepass;
#[cfg(feature = "keeper")]
pub mod keeper_sm;
pub mod keychain;
#[cfg(feature = "kubernetes")]
pub mod kubernetes;
pub mod lua;
pub mod onepassword;
pub mod passage;
pub mod password_store;
pub mod passwordstate;
pub mod plain;
pub mod proton_pass;
pub mod resolved;
pub mod resolver;
pub mod secret_ref;
pub mod string_list;
pub(crate) mod unlocking;
pub mod vault;
pub mod yubikey;
pub mod yubikey_usb;

/// Variables that hold the Enpass master password. Defined here rather than
/// in the `enpass` module so that builds without the `enpass` feature still
/// keep them out of child environments.
pub const ENPASS_PASSWORD_ENV_VARS: &[&str] = &["ENPASS_PASSWORD", "FNOX_ENPASS_PASSWORD"];

pub use bitwarden::BitwardenBackend;
pub use resolver::resolve_provider_config;
pub use secret_ref::{
    OptionProviderSecretRef, OptionStringOrSecretRef, ResolvedStringOrProviderRef,
    StringOrProviderRef, StringOrSecretRef,
};
pub use string_list::StringListOrMap;

/// Provider capabilities - what a provider can do
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderCapability {
    /// Provider can encrypt/decrypt values locally (stores ciphertext in config)
    Encryption,
    /// Provider stores values remotely (stores only references in config)
    RemoteStorage,
    /// Provider fetches values from a remote source (like 1Password, read-only)
    RemoteRead,
}

/// Category for grouping providers in the wizard
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WizardCategory {
    Local,
    PasswordManager,
    CloudKms,
    CloudSecretsManager,
    OsKeychain,
    Plugin,
}

impl WizardCategory {
    /// Display name for the category
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Local => "Local (easy to start)",
            Self::PasswordManager => "Password Manager",
            Self::CloudKms => "Cloud KMS",
            Self::CloudSecretsManager => "Cloud Secrets Manager",
            Self::OsKeychain => "OS Keychain",
            Self::Plugin => "Plugin",
        }
    }

    /// Description for the category
    pub fn description(&self) -> &'static str {
        match self {
            Self::Local => "Plain text or local encryption - no external dependencies",
            Self::PasswordManager => {
                "1Password, Bitwarden, Infisical - use your existing password manager"
            }
            Self::CloudKms => "AWS KMS, Azure Key Vault, GCP KMS - encrypt with cloud keys",
            Self::CloudSecretsManager => {
                "AWS, Azure, GCP, HashiCorp Vault - store secrets remotely"
            }
            Self::OsKeychain => "Use your operating system's secure keychain",
            Self::Plugin => "Custom providers implemented as Lua plugins",
        }
    }

    /// All categories in display order
    pub fn all() -> &'static [WizardCategory] {
        &[
            Self::Local,
            Self::PasswordManager,
            Self::CloudKms,
            Self::CloudSecretsManager,
            Self::OsKeychain,
            Self::Plugin,
        ]
    }
}

/// A field that the wizard needs to collect
#[derive(Debug, Clone)]
pub struct WizardField {
    /// Internal field name (e.g., "region")
    pub name: &'static str,
    /// Prompt shown to user (e.g., "AWS Region:")
    pub label: &'static str,
    /// Placeholder value (e.g., "us-east-1")
    pub placeholder: &'static str,
    /// Whether field must have a value
    pub required: bool,
    /// Whether the wizard should ask a yes/no question instead of text input.
    pub is_boolean: bool,
}

/// Complete wizard metadata for a provider type
#[derive(Debug, Clone)]
pub struct WizardInfo {
    /// Provider type identifier (e.g., "aws-sm")
    pub provider_type: &'static str,
    /// Display name (e.g., "AWS Secrets Manager")
    pub display_name: &'static str,
    /// Short description for selection menu
    pub description: &'static str,
    /// Category for grouping
    pub category: WizardCategory,
    /// Multi-line setup instructions
    pub setup_instructions: &'static str,
    /// Default provider name (e.g., "sm")
    pub default_name: &'static str,
    /// Fields to collect from user
    pub fields: &'static [WizardField],
}

// Include generated code for ProviderConfig and ResolvedProviderConfig enums
mod generated {
    pub(super) mod providers_config {
        include!(concat!(env!("OUT_DIR"), "/generated/providers_config.rs"));
    }
    pub(super) mod providers_methods {
        include!(concat!(env!("OUT_DIR"), "/generated/providers_methods.rs"));
    }
    pub(super) mod providers_instantiate {
        include!(concat!(
            env!("OUT_DIR"),
            "/generated/providers_instantiate.rs"
        ));
    }
    pub(super) mod providers_wizard {
        include!(concat!(env!("OUT_DIR"), "/generated/providers_wizard.rs"));
    }
    pub(super) mod providers_resolver {
        include!(concat!(env!("OUT_DIR"), "/generated/providers_resolver.rs"));
    }
}

// Re-export generated types
pub use generated::providers_config::{ProviderConfig, ResolvedProviderConfig};
pub use generated::providers_instantiate::get_provider_from_resolved;
pub use generated::providers_wizard::ALL_WIZARD_INFO;

/// How a secret being stored is declared, for
/// [`Provider::put_secret_with_options`].
#[derive(Debug, Clone, Copy)]
pub struct WriteOptions {
    /// The secret's `sensitive` setting; true unless the config sets `false`.
    pub sensitive: bool,
}

/// What [`Provider::put_secret`] changes in a store. See [`Provider::write_target`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteTarget {
    pub entry: String,
    /// The part of the entry that is written, or `None` if all of it is replaced
    pub field: Option<String>,
    /// `entry` also identifies the store, so that two providers with different settings that
    /// lead to one entry have equal targets
    pub names_store: bool,
}

impl WriteTarget {
    /// Whether writing one of the two can change what the other wrote
    pub fn overlaps(&self, other: &Self) -> bool {
        self.entry == other.entry
            && (self.field.is_none() || other.field.is_none() || self.field == other.field)
    }
}

#[async_trait]
pub trait Provider: Send + Sync {
    /// Discover item metadata without reading secret fields. Unsupported
    /// providers fail explicitly instead of returning an empty successful list.
    async fn discover(&self, _tags: &[String]) -> Result<Vec<discovery::DiscoveredItem>> {
        Err(crate::error::FnoxError::Provider(
            "This provider does not support item discovery".to_string(),
        ))
    }

    /// Get a secret value from the provider (decrypt if needed)
    async fn get_secret(&self, value: &str) -> Result<String>;

    /// Update the local copy that reads come from, for a provider that keeps one
    async fn refresh(&self) -> Result<()> {
        Ok(())
    }

    /// Get multiple secrets in a batch (more efficient for some providers)
    ///
    /// Takes a slice of (key, value) tuples where:
    /// - key: the environment variable name (e.g., "MY_SECRET")
    /// - value: the provider-specific reference (e.g., "op://vault/item/field")
    ///
    /// Returns a HashMap of successfully resolved secrets. Failures are logged but don't
    /// stop other secrets from being resolved.
    ///
    /// Default implementation fetches secrets in parallel using tokio tasks.
    /// Providers can override this for true batch operations (e.g., single API call)
    /// or different concurrency using `get_secrets_concurrent`.
    async fn get_secrets_batch(
        &self,
        secrets: &[(String, String)],
    ) -> HashMap<String, Result<String>> {
        get_secrets_concurrent(self, secrets, 10).await
    }

    /// Encrypt a value with this provider (for encryption providers)
    async fn encrypt(&self, _value: &str) -> Result<String> {
        // Default implementation for non-encryption providers
        Err(crate::error::FnoxError::Provider(
            "This provider does not support encryption".to_string(),
        ))
    }

    /// Encrypt multiple values in a batch.
    ///
    /// Providers that need user interaction can override this to perform that
    /// interaction once for the entire batch.
    async fn encrypt_secrets_batch(
        &self,
        secrets: &[(String, String)],
    ) -> HashMap<String, Result<String>> {
        let mut encrypted = HashMap::with_capacity(secrets.len());
        for (key, value) in secrets {
            encrypted.insert(key.clone(), self.encrypt(value).await);
        }
        encrypted
    }

    /// Store a secret and return the value to save in config
    ///
    /// This is a unified method for both encryption and remote storage:
    /// - Encryption providers (age, aws-kms): encrypt the value and return ciphertext
    /// - Remote storage providers (aws-sm, keychain): store remotely and return the key name
    /// - Read-only providers: return an error
    ///
    /// Returns the value that should be stored in the config file.
    async fn put_secret(&self, _key: &str, value: &str) -> Result<String> {
        let capabilities = self.capabilities();

        if capabilities.contains(&ProviderCapability::Encryption) {
            // Encryption provider - encrypt and return ciphertext
            self.encrypt(value).await
        } else if capabilities.contains(&ProviderCapability::RemoteStorage) {
            // Remote storage provider - should override this method
            Err(crate::error::FnoxError::Provider(
                "Remote storage provider must implement put_secret".to_string(),
            ))
        } else {
            // Read-only provider
            Err(crate::error::FnoxError::Provider(
                "This provider does not support storing secrets".to_string(),
            ))
        }
    }

    /// What [`Provider::put_secret`] with `key` would change, the same for every way to
    /// write a reference. Changes nothing, and fails if a write is known to fail.
    async fn write_target(&self, key: &str) -> Result<WriteTarget> {
        Ok(WriteTarget {
            entry: key.to_string(),
            field: None,
            names_store: false,
        })
    }

    /// [`Provider::put_secret`] for a caller that knows how the secret is
    /// declared. Only providers whose storage depends on that override it.
    async fn put_secret_with_options(
        &self,
        key: &str,
        value: &str,
        _options: WriteOptions,
    ) -> Result<String> {
        self.put_secret(key, value).await
    }

    /// Get the capabilities of this provider
    fn capabilities(&self) -> Vec<ProviderCapability> {
        // Default: read-only remote provider (like 1Password, Bitwarden)
        vec![ProviderCapability::RemoteRead]
    }

    /// The auth command to offer when this instance fails to authenticate, built from its
    /// resolved fields. A config `auth_command` override takes precedence. `None` falls back
    /// to the provider type's static default.
    fn auth_command(&self) -> Option<String> {
        None
    }

    /// Finish setup that can fail before the provider is used.
    ///
    /// Called when a provider is created from config, so a broken provider
    /// fails there instead of reporting misleading capabilities.
    async fn prepare(&self) -> Result<()> {
        Ok(())
    }

    /// Test if the provider is accessible and properly configured
    async fn test_connection(&self) -> Result<()> {
        // Default implementation does a basic check
        Ok(())
    }
}

/// Fetch secrets concurrently with configurable concurrency limit.
///
/// Helper for providers that want to use the default parallel fetch behavior
/// but with a different concurrency level.
pub async fn get_secrets_concurrent(
    provider: &(impl Provider + ?Sized),
    secrets: &[(String, String)],
    concurrency: usize,
) -> HashMap<String, Result<String>> {
    use futures::stream::{self, StreamExt};

    // Clone the secrets to avoid lifetime issues with async closures
    let secrets_vec: Vec<_> = secrets.to_vec();

    // Fetch all secrets in parallel (up to `concurrency` concurrent)
    let results: Vec<_> = stream::iter(secrets_vec)
        .map(|(key, value)| async move {
            let result = provider.get_secret(&value).await;
            (key, result)
        })
        .buffer_unordered(concurrency)
        .collect()
        .await;

    results.into_iter().collect()
}

impl ProviderConfig {
    /// Get wizard info for providers in a specific category
    pub fn wizard_info_by_category(category: WizardCategory) -> Vec<&'static WizardInfo> {
        ALL_WIZARD_INFO
            .iter()
            .filter(|info| info.category == category)
            .collect()
    }
}

/// Why `provider_config` can't be used here, if it can't: this build of fnox
/// lacks the provider, or it needs a terminal and fnox runs non-interactively.
/// Check this before resolving the provider's settings, so neither case leads to
/// prompts or unrelated errors first.
pub(crate) fn unusable_provider_error(
    provider_name: &str,
    provider_config: &ProviderConfig,
) -> Option<FnoxError> {
    if let Err(error) = provider_config.ensure_in_build() {
        return Some(error);
    }
    if crate::env::is_non_interactive() && provider_config.requires_interactive_auth() {
        return Some(FnoxError::Provider(format!(
            "Provider '{}' requires interactive authentication and cannot be used in non-interactive mode. Use 'fnox exec' instead.",
            provider_name
        )));
    }
    None
}

/// Create a provider from an unresolved provider configuration.
///
/// This is a convenience wrapper that first resolves any secret references in the
/// configuration (using the provided config and profile), then creates the provider.
///
/// For providers that don't have any secret references, this is equivalent to calling
/// `get_provider_from_resolved` directly with a resolved config.
pub async fn get_provider_resolved(
    config: &crate::config::Config,
    profile: &[String],
    provider_name: &str,
    provider_config: &ProviderConfig,
) -> Result<Box<dyn Provider>> {
    let (provider, _) =
        get_provider_and_settings(config, profile, provider_name, provider_config).await?;
    Ok(provider)
}

/// [`get_provider_resolved`], along with the settings it was created from.
pub async fn get_provider_and_settings(
    config: &crate::config::Config,
    profile: &[String],
    provider_name: &str,
    provider_config: &ProviderConfig,
) -> Result<(Box<dyn Provider>, ResolvedProviderConfig)> {
    let resolved = resolve_provider_config(config, profile, provider_name, provider_config).await?;
    let provider =
        get_provider_from_resolved_with_context(config, profile, provider_name, &resolved)?;
    provider.prepare().await?;
    Ok((provider, resolved))
}

pub(crate) fn get_provider_from_resolved_with_context(
    config: &crate::config::Config,
    profile: &[String],
    provider_name: &str,
    resolved: &ResolvedProviderConfig,
) -> Result<Box<dyn Provider>> {
    get_provider_from_resolved_with_context_and_identity_cycle_guard(
        config,
        profile,
        provider_name,
        resolved,
        None,
    )
}

pub(crate) fn get_provider_from_resolved_with_context_and_identity_cycle_guard(
    config: &crate::config::Config,
    profile: &[String],
    provider_name: &str,
    resolved: &ResolvedProviderConfig,
    identity_cycle_guard: Option<age::AgeIdentityCycleGuard>,
) -> Result<Box<dyn Provider>> {
    if let ResolvedProviderConfig::AgeEncryption {
        recipients,
        key_file,
        identity,
        identities,
        default_identity,
    } = resolved
    {
        let source_of = field_sources(config, profile, provider_name);
        let layer = config.provider_layer(profile, provider_name);
        let identities = identities
            .iter()
            .map(|(name, identity)| {
                let identity = match identity {
                    ResolvedStringOrProviderRef::String(path) => {
                        let source = layer
                            .as_ref()
                            .and_then(|layer| layer.identity_source(name))
                            .cloned()
                            .or_else(|| source_of("identities"));
                        ResolvedStringOrProviderRef::String(
                            crate::config_path::resolve_string_relative_to_file(
                                path.clone(),
                                source.as_deref(),
                            ),
                        )
                    }
                    identity => identity.clone(),
                };
                (name.clone(), identity)
            })
            .collect();
        return Ok(Box::new(
            age::AgeEncryptionProvider::new_with_config(
                recipients.clone(),
                crate::config_path::resolve_optional_string_relative_to_file(
                    key_file.clone(),
                    source_of("key_file").as_deref(),
                ),
                identity.clone(),
                std::sync::Arc::new(config.clone()),
                profile.to_vec(),
                provider_name.to_string(),
                identity_cycle_guard,
            )?
            .with_named_identities(identities, default_identity.clone())?,
        ));
    }
    if let ResolvedProviderConfig::KeePass {
        database,
        keyfile,
        password,
    } = resolved
    {
        let source_of = field_sources(config, profile, provider_name);
        let resolved = ResolvedProviderConfig::KeePass {
            database: crate::config_path::resolve_string_relative_to_file(
                database.clone(),
                source_of("database").as_deref(),
            ),
            keyfile: crate::config_path::resolve_optional_string_relative_to_file(
                keyfile.clone(),
                source_of("keyfile").as_deref(),
            ),
            password: password.clone(),
        };
        return get_provider_from_resolved(provider_name, &resolved);
    }
    if let ResolvedProviderConfig::Enpass {
        vault,
        keyfile,
        password,
    } = resolved
    {
        let source_of = field_sources(config, profile, provider_name);
        let resolved = ResolvedProviderConfig::Enpass {
            vault: crate::config_path::resolve_string_relative_to_file(
                vault.clone(),
                source_of("vault").as_deref(),
            ),
            keyfile: crate::config_path::resolve_optional_string_relative_to_file(
                keyfile.clone(),
                source_of("keyfile").as_deref(),
            ),
            password: password.clone(),
        };
        return get_provider_from_resolved(provider_name, &resolved);
    }
    if let ResolvedProviderConfig::PasswordStore {
        prefix,
        store_dir,
        gpg_opts,
    } = resolved
    {
        let source_of = field_sources(config, profile, provider_name);
        let resolved = ResolvedProviderConfig::PasswordStore {
            prefix: prefix.clone(),
            store_dir: crate::config_path::resolve_optional_string_relative_to_file(
                store_dir.clone(),
                source_of("store_dir").as_deref(),
            ),
            gpg_opts: gpg_opts.clone(),
        };
        return get_provider_from_resolved(provider_name, &resolved);
    }
    if let ResolvedProviderConfig::Passage {
        prefix,
        store_dir,
        identities_file,
    } = resolved
    {
        let source_of = field_sources(config, profile, provider_name);
        let resolved = ResolvedProviderConfig::Passage {
            prefix: prefix.clone(),
            store_dir: crate::config_path::resolve_optional_string_relative_to_file(
                store_dir.clone(),
                source_of("store_dir").as_deref(),
            ),
            identities_file: crate::config_path::resolve_optional_string_relative_to_file(
                identities_file.clone(),
                source_of("identities_file").as_deref(),
            ),
        };
        return get_provider_from_resolved(provider_name, &resolved);
    }
    if let ResolvedProviderConfig::Foks {
        prefix,
        team,
        home,
        host,
        bot_token,
    } = resolved
    {
        let source_of = field_sources(config, profile, provider_name);
        let resolved = ResolvedProviderConfig::Foks {
            prefix: prefix.clone(),
            team: team.clone(),
            home: crate::config_path::resolve_optional_string_relative_to_file(
                home.clone(),
                source_of("home").as_deref(),
            ),
            host: host.clone(),
            bot_token: bot_token.clone(),
        };
        return get_provider_from_resolved(provider_name, &resolved);
    }
    if let ResolvedProviderConfig::Plain {
        file: Some(file),
        format,
    } = resolved
    {
        let source_of = field_sources(config, profile, provider_name);
        let resolved = ResolvedProviderConfig::Plain {
            file: Some(crate::config_path::resolve_string_relative_to_file(
                file.clone(),
                source_of("file").as_deref(),
            )),
            format: format.clone(),
        };
        return get_provider_from_resolved(provider_name, &resolved);
    }
    if let ResolvedProviderConfig::KeeperSecretsManager { config_file, token } = resolved {
        let source_of = field_sources(config, profile, provider_name);
        let resolved = ResolvedProviderConfig::KeeperSecretsManager {
            config_file: crate::config_path::resolve_optional_string_relative_to_file(
                config_file.clone(),
                source_of("config_file").as_deref(),
            ),
            token: token.clone(),
        };
        return get_provider_from_resolved(provider_name, &resolved);
    }
    if let ResolvedProviderConfig::Kubernetes {
        context,
        namespace,
        kubeconfig,
        prefix,
    } = resolved
    {
        let source_of = field_sources(config, profile, provider_name);
        let resolved = ResolvedProviderConfig::Kubernetes {
            context: context.clone(),
            namespace: namespace.clone(),
            kubeconfig: crate::config_path::resolve_optional_string_relative_to_file(
                kubeconfig.clone(),
                source_of("kubeconfig").as_deref(),
            ),
            prefix: prefix.clone(),
        };
        return get_provider_from_resolved(provider_name, &resolved);
    }
    if let ResolvedProviderConfig::Lua { plugin, options } = resolved {
        let plugin = if lua::plugin_is_path(plugin) {
            let source_of = field_sources(config, profile, provider_name);
            crate::config_path::resolve_string_relative_to_file(
                plugin.clone(),
                source_of("plugin").as_deref(),
            )
        } else {
            plugin.clone()
        };
        let declared = config.plugins.get(&plugin).cloned();
        return Ok(Box::new(
            lua::LuaProvider::new(provider_name.to_string(), plugin, options.clone())?
                .with_declared_source(declared),
        ));
    }
    if let ResolvedProviderConfig::HashiCorpVault {
        address,
        path,
        token,
        namespace,
        credential_command,
    } = resolved
        && let Some(secret) = config
            .get_providers(profile)?
            .get(provider_name)
            .and_then(vault::saved_token_secret)
    {
        let secret = crate::stored_secret::StoredSecret::new(
            std::sync::Arc::new(config.clone()),
            profile.to_vec(),
            secret.to_string(),
        );
        return Ok(Box::new(
            vault::HashiCorpVaultProvider::new(
                address.clone(),
                path.clone(),
                token.clone(),
                namespace.clone(),
                credential_command.clone(),
            )?
            .with_token_secret(secret),
        ));
    }
    get_provider_from_resolved(provider_name, resolved)
}

/// The file each field of a provider entry resolves relative paths against: the
/// one declaring it, which in a merged entry differs between fields
fn field_sources(
    config: &crate::config::Config,
    profiles: &[String],
    provider_name: &str,
) -> impl Fn(&str) -> Option<PathBuf> {
    let layer = config.provider_layer(profiles, provider_name);
    let entry = provider_source_path(config, profiles, provider_name);
    move |field| {
        layer
            .as_ref()
            .and_then(|layer| layer.field_source(field))
            .cloned()
            .or_else(|| entry.clone())
    }
}

/// Like `field_sources`, and with the name of an entry of `identities`, the file
/// that declares that entry
pub fn path_sources(
    config: &crate::config::Config,
    profiles: &[String],
    provider_name: &str,
) -> impl Fn(&str, Option<&str>) -> Option<PathBuf> {
    let layer = config.provider_layer(profiles, provider_name);
    let source_of = field_sources(config, profiles, provider_name);
    move |field, entry| {
        entry
            .filter(|_| field == "identities")
            .and_then(|name| layer.as_ref()?.identity_source(name).cloned())
            .or_else(|| source_of(field))
    }
}

/// The config file that declares `provider_name`, preferring the selected profiles.
pub fn provider_source_path(
    config: &crate::config::Config,
    profiles: &[String],
    provider_name: &str,
) -> Option<PathBuf> {
    let profiles = config
        .resolve_profiles(profiles)
        .unwrap_or_else(|_| profiles.to_vec());
    for profile in profiles.iter().filter(|p| *p != "default").rev() {
        if let Some(profile_config) = config.profiles.get(profile)
            && profile_config.providers.contains_key(provider_name)
        {
            return profile_config.provider_sources.get(provider_name).cloned();
        }
    }

    config.provider_sources.get(provider_name).cloned()
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, ProfileConfig, ProviderConfig};

    /// A provider type left out of the build still parses, and only using it
    /// fails, naming the feature it needs.
    #[test]
    #[cfg(not(feature = "aws"))]
    fn left_out_provider_parses_and_names_its_feature() {
        let config: ProviderConfig =
            toml_edit::de::from_str("type = \"aws-sm\"\nregion = \"us-east-1\"").unwrap();
        let resolved = config.try_to_resolved().unwrap();
        let err = get_provider_from_resolved("sm", &resolved).err().unwrap();
        assert!(
            matches!(
                &err,
                crate::error::FnoxError::NotInBuild { kind: "Provider", name, help }
                    if name == "aws-sm" && help.contains("`aws` Cargo feature")
            ),
            "{err:?}"
        );
    }

    /// A left-out provider fails before its settings are resolved, so a setting
    /// that references an unknown secret does not hide the missing feature.
    #[cfg(not(feature = "aws"))]
    #[tokio::test]
    async fn left_out_provider_fails_before_resolving_settings() {
        let provider_config: ProviderConfig = toml_edit::de::from_str(
            "type = \"aws-sm\"\nregion = { secret = \"FNOX_TEST_UNDEFINED_REGION\" }",
        )
        .unwrap();
        assert!(matches!(
            provider_config.ensure_in_build(),
            Err(FnoxError::NotInBuild { .. })
        ));
        let err = get_provider_resolved(&Config::new(), &[], "sm", &provider_config)
            .await
            .err()
            .unwrap();
        assert!(
            matches!(&err, FnoxError::NotInBuild { name, .. } if name == "aws-sm"),
            "{err:?}"
        );
    }

    #[test]
    fn provider_source_path_prefers_profile_provider_source() {
        let mut config = Config::new();
        config.provider_sources.insert(
            "pass".to_string(),
            PathBuf::from("/home/user/project/fnox.toml"),
        );

        let mut profile = ProfileConfig::new();
        profile.providers.insert(
            "pass".to_string(),
            ProviderConfig::Plain {
                file: OptionStringOrSecretRef::none(),
                format: OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            },
        );
        profile.provider_sources.insert(
            "pass".to_string(),
            PathBuf::from("/home/user/project/fnox.prod.toml"),
        );
        config.profiles.insert("prod".to_string(), profile);

        assert_eq!(
            provider_source_path(&config, &["prod".to_string()], "pass"),
            Some(PathBuf::from("/home/user/project/fnox.prod.toml")),
        );
    }

    #[test]
    fn provider_source_path_does_not_fall_back_for_profile_provider_override() {
        let mut config = Config::new();
        config.provider_sources.insert(
            "pass".to_string(),
            PathBuf::from("/home/user/project/fnox.toml"),
        );

        let mut profile = ProfileConfig::new();
        profile.providers.insert(
            "pass".to_string(),
            ProviderConfig::Plain {
                file: OptionStringOrSecretRef::none(),
                format: OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            },
        );
        config.profiles.insert("prod".to_string(), profile);

        assert_eq!(
            provider_source_path(&config, &["prod".to_string()], "pass"),
            None
        );
    }

    #[test]
    fn provider_source_path_falls_back_to_top_level_provider_source() {
        let mut config = Config::new();
        config.provider_sources.insert(
            "pass".to_string(),
            PathBuf::from("/home/user/project/fnox.toml"),
        );
        config
            .profiles
            .insert("prod".to_string(), ProfileConfig::new());

        assert_eq!(
            provider_source_path(&config, &["prod".to_string()], "pass"),
            Some(PathBuf::from("/home/user/project/fnox.toml")),
        );
    }

    #[test]
    fn kubernetes_provider_never_enables_daemon_cache() {
        let provider = ProviderConfig::Kubernetes {
            context: OptionStringOrSecretRef::none(),
            namespace: OptionStringOrSecretRef::none(),
            kubeconfig: OptionStringOrSecretRef::none(),
            prefix: OptionStringOrSecretRef::none(),
            auth_command: None,
            daemon_cache: Some(true),
            merge: None,
            cache_ttl: None,
            max_cache_ttl: None,
        };

        assert!(!provider.daemon_cache_enabled());
    }

    #[test]
    fn touch_id_keychain_is_interactive_and_never_uses_daemon_cache() {
        let protected = ProviderConfig::Keychain {
            service: StringOrSecretRef::from("fnox"),
            prefix: OptionStringOrSecretRef::none(),
            touch_id: true,
            auth_command: None,
            daemon_cache: Some(true),
            merge: None,
            cache_ttl: None,
            max_cache_ttl: None,
        };
        assert!(protected.requires_interactive_auth());
        assert!(!protected.daemon_cache_enabled());

        let ordinary = ProviderConfig::Keychain {
            service: StringOrSecretRef::from("fnox"),
            prefix: OptionStringOrSecretRef::none(),
            touch_id: false,
            auth_command: None,
            daemon_cache: Some(true),
            merge: None,
            cache_ttl: None,
            max_cache_ttl: None,
        };
        assert!(!ordinary.requires_interactive_auth());
        assert!(ordinary.daemon_cache_enabled());
    }

    #[test]
    fn keychain_wizard_preserves_touch_id_checkbox_value() {
        let fields = HashMap::from([
            ("service".to_string(), "fnox".to_string()),
            ("touch_id".to_string(), "true".to_string()),
        ]);
        let config = ProviderConfig::from_wizard_fields("keychain", &fields).unwrap();
        let ProviderConfig::Keychain { touch_id, .. } = config else {
            panic!("wizard returned the wrong provider config");
        };
        assert!(touch_id);
    }

    #[cfg(feature = "keeper")]
    #[test]
    fn keeper_config_file_resolves_relative_to_provider_source() {
        let mut config = Config::new();
        config.provider_sources.insert(
            "keeper".to_string(),
            PathBuf::from("/home/user/project/fnox.toml"),
        );
        let resolved = ResolvedProviderConfig::KeeperSecretsManager {
            config_file: Some("./keeper/ksm-config.json".to_string()),
            token: None,
        };

        let error = match get_provider_from_resolved_with_context(
            &config,
            &["default".to_string()],
            "keeper",
            &resolved,
        ) {
            Ok(_) => panic!("missing Keeper configuration unexpectedly initialized"),
            Err(error) => error,
        };

        assert!(
            error
                .to_string()
                .contains("/home/user/project/./keeper/ksm-config.json")
        );
    }
}
