//! Provider configuration resolution.
//!
//! This module handles resolving `ProviderConfig` to `ResolvedProviderConfig` by
//! looking up any secret references in the configuration or environment.
//!
//! The resolution process supports recursive secret references (a provider's config
//! can reference a secret from another provider) and detects circular dependencies.

use crate::config::Config;
use crate::env;
use crate::error::{FnoxError, Result};
use crate::suggest::{find_similar, format_suggestions};
use std::collections::HashSet;

use super::secret_ref::{OptionProviderSecretRef, OptionStringOrSecretRef, StringOrSecretRef};
use super::{ProviderConfig, ResolvedProviderConfig};

/// Context for resolving provider configurations, tracking the resolution stack
/// to detect circular dependencies.
pub struct ResolutionContext {
    /// Stack of provider names currently being resolved (for cycle detection)
    provider_stack: HashSet<String>,
    /// Stack path for error messages
    resolution_path: Vec<String>,
    /// Secret references that failed because the secret has no value, by
    /// provider and secret, as opposed to a value that could not be read
    without_value: HashSet<(String, String)>,
}

impl ResolutionContext {
    /// Create a new resolution context
    pub fn new() -> Self {
        Self {
            provider_stack: HashSet::new(),
            resolution_path: Vec::new(),
            without_value: HashSet::new(),
        }
    }

    fn note_without_value(&mut self, provider_name: &str, secret_name: &str) {
        self.without_value
            .insert((provider_name.to_string(), secret_name.to_string()));
    }

    /// Whether `secret_name`, referenced by `provider_name`, failed to resolve
    /// because nothing holds a value for it.
    fn is_without_value(&self, provider_name: &str, secret_name: &str) -> bool {
        self.without_value
            .contains(&(provider_name.to_string(), secret_name.to_string()))
    }

    /// Check if we're already resolving this provider (cycle detection)
    fn is_resolving(&self, provider_name: &str) -> bool {
        self.provider_stack.contains(provider_name)
    }

    /// Push a provider onto the resolution stack
    pub fn push(&mut self, provider_name: &str) {
        self.provider_stack.insert(provider_name.to_string());
        self.resolution_path.push(provider_name.to_string());
    }

    /// Pop a provider from the resolution stack
    pub fn pop(&mut self) {
        if let Some(provider_name) = self.resolution_path.pop() {
            self.provider_stack.remove(&provider_name);
        }
    }

    /// Get the current resolution path as a string for error messages
    fn path_string(&self) -> String {
        self.resolution_path.join(" -> ")
    }
}

impl Default for ResolutionContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Resolve a `ProviderConfig` to a `ResolvedProviderConfig` by resolving any secret references.
///
/// This function handles recursive resolution - if a provider's config references a secret
/// that itself uses another provider, that provider's config will also be resolved.
///
/// # Arguments
/// * `config` - The full configuration containing secrets and providers
/// * `profile` - The profile to use for secret lookups
/// * `provider_name` - The name of the provider being resolved (for cycle detection)
/// * `provider_config` - The provider configuration to resolve
///
/// # Returns
/// A `ResolvedProviderConfig` with all secret references replaced with actual values.
pub async fn resolve_provider_config(
    config: &Config,
    profile: &[String],
    provider_name: &str,
    provider_config: &ProviderConfig,
) -> Result<ResolvedProviderConfig> {
    let mut ctx = ResolutionContext::new();
    resolve_provider_config_with_context(config, profile, provider_name, provider_config, &mut ctx)
        .await
}

/// Internal function that carries the resolution context for cycle detection.
pub fn resolve_provider_config_with_context<'a>(
    config: &'a Config,
    profile: &'a [String],
    provider_name: &'a str,
    provider_config: &'a ProviderConfig,
    ctx: &'a mut ResolutionContext,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<ResolvedProviderConfig>> + Send + 'a>>
{
    Box::pin(async move {
        // Check for circular dependency
        if ctx.is_resolving(provider_name) {
            return Err(FnoxError::ProviderConfigCycle {
                provider: provider_name.to_string(),
                cycle: format!("{} -> {}", ctx.path_string(), provider_name),
            });
        }

        // A provider left out of this build can't use its settings, so don't
        // resolve them (which may prompt or fail for unrelated reasons).
        provider_config.ensure_in_build()?;

        // Push onto resolution stack
        ctx.push(provider_name);

        // Resolve using generated match (capturing result to ensure cleanup on error)
        let mut result = super::generated::providers_resolver::resolve_provider_config_match(
            config,
            profile,
            provider_name,
            provider_config,
            ctx,
        )
        .await;

        // A saved Vault login without a value is not a broken setting: the
        // provider logs in with `credential_command` and stores the token. A
        // value that exists but cannot be read stays an error, so a working
        // token is not replaced because of, say, a missing decryption key.
        if let Err(FnoxError::ProviderConfigResolutionFailed {
            provider,
            secret,
            details,
        }) = &result
            && provider == provider_name
            && super::vault::saved_token_secret(provider_config) == Some(secret.as_str())
            && ctx.is_without_value(provider_name, secret)
        {
            super::vault::note_missing_saved_token(provider_name, secret, details);
            let mut without_token = provider_config.clone();
            if let ProviderConfig::HashiCorpVault { token, .. } = &mut without_token {
                *token = OptionStringOrSecretRef::none();
            }
            result = super::generated::providers_resolver::resolve_provider_config_match(
                config,
                profile,
                provider_name,
                &without_token,
                ctx,
            )
            .await;
        }

        // Pop from resolution stack (always runs, even on error)
        ctx.pop();

        result
    })
}

/// Describe a provider field for template error messages.
fn provider_field(provider_name: &str, field_name: &str) -> String {
    format!("'{field_name}' of provider '{provider_name}'")
}

/// Fields that are templates rendered later with their own context
/// (`credential_command` sees `address`, `path` and `namespace`), so the profile
/// context must not render them first.
const SELF_RENDERED_FIELDS: &[&str] = &["credential_command"];

/// Render the profile template context into a literal provider field value.
fn render_literal(
    value: &str,
    profile: &[String],
    provider_name: &str,
    field_name: &str,
) -> Result<String> {
    if SELF_RENDERED_FIELDS.contains(&field_name) {
        return Ok(value.to_string());
    }
    crate::template::render(value, profile, &provider_field(provider_name, field_name))
        .map(|rendered| rendered.into_owned())
}

/// Resolve a required `StringOrSecretRef` field to its actual string value.
pub fn resolve_required<'a>(
    config: &'a Config,
    profile: &'a [String],
    provider_name: &'a str,
    field_name: &'a str,
    value: &'a StringOrSecretRef,
    ctx: &'a mut ResolutionContext,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>> {
    Box::pin(async move {
        match value {
            StringOrSecretRef::Literal(s) => render_literal(s, profile, provider_name, field_name),
            StringOrSecretRef::SecretRef { secret } => {
                resolve_secret_ref(
                    config,
                    profile,
                    provider_name,
                    secret,
                    !SELF_RENDERED_FIELDS.contains(&field_name),
                    ctx,
                )
                .await
            }
        }
    })
}

/// Resolve an optional `OptionStringOrSecretRef` field to its actual value.
pub fn resolve_option<'a>(
    config: &'a Config,
    profile: &'a [String],
    provider_name: &'a str,
    field_name: &'a str,
    value: &'a OptionStringOrSecretRef,
    ctx: &'a mut ResolutionContext,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<String>>> + Send + 'a>> {
    Box::pin(async move {
        match value.as_ref() {
            None => Ok(None),
            Some(StringOrSecretRef::Literal(s)) => {
                render_literal(s, profile, provider_name, field_name).map(Some)
            }
            Some(StringOrSecretRef::SecretRef { secret }) => {
                let resolved = resolve_secret_ref(
                    config,
                    profile,
                    provider_name,
                    secret,
                    !SELF_RENDERED_FIELDS.contains(&field_name),
                    ctx,
                )
                .await?;
                Ok(Some(resolved))
            }
        }
    })
}

/// Resolve an optional provider-backed secret reference to its actual value.
pub fn resolve_provider_ref<'a>(
    config: &'a Config,
    profile: &'a [String],
    value: &'a OptionProviderSecretRef,
    ctx: &'a mut ResolutionContext,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<String>>> + Send + 'a>> {
    resolve_provider_ref_with_identity_cycle_guard(
        config,
        profile,
        value,
        ctx,
        super::age::AgeIdentityCycleGuard::default(),
    )
}

/// Reports a failure to produce a value for a provider's own settings as a
/// configuration failure, so it is not mistaken for a missing key. Errors that
/// already say what is wrong with the configuration, and auth failures (which
/// can be retried after signing in), keep their variant.
fn settings_failure(error: FnoxError, provider: &str, secret: &str) -> FnoxError {
    match error {
        FnoxError::ProviderConfigResolutionFailed { .. }
        | FnoxError::ProviderConfigCycle { .. }
        | FnoxError::NotInBuild { .. }
        | FnoxError::ProviderAuthFailed { .. } => error,
        error => FnoxError::ProviderConfigResolutionFailed {
            provider: provider.to_string(),
            secret: secret.to_string(),
            details: error.to_string(),
        },
    }
}

pub fn resolve_provider_ref_with_identity_cycle_guard<'a>(
    config: &'a Config,
    profile: &'a [String],
    value: &'a OptionProviderSecretRef,
    ctx: &'a mut ResolutionContext,
    identity_cycle_guard: super::age::AgeIdentityCycleGuard,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Option<String>>> + Send + 'a>> {
    Box::pin(async move {
        let Some(provider_ref) = value.as_ref() else {
            return Ok(None);
        };

        let providers = config.get_providers(profile)?;
        let Some(provider_config) = providers.get(&provider_ref.provider) else {
            let available_providers: Vec<_> = providers.keys().map(|s| s.as_str()).collect();
            let similar = find_similar(&provider_ref.provider, available_providers);
            let suggestion = format_suggestions(&similar);

            // The reference is part of a provider's own settings, so an
            // undefined provider is a configuration failure, not a missing key.
            let error = FnoxError::ProviderNotConfigured {
                provider: provider_ref.provider.clone(),
                profile: profile.join(","),
                config_path: config.provider_sources.get(&provider_ref.provider).cloned(),
                suggestion,
            };
            return Err(FnoxError::ProviderConfigResolutionFailed {
                provider: provider_ref.provider.clone(),
                secret: provider_ref.value.clone(),
                details: error.to_string(),
            });
        };

        if let Some(error) = super::unusable_provider_error(&provider_ref.provider, provider_config)
        {
            return Err(error);
        }

        let resolved_provider = resolve_provider_config_with_context(
            config,
            profile,
            &provider_ref.provider,
            provider_config,
            ctx,
        )
        .await
        .map_err(|e| settings_failure(e, &provider_ref.provider, &provider_ref.value))?;
        let provider = super::get_provider_from_resolved_with_context_and_identity_cycle_guard(
            config,
            profile,
            &provider_ref.provider,
            &resolved_provider,
            Some(identity_cycle_guard),
        )
        .map_err(|e| settings_failure(e, &provider_ref.provider, &provider_ref.value))?;

        provider
            .get_secret(&provider_ref.value)
            .await
            .map(Some)
            .map_err(|e| settings_failure(e, &provider_ref.provider, &provider_ref.value))
    })
}

/// Resolve a secret reference by name.
///
/// This looks up the secret in config first, then falls back to environment variable.
/// If the secret is defined in config and uses another provider, that provider's
/// config will also be resolved recursively.
fn resolve_secret_ref<'a>(
    config: &'a Config,
    profile: &'a [String],
    provider_name: &'a str,
    secret_name: &'a str,
    render_templates: bool,
    ctx: &'a mut ResolutionContext,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String>> + Send + 'a>> {
    Box::pin(async move {
        // First, try to find the secret in config
        let secrets = config.get_secrets(profile)?;

        if let Some(secret_config) = secrets.get(secret_name) {
            let forwarded = crate::forward::forwards(config, secret_name, secret_config);
            if forwarded {
                let answer = crate::forward::read(&[secret_name.to_string()])
                    .await
                    .remove(secret_name)
                    .expect("every requested name has a result");
                match answer {
                    Ok(value) => return Ok(value),
                    Err(error) if secret_config.default.is_none() => {
                        return Err(settings_failure(error, provider_name, secret_name));
                    }
                    Err(error) => {
                        tracing::warn!("Using the default of secret '{secret_name}': {error}");
                    }
                }
            }

            // Secret found in config - resolve it
            if !forwarded
                && let Some(secret_provider_name) = secret_config.provider()
                && let Some(provider_value) = secret_config.value()
            {
                // This secret uses a provider - need to resolve that provider first
                // A failure to produce the value (the referenced secret's own
                // provider can't be set up, or its key is missing) means the
                // outer provider's settings don't resolve, so report it as a
                // configuration failure rather than a missing key.
                let settings_failure =
                    |error: FnoxError| settings_failure(error, provider_name, secret_name);

                let providers = config.get_providers(profile)?;
                if let Some(secret_provider_config) = providers.get(secret_provider_name) {
                    if let Some(error) =
                        super::unusable_provider_error(secret_provider_name, secret_provider_config)
                    {
                        return Err(error);
                    }

                    // Recursively resolve the provider's config
                    let resolved_provider = resolve_provider_config_with_context(
                        config,
                        profile,
                        secret_provider_name,
                        secret_provider_config,
                        ctx,
                    )
                    .await
                    .map_err(settings_failure)?;

                    // Create the provider and get the secret
                    let provider = super::get_provider_from_resolved_with_context(
                        config,
                        profile,
                        secret_provider_name,
                        &resolved_provider,
                    )
                    .map_err(settings_failure)?;
                    return match provider.get_secret(provider_value).await {
                        Ok(value) => {
                            crate::secret_resolver::note_read_through(
                                secret_name,
                                secret_provider_config,
                            );
                            Ok(value)
                        }
                        Err(error) => {
                            let stores_remotely = !provider
                                .capabilities()
                                .contains(&super::ProviderCapability::Encryption);
                            if stores_remotely && entry_is_missing(&error, provider_value) {
                                ctx.note_without_value(provider_name, secret_name);
                            }
                            Err(settings_failure(error))
                        }
                    };
                } else {
                    // Find similar provider names for suggestion
                    let available_providers: Vec<_> =
                        providers.keys().map(|s| s.as_str()).collect();
                    let similar = find_similar(secret_provider_name, available_providers);
                    let suggestion = format_suggestions(&similar);

                    return Err(settings_failure(FnoxError::ProviderNotConfigured {
                        provider: secret_provider_name.to_string(),
                        profile: profile.join(","),
                        config_path: config.provider_sources.get(secret_provider_name).cloned(),
                        suggestion,
                    }));
                }
            }

            // Secret has a default value
            if let Some(ref default) = secret_config.default {
                if !render_templates {
                    return Ok(default.clone());
                }
                return crate::template::render(
                    default,
                    profile,
                    &format!("default of secret '{secret_name}'"),
                )
                .map(|default| default.into_owned());
            }
        }

        // Fall back to environment variable
        env::var(secret_name).map_err(|_| {
            ctx.note_without_value(provider_name, secret_name);
            FnoxError::ProviderConfigResolutionFailed {
                provider: provider_name.to_string(),
                secret: secret_name.to_string(),
                details: format!(
                    "Secret '{}' not found in config or environment",
                    secret_name
                ),
            }
        })
    })
}

/// Whether `error` says that the entry `reference` names does not exist, in a
/// provider that stores values remotely.
///
/// "Not found" can also be about something else than the entry, and then its
/// value must not be taken for missing. An encryption provider is never asked:
/// its value is ciphertext in the config, so its "not found" is about a key.
/// A provider whose entry exists but depends on something that is missing,
/// such as the target of a KeePass field reference, reports another error.
/// The name check below is for the rest: an error that names something else.
fn entry_is_missing(error: &FnoxError, reference: &str) -> bool {
    match error {
        // The error has to name the entry itself. Providers name what they
        // looked up as the reference, the reference after their prefix, or
        // the reference without its trailing field.
        FnoxError::ProviderSecretNotFound { secret, .. } if !secret.is_empty() => {
            secret == reference
                || secret.ends_with(reference)
                || reference
                    .strip_prefix(secret.as_str())
                    .is_some_and(|field| field.starts_with('/'))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_requested_entry_counts_as_missing() {
        let not_found = |secret: &str| FnoxError::ProviderSecretNotFound {
            provider: "KeePass".to_string(),
            secret: secret.to_string(),
            hint: String::new(),
            url: String::new(),
        };
        assert!(entry_is_missing(&not_found("vault-token"), "vault-token"));
        assert!(entry_is_missing(
            &not_found("vault-token"),
            "vault-token/Password"
        ));
        assert!(entry_is_missing(
            &not_found("/app/vault-token"),
            "vault-token"
        ));
        assert!(entry_is_missing(
            &not_found("app-vault-token"),
            "vault-token"
        ));
        // Something else is missing, also when its name has the entry's name
        // in it
        for reference in ["vault-token", "T", "P", "REF", "other"] {
            assert!(!entry_is_missing(&not_found("{REF:P@T:other}"), reference));
            assert!(!entry_is_missing(
                &not_found("{REF:P@T:vault-token-2}"),
                reference
            ));
        }
        // An existing entry that cannot be read is not reported as not found
        let broken_reference = FnoxError::ProviderInvalidResponse {
            provider: "KeePass".to_string(),
            details: "The entry referenced by '{REF:P@T:entry}' was not found".to_string(),
            hint: String::new(),
            url: String::new(),
        };
        assert!(!entry_is_missing(&broken_reference, "entry}"));
        assert!(!entry_is_missing(&not_found("vault"), "vault-token"));
        assert!(!entry_is_missing(&not_found(""), "vault-token"));
        let unreadable = FnoxError::ProviderApiError {
            provider: "KeePass".to_string(),
            details: "Failed to open database".to_string(),
            hint: String::new(),
            url: String::new(),
        };
        assert!(!entry_is_missing(&unreadable, "vault-token"));
    }

    #[cfg(feature = "aws")]
    #[tokio::test]
    async fn aws_prefix_renders_template() {
        let provider_config: ProviderConfig = serde_json::from_value(serde_json::json!({
            "type": "aws-ps",
            "region": "eu-central-1",
            "prefix": "/lambda/myapp-{{ fnox.profile }}/something/",
        }))
        .unwrap();
        let resolved = resolve_provider_config(
            &Config::new(),
            &["staging".to_string()],
            "aws",
            &provider_config,
        )
        .await
        .unwrap();
        let ResolvedProviderConfig::AwsParameterStore { prefix, .. } = resolved else {
            panic!("expected aws-ps");
        };
        assert_eq!(prefix.as_deref(), Some("/lambda/myapp-staging/something/"));
    }

    #[tokio::test]
    async fn literal_provider_fields_render_templates() {
        let config = Config::new();
        let profile = vec!["staging".to_string()];
        let mut ctx = ResolutionContext::new();

        let required = resolve_required(
            &config,
            &profile,
            "aws",
            "profile",
            &StringOrSecretRef::Literal("team-{{ fnox.profile }}".to_string()),
            &mut ctx,
        )
        .await
        .unwrap();
        assert_eq!(required, "team-staging");

        let optional = resolve_option(
            &config,
            &profile,
            "aws",
            "profile",
            &OptionStringOrSecretRef::literal("{{ fnox.profile }}"),
            &mut ctx,
        )
        .await
        .unwrap();
        assert_eq!(optional.as_deref(), Some("staging"));

        let plain = resolve_option(
            &config,
            &profile,
            "aws",
            "profile",
            &OptionStringOrSecretRef::literal("no-markers"),
            &mut ctx,
        )
        .await
        .unwrap();
        assert_eq!(plain.as_deref(), Some("no-markers"));

        // A map entry that happens to be called `credential_command` is not the
        // self-rendered field; the generated resolver names map entries `field.key`.
        let map_entry = resolve_required(
            &config,
            &profile,
            "lua",
            "options.credential_command",
            &StringOrSecretRef::Literal("{{ fnox.profile }}".to_string()),
            &mut ctx,
        )
        .await
        .unwrap();
        assert_eq!(map_entry, "staging");

        let passthrough = resolve_option(
            &config,
            &profile,
            "vault",
            "credential_command",
            &OptionStringOrSecretRef::literal("login --addr {{ address }}"),
            &mut ctx,
        )
        .await
        .unwrap();
        assert_eq!(passthrough.as_deref(), Some("login --addr {{ address }}"));

        let err = resolve_option(
            &config,
            &profile,
            "aws",
            "profile",
            &OptionStringOrSecretRef::literal("{{ nope }}"),
            &mut ctx,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(err.contains("'profile' of provider 'aws'"), "{err}");
    }

    #[test]
    fn test_resolution_context_cycle_detection() {
        let mut ctx = ResolutionContext::new();

        assert!(!ctx.is_resolving("provider_a"));

        ctx.push("provider_a");
        assert!(ctx.is_resolving("provider_a"));
        assert!(!ctx.is_resolving("provider_b"));

        ctx.push("provider_b");
        assert!(ctx.is_resolving("provider_a"));
        assert!(ctx.is_resolving("provider_b"));

        ctx.pop();
        assert!(ctx.is_resolving("provider_a"));
        assert!(!ctx.is_resolving("provider_b"));

        ctx.pop();
        assert!(!ctx.is_resolving("provider_a"));
    }

    #[test]
    fn test_resolution_path() {
        let mut ctx = ResolutionContext::new();

        ctx.push("a");
        ctx.push("b");
        ctx.push("c");

        assert_eq!(ctx.path_string(), "a -> b -> c");
    }

    #[tokio::test]
    async fn secret_ref_propagates_profile_inheritance_errors() {
        let config: Config = toml_edit::de::from_str(
            r#"
[profiles.a]
inherits = ["b"]

[profiles.b]
inherits = ["a"]
"#,
        )
        .unwrap();
        let mut ctx = ResolutionContext::new();

        let error = resolve_secret_ref(
            &config,
            &["a".to_string()],
            "provider",
            "FNOX_CYCLE_TEST_SECRET",
            true,
            &mut ctx,
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            FnoxError::ProfileInheritanceCycle { cycle } if cycle == "a -> b -> a"
        ));
    }

    #[tokio::test]
    async fn secret_reference_to_templated_default_is_rendered() {
        let mut config = Config::new();
        let mut secret = crate::config::SecretConfig::new();
        secret.default = Some("{{ fnox.profile }}".to_string());
        config.secrets.insert("AWS_PROFILE".to_string(), secret);
        let profile = vec!["default".to_string()];
        let mut ctx = ResolutionContext::new();

        let resolved = resolve_option(
            &config,
            &profile,
            "aws",
            "profile",
            &OptionStringOrSecretRef(Some(StringOrSecretRef::SecretRef {
                secret: "AWS_PROFILE".to_string(),
            })),
            &mut ctx,
        )
        .await
        .unwrap();
        assert_eq!(resolved.as_deref(), Some("default"));

        // A self-rendered field keeps the referenced default as written.
        let mut vault = crate::config::SecretConfig::new();
        vault.default = Some("login --addr {{ address }}".to_string());
        config.secrets.insert("VAULT_LOGIN".to_string(), vault);
        let raw = resolve_option(
            &config,
            &profile,
            "vault",
            "credential_command",
            &OptionStringOrSecretRef(Some(StringOrSecretRef::SecretRef {
                secret: "VAULT_LOGIN".to_string(),
            })),
            &mut ctx,
        )
        .await
        .unwrap();
        assert_eq!(raw.as_deref(), Some("login --addr {{ address }}"));
    }

    async fn resolve_vault(provider: &str) -> Result<ResolvedProviderConfig> {
        let config: Config =
            toml_edit::de::from_str(&format!("[providers.vault]\ntype = \"vault\"\n{provider}"))
                .unwrap();
        let profile = vec!["default".to_string()];
        let providers = config.get_providers(&profile).unwrap();
        resolve_provider_config(&config, &profile, "vault", &providers["vault"]).await
    }

    #[tokio::test]
    async fn saved_vault_login_without_a_value_leaves_the_token_to_credential_command() {
        let resolved = resolve_vault(
            "token = { secret = \"FNOX_TEST_NO_SUCH_VAULT_TOKEN\" }\ncredential_command = \"vault login -token-only\"",
        )
        .await
        .unwrap();
        assert!(matches!(
            resolved,
            ResolvedProviderConfig::HashiCorpVault {
                token: None,
                credential_command: Some(_),
                ..
            }
        ));
    }

    #[tokio::test]
    async fn vault_token_secret_must_resolve_without_credential_command() {
        let error = resolve_vault("token = { secret = \"FNOX_TEST_NO_SUCH_VAULT_TOKEN\" }")
            .await
            .unwrap_err();
        assert!(matches!(
            error,
            FnoxError::ProviderConfigResolutionFailed { .. }
        ));

        // Only the token is a saved login; other settings still have to resolve
        let error = resolve_vault(
            "address = { secret = \"FNOX_TEST_NO_SUCH_VAULT_ADDR\" }\ntoken = { secret = \"FNOX_TEST_NO_SUCH_VAULT_TOKEN\" }\ncredential_command = \"vault login -token-only\"",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            error,
            FnoxError::ProviderConfigResolutionFailed { secret, .. } if secret == "FNOX_TEST_NO_SUCH_VAULT_ADDR"
        ));
    }
}
