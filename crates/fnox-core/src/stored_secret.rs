//! A declared secret that fnox itself keeps up to date, such as a login token
//! that a provider replaces when it expires.

use crate::config::Config;
use crate::error::{FnoxError, Result};
use crate::providers::{ProviderCapability, ProviderConfig, WriteOptions, get_provider_resolved};
use std::sync::Arc;

/// A secret of the config and the profiles it is read with.
#[derive(Clone)]
pub(crate) struct StoredSecret {
    config: Arc<Config>,
    profile: Vec<String>,
    name: String,
}

impl StoredSecret {
    pub(crate) fn new(config: Arc<Config>, profile: Vec<String>, name: String) -> Self {
        Self {
            config,
            profile,
            name,
        }
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Tells this secret apart from one of the same name in another config or
    /// set of profiles.
    pub(crate) fn identity(&self) -> String {
        let declared_in = self
            .config
            .get_secret(&self.profile, &self.name)
            .ok()
            .flatten()
            .and_then(|secret| secret.source_path.clone())
            .unwrap_or_default();
        format!(
            "{}\0{}\0{}",
            self.name,
            self.profile.join(","),
            declared_in.display()
        )
    }

    /// Store `value` where the secret is declared: with its provider, in the
    /// config file and profile that declare it.
    ///
    /// Unlike `fnox set`, this never adds a secret or picks a file, so a secret
    /// the config does not declare is an error. So is one that is read-only or
    /// that would be left in plain text.
    pub(crate) async fn replace_value(&self, value: &str) -> Result<()> {
        let (config, profile, name) = (&*self.config, &self.profile, self.name.as_str());

        let secret = config.get_secret(profile, name)?.cloned().ok_or_else(|| {
            FnoxError::Config(format!(
                "Secret '{name}' is not declared in the config, so there is nowhere to store it"
            ))
        })?;
        let target = secret.source_path.clone().ok_or_else(|| {
            FnoxError::Config(format!("Secret '{name}' does not come from a config file"))
        })?;
        let write_profile = secret.source_profile.as_deref().unwrap_or("default");
        if config.is_secret_write_protected(profile, write_profile, name)?
            || config.target_protects_secret(&target, write_profile, name)?
        {
            return Err(FnoxError::SecretReadOnly {
                key: name.to_string(),
            });
        }

        let plain_text = || {
            FnoxError::Config(format!(
                "Secret '{name}' has no provider that encrypts values or stores them remotely; refusing to store it in plain text"
            ))
        };
        let provider_name = match secret.provider() {
            Some(provider) => provider.to_string(),
            None => config
                .get_default_provider(profile)?
                .ok_or_else(plain_text)?,
        };
        let providers = config.get_providers(profile)?;
        let provider_config = providers.get(&provider_name).ok_or_else(|| {
            FnoxError::Config(format!(
                "Provider '{provider_name}' of secret '{name}' is not configured"
            ))
        })?;
        // The plain provider reports Encryption but stores values as they are
        if matches!(provider_config, ProviderConfig::Plain { .. }) {
            return Err(plain_text());
        }
        let provider =
            get_provider_resolved(config, profile, &provider_name, provider_config).await?;
        let capabilities = provider.capabilities();

        let stored = if capabilities.contains(&ProviderCapability::Encryption) {
            provider.encrypt(value).await?
        } else if capabilities.contains(&ProviderCapability::RemoteStorage) {
            let options = WriteOptions {
                sensitive: secret.is_sensitive(),
            };
            provider
                .put_secret_with_options(secret.value().unwrap_or(name), value, options)
                .await?
        } else {
            return Err(FnoxError::Config(format!(
                "Provider '{provider_name}' of secret '{name}' cannot store values"
            )));
        };

        // Start from the entry as the file has it now. Getting the value can
        // take as long as a login, and edits made meanwhile must survive.
        let mut updated =
            Config::target_secret(&target, write_profile, name)?.ok_or_else(|| {
                FnoxError::Config(format!(
                    "Secret '{name}' is no longer declared in {}",
                    target.display()
                ))
            })?;
        // A remote provider holds the value, so its entry often needs no change
        if updated.value() == Some(stored.as_str())
            && updated.provider().is_some()
            && updated.sync.is_none()
        {
            return Ok(());
        }
        // A provider's own settings only read a secret through the provider it
        // names, so a secret stored with the default provider names it
        if updated.provider().is_none() {
            updated.set_provider(Some(provider_name.clone()));
        }
        updated.set_value(Some(stored));
        // A `fnox sync` copy of the old value must not outlive it
        updated.sync = None;

        config.save_secret_to_source(name, &updated, write_profile, &target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config file with an age provider, a plain provider and `secrets`.
    fn stored(
        dir: &std::path::Path,
        secrets: &str,
        name: &str,
    ) -> (StoredSecret, age::pq::Identity) {
        let identity = age::pq::Identity::generate();
        let path = dir.join("fnox.toml");
        let content = format!(
            "[providers.age]\ntype = \"age\"\nrecipients = [\"{}\"]\n\n[providers.plain]\ntype = \"plain\"\n\n[secrets]\n{secrets}",
            identity.to_public()
        );
        std::fs::write(&path, &content).unwrap();
        let config = Config::load(&path).unwrap();
        let secret = StoredSecret::new(
            Arc::new(config),
            vec!["default".to_string()],
            name.to_string(),
        );
        (secret, identity)
    }

    #[tokio::test]
    async fn replaces_the_value_where_the_secret_is_declared() {
        let dir = tempfile::tempdir().unwrap();
        let (secret, identity) = stored(
            dir.path(),
            "OTHER = { default = \"kept\" } # a comment\nTOKEN = { provider = \"age\", env = false } # filled in by fnox\n",
            "TOKEN",
        );

        secret.replace_value("new-token").await.unwrap();

        let path = dir.path().join("fnox.toml");
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains("OTHER = { default = \"kept\" } # a comment\n"));
        assert!(written.contains("env = false"));
        assert!(written.contains("# filled in by fnox"));
        assert!(!written.contains("new-token"));

        let config = Config::load(&path).unwrap();
        let profile = vec!["default".to_string()];
        let secret = config.get_secret(&profile, "TOKEN").unwrap().unwrap();
        let ciphertext = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            secret.value().unwrap(),
        )
        .unwrap();
        assert_eq!(age::decrypt(&identity, &ciphertext).unwrap(), b"new-token");
    }

    #[tokio::test]
    async fn keeps_edits_made_to_the_entry_since_the_config_was_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let (secret, _) = stored(dir.path(), "TOKEN = { provider = \"age\" }\n", "TOKEN");
        let path = dir.path().join("fnox.toml");
        let edited = std::fs::read_to_string(&path).unwrap().replace(
            "TOKEN = { provider = \"age\" }",
            "TOKEN = { provider = \"age\", env = false }",
        );
        std::fs::write(&path, edited).unwrap();

        secret.replace_value("new-token").await.unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains("env = false"), "{written}");
        assert!(written.contains("value = "), "{written}");
    }

    #[tokio::test]
    async fn a_secret_stored_with_the_default_provider_names_it() {
        let dir = tempfile::tempdir().unwrap();
        let identity = age::pq::Identity::generate();
        let path = dir.path().join("fnox.toml");
        std::fs::write(
            &path,
            format!(
                "default_provider = \"age\"\n\n[providers.age]\ntype = \"age\"\nrecipients = [\"{}\"]\n\n[secrets]\nTOKEN = {{ env = false }}\n",
                identity.to_public()
            ),
        )
        .unwrap();
        let profile = vec!["default".to_string()];
        let secret = StoredSecret::new(
            Arc::new(Config::load(&path).unwrap()),
            profile.clone(),
            "TOKEN".to_string(),
        );

        secret.replace_value("new-token").await.unwrap();

        let config = Config::load(&path).unwrap();
        let secret = config.get_secret(&profile, "TOKEN").unwrap().unwrap();
        assert_eq!(secret.provider(), Some("age"));
        assert!(secret.value().is_some());
    }

    #[tokio::test]
    async fn refuses_what_fnox_set_would_refuse() {
        let dir = tempfile::tempdir().unwrap();
        let secrets = "PLAIN = { provider = \"plain\", value = \"old\" }\nBARE = { default = \"old\" }\nLOCKED = { provider = \"age\", read_only = true }\n";
        let before =
            |dir: &std::path::Path| std::fs::read_to_string(dir.join("fnox.toml")).unwrap();

        for (name, expected) in [
            ("PLAIN", "plain text"),
            ("BARE", "plain text"),
            ("LOCKED", "read-only"),
            ("UNDECLARED", "not declared"),
        ] {
            let (secret, _) = stored(dir.path(), secrets, name);
            let original = before(dir.path());
            let error = secret.replace_value("new-token").await.unwrap_err();
            assert!(
                error.to_string().contains(expected),
                "{name}: unexpected error {error}"
            );
            assert_eq!(before(dir.path()), original, "{name} changed the config");
        }
    }
}
