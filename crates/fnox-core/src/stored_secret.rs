//! A declared secret that fnox itself keeps up to date, such as a login token
//! that a provider replaces when it expires.

use crate::config::Config;
use crate::error::{FnoxError, Result};
use crate::providers::{ProviderCapability, ProviderConfig, WriteOptions, get_provider_resolved};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

/// Held while a config file is read, changed and written back, so that two
/// secrets saved to one file by this process do not undo each other. It is not
/// held while a provider stores the value: that can log in to the provider and
/// save its token in turn.
static SAVES: Mutex<()> = Mutex::new(());

/// The entry of a remote provider that each secret was last saved to by this
/// process, by [`StoredSecret::identity`].
static DESTINATIONS: LazyLock<Mutex<HashMap<String, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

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

    fn destinations(&self) -> std::sync::MutexGuard<'static, HashMap<String, String>> {
        DESTINATIONS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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
        let write_protected = {
            let _reading = SAVES
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            config.is_secret_write_protected(profile, write_profile, name)?
                || config.target_protects_secret(&target, write_profile, name)?
        };
        if write_protected {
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
        // The entry as the file has it now. The config was loaded before a
        // login that can take minutes, and the entry may have been edited
        // since, also by an earlier save of this process.
        let current = || -> Result<crate::config::SecretConfig> {
            let entry = Config::target_secret(&target, write_profile, name)?.ok_or_else(|| {
                FnoxError::Config(format!(
                    "Secret '{name}' is no longer declared in {}",
                    target.display()
                ))
            })?;
            // Do not hand the value to a provider the entry no longer uses
            if entry.provider().unwrap_or(&provider_name) == provider_name {
                Ok(entry)
            } else {
                Err(FnoxError::Config(format!(
                    "Secret '{name}' was moved to another provider in {} since fnox read it",
                    target.display()
                )))
            }
        };
        let remote = !capabilities.contains(&ProviderCapability::Encryption);
        let moved = |when: &str| {
            FnoxError::Config(format!(
                "Secret '{name}' was pointed at another entry in {} {when}",
                target.display()
            ))
        };

        let before = {
            // Another save can be rewriting this TOML file. Do not parse it
            // until that write finishes, or hold the lock during provider I/O.
            let _reading = SAVES
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            current()?
        };
        let stored = if capabilities.contains(&ProviderCapability::Encryption) {
            provider.encrypt(value).await?
        } else if capabilities.contains(&ProviderCapability::RemoteStorage) {
            // A remote provider's value names the entry that holds the secret.
            // Only write to the entry the config named when fnox read it, or
            // the one an earlier save of this process put there: an entry the
            // user points it at meanwhile may hold something else.
            let saved_before = self.destinations().get(&self.identity()).cloned();
            if before.value() != secret.value() && before.value() != saved_before.as_deref() {
                return Err(moved("since fnox read it"));
            }
            let options = WriteOptions {
                sensitive: before.is_sensitive(),
            };
            provider
                .put_secret_with_options(before.value().unwrap_or(name), value, options)
                .await?
        } else {
            return Err(FnoxError::Config(format!(
                "Provider '{provider_name}' of secret '{name}' cannot store values"
            )));
        };

        // Start from the entry once more, so that edits made meanwhile survive
        let _saving = SAVES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut updated = current()?;
        if remote {
            if updated.value() != before.value() && updated.value() != Some(stored.as_str()) {
                return Err(moved("while fnox stored it"));
            }
            self.destinations().insert(self.identity(), stored.clone());
        }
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

    /// A config file whose `secrets` are held by a KeePass database next to it.
    fn keepass(dir: &std::path::Path, secrets: &str) -> Arc<Config> {
        let path = dir.join("fnox.toml");
        std::fs::write(
            &path,
            format!(
                "[providers.kp]\ntype = \"keepass\"\ndatabase = \"tokens.kdbx\"\npassword = \"test-password\"\n\n[secrets]\n{secrets}"
            ),
        )
        .unwrap();
        Arc::new(Config::load(&path).unwrap())
    }

    /// The value the KeePass database holds for `entry`.
    async fn in_keepass(dir: &std::path::Path, entry: &str) -> String {
        let config = Config::load(dir.join("fnox.toml")).unwrap();
        let profile = vec!["default".to_string()];
        let providers = config.get_providers(&profile).unwrap();
        get_provider_resolved(&config, &profile, "kp", &providers["kp"])
            .await
            .unwrap()
            .get_secret(entry)
            .await
            .unwrap()
    }

    fn entry_of(dir: &std::path::Path, name: &str) -> String {
        let config = Config::load(dir.join("fnox.toml")).unwrap();
        let profile = vec!["default".to_string()];
        let secret = config.get_secret(&profile, name).unwrap().unwrap();
        secret.value().unwrap().to_string()
    }

    #[tokio::test]
    async fn a_remote_provider_keeps_taking_renewals_from_one_process() {
        let dir = tempfile::tempdir().unwrap();
        // One process keeps the config it started with across renewals
        let config = keepass(dir.path(), "TOKEN = { provider = \"kp\" }\n");
        let secret = StoredSecret::new(config, vec!["default".to_string()], "TOKEN".to_string());

        secret.replace_value("first-token").await.unwrap();
        secret.replace_value("second-token").await.unwrap();

        let entry = entry_of(dir.path(), "TOKEN");
        assert_eq!(in_keepass(dir.path(), &entry).await, "second-token");
    }

    #[tokio::test]
    async fn leaves_a_remote_entry_the_secret_was_pointed_at_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let config = keepass(
            dir.path(),
            "TOKEN = { provider = \"kp\", value = \"vault-token\" }\nTHEIRS = { provider = \"kp\", value = \"unrelated\" }\n",
        );
        let profile = vec!["default".to_string()];
        StoredSecret::new(config.clone(), profile.clone(), "THEIRS".to_string())
            .replace_value("theirs")
            .await
            .unwrap();
        let secret = StoredSecret::new(config, profile, "TOKEN".to_string());

        let path = dir.path().join("fnox.toml");
        let edited = std::fs::read_to_string(&path)
            .unwrap()
            .replace("value = \"vault-token\"", "value = \"unrelated\"");
        std::fs::write(&path, &edited).unwrap();

        let error = secret.replace_value("new-token").await.unwrap_err();

        assert!(
            error.to_string().contains("pointed at another entry"),
            "{error}"
        );
        assert_eq!(in_keepass(dir.path(), "unrelated").await, "theirs");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn secrets_saved_to_one_remote_store_at_once_are_all_kept() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..6).map(|i| format!("TOKEN_{i}")).collect();
        let secrets: String = names
            .iter()
            .map(|name| format!("{name} = {{ provider = \"kp\" }}\n"))
            .collect();
        let config = keepass(dir.path(), &secrets);

        let saves = names.iter().map(|name| {
            let secret =
                StoredSecret::new(config.clone(), vec!["default".to_string()], name.clone());
            let value = format!("token-of-{name}");
            tokio::spawn(async move { secret.replace_value(&value).await })
        });
        for save in futures::future::join_all(saves).await {
            save.unwrap().unwrap();
        }

        for name in &names {
            let entry = entry_of(dir.path(), name);
            assert_eq!(
                in_keepass(dir.path(), &entry).await,
                format!("token-of-{name}")
            );
        }
    }

    #[tokio::test]
    async fn leaves_an_entry_that_moved_to_another_provider() {
        let dir = tempfile::tempdir().unwrap();
        let (secret, _) = stored(dir.path(), "TOKEN = { provider = \"age\" }\n", "TOKEN");
        let path = dir.path().join("fnox.toml");
        let edited = std::fs::read_to_string(&path).unwrap().replace(
            "TOKEN = { provider = \"age\" }",
            "TOKEN = { provider = \"plain\", value = \"theirs\" }",
        );
        std::fs::write(&path, &edited).unwrap();

        let error = secret.replace_value("new-token").await.unwrap_err();

        assert!(
            error.to_string().contains("moved to another provider"),
            "{error}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn secrets_saved_to_one_file_at_once_are_all_kept() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..16).map(|i| format!("TOKEN_{i}")).collect();
        let secrets: String = names
            .iter()
            .map(|name| format!("{name} = {{ provider = \"age\" }}\n"))
            .collect();
        let (first, _) = stored(dir.path(), &secrets, &names[0]);

        let saves = names.iter().map(|name| {
            let secret =
                StoredSecret::new(first.config.clone(), first.profile.clone(), name.clone());
            tokio::spawn(async move { secret.replace_value("new-token").await })
        });
        for save in futures::future::join_all(saves).await {
            save.unwrap().unwrap();
        }

        let config = Config::load(dir.path().join("fnox.toml")).unwrap();
        for name in &names {
            let secret = config.get_secret(&first.profile, name).unwrap().unwrap();
            assert!(secret.value().is_some(), "{name} was not saved");
        }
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
