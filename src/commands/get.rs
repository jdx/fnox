use crate::config::SecretConfig;
use crate::error::{FnoxError, Result};
use crate::lease::{self, LeaseLedger};
use crate::suggest::{find_similar, format_suggestions};
use crate::temp_file_secrets::create_persistent_secret_file;
use crate::{commands::Cli, config::Config};
use indexmap::IndexMap;
use std::io::Write;

/// Print the resolved value of one secret
///
/// Resolves KEY for the active profile through its provider, a lease backend,
/// or the daemon cache, and prints the value to stdout followed by a newline. A
/// secret with `as_file = true` prints the path of a temporary file that holds
/// the value instead.
///
/// A provider error, such as a missing item or a failed login, makes `get` fail
/// whatever the secret's `if_missing`, unless the secret has a `default` to fall
/// back on. `if_missing` applies when there is nothing to read (no provider value,
/// `default` or environment variable): `error` fails, while `warn` and `ignore`
/// print nothing to stdout and exit 0. To check that secrets resolve without
/// printing them, use `fnox check`.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example("fnox get DATABASE_URL", header = "Print a secret"),
    example(
        "fnox -P staging get DATABASE_URL",
        header = "Read from another profile"
    ),
    example(
        "fnox get TLS_CERT --base64-decode > cert.pem",
        header = "Decode a base64 value into a file"
    ),
    after_long_help = "See also:\n- Running commands: https://fnox.jdx.dev/guide/running-commands\n- Missing secrets: https://fnox.jdx.dev/guide/missing-secrets"
)]
pub struct GetCommand {
    /// Secret to print
    pub key: Option<String>,

    /// Decode a base64-encoded value before printing it
    ///
    /// A value that decodes to binary data, such as a keystore stored with
    /// `fnox set --base64-encode`, is written as raw bytes with no trailing newline.
    #[usage(long)]
    pub base64_decode: bool,

    /// Print the file stored for this path, verbatim, instead of a secret
    ///
    /// Looks PATH up in the files of the active profiles (see `fnox files`).
    #[usage(long, conflicts = "key", value_hint = usage_rs::ValueHint::FilePath)]
    pub file: Option<std::path::PathBuf>,

    /// Re-fetch the value from its provider instead of the daemon cache, and
    /// cache it
    #[usage(long)]
    pub refresh: bool,

    /// Stop waiting on providers after DURATION, such as `5s` or `1m`
    ///
    /// One deadline for the whole command, not for each read. A provider read
    /// still running when it passes fails like any other provider error, so
    /// `get` exits non-zero unless the secret has a `default`. Useful when a shell
    /// startup hook must not hang on a provider waiting for an approval or
    /// sign-in. Units: `s`, `m`, `h`, `d`; a bare number is seconds; `0` means no timeout.
    #[usage(long, env = "FNOX_TIMEOUT", value_name = "DURATION")]
    pub timeout: Option<String>,
}

impl GetCommand {
    /// The secret name; `run` checks that it is set before anything reads it
    fn key(&self) -> &str {
        self.key.as_deref().unwrap_or_default()
    }

    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        crate::commands::start_read_timeout(self.timeout.as_deref())?;
        if let Some(path) = &self.file {
            if self.base64_decode || self.refresh {
                return Err(FnoxError::Config(
                    "--base64-decode and --refresh do not apply to --file".into(),
                ));
            }
            return crate::commands::files::get_file(cli, &config, path).await;
        }
        if self.key.is_none() {
            return Err(FnoxError::Config(
                "Provide a secret name, or --file PATH to print a file".into(),
            ));
        }
        let profile = Config::get_profiles(cli.profile.as_slice());
        tracing::debug!(
            "Getting secret '{}' from profiles '{}'",
            self.key(),
            Config::display_profiles(&profile)
        );

        // Validate the configuration first
        config.validate()?;

        // Check if the requested key is produced by a lease backend
        if let Some((value, profile_secrets)) =
            self.resolve_from_lease(cli, &config, &profile).await?
        {
            // Respect as_file from the profile secret config when present
            let as_file = profile_secrets.get(self.key()).is_some_and(|sc| sc.as_file);
            return self.print_value(value, as_file);
        }

        // Get the profile secrets
        let profile_secrets = config.get_secrets(&profile)?;

        // Get the secret config
        let secret_config = profile_secrets.get(self.key()).ok_or_else(|| {
            // Find similar secret names for suggestion
            let available_keys: Vec<_> = profile_secrets.keys().map(|s| s.as_str()).collect();
            let similar = find_similar(self.key(), available_keys);
            let suggestion = format_suggestions(&similar);

            FnoxError::SecretNotFound {
                key: self.key().to_string(),
                profile: Config::display_profiles(&profile),
                config_path: config.secret_sources.get(self.key()).cloned(),
                suggestion,
            }
        })?;

        // Resolve the secret together with the secrets its provider needs to
        // authenticate (such as an access token kept as another secret). Unused
        // `default` references are followed only where the default is the source
        // (no provider), so an unused fallback can't block a read.
        let closure = crate::secret_resolver::with_read_dependencies(
            &config,
            &profile,
            &IndexMap::from([(self.key().to_string(), secret_config.clone())]),
            &|_| false,
        );

        if self.refresh {
            let keys: Vec<String> = closure.keys().cloned().collect();
            crate::daemon::refresh(cli, &config, &keys).await?;
        }
        // Resolve the requested secret on its own first. Only when that fails or finds nothing, and
        // its provider may need other secrets to authenticate (such as an access
        // token kept as another secret), resolve those, expose them as environment
        // variables for the provider, and try once more.
        // Its warnings wait: when the retry runs, they describe an attempt that was
        // expected to miss, and only the retry's warnings matter.
        let (mut resolved, first_attempt_warnings) = crate::secret_resolver::collect_problems(
            false,
            crate::daemon::resolve_one(
                cli,
                &config,
                &profile,
                self.key(),
                secret_config,
                crate::daemon::Purpose::Get,
            ),
        )
        .await;
        let mut retry_replaced_first = false;
        if !matches!(resolved, Ok(Some(_))) && closure.len() > 1 {
            // Credentials the user already supplied are never replaced by the retry.
            // `FNOX_X` and `X` name the same credential, so either one counts.
            let base = |key: &str| key.strip_prefix("FNOX_").unwrap_or(key).to_string();
            // The provider the read goes through: the sync target when synced
            let provider_name = match &secret_config.sync {
                Some(sync) => Some(sync.provider.clone()),
                None if secret_config.value().is_some() => secret_config
                    .provider()
                    .map(str::to_string)
                    .or_else(|| config.get_default_provider(&profile).ok().flatten()),
                None => None,
            };
            let provider = provider_name.and_then(|name| {
                config
                    .get_providers(&profile)
                    .ok()
                    .and_then(|providers| providers.get(&name).cloned())
            });
            let mut dependencies: IndexMap<String, SecretConfig> = match provider {
                // Resolve each credential the user has not supplied, with whatever
                // it references; a supplied one is left out whole
                Some(provider) => {
                    let mut wanted = IndexMap::new();
                    for name in provider.env_dependencies() {
                        let supplied = provider.env_dependencies().iter().any(|other| {
                            base(other) == base(name) && fnox_core::env::var(other).is_ok()
                        });
                        if let Some(dep) = profile_secrets.get(*name).filter(|_| !supplied) {
                            wanted.extend(crate::secret_resolver::with_read_dependencies(
                                &config,
                                &profile,
                                &IndexMap::from([(name.to_string(), dep.clone())]),
                                &|_| false,
                            ));
                        }
                    }
                    wanted
                }
                None => closure.clone(),
            };
            dependencies.shift_remove(self.key());
            let supplied: Vec<(String, String)> = dependencies
                .keys()
                .filter_map(|key| Some((key.clone(), fnox_core::env::var(key).ok()?)))
                .collect();
            let supplied_names: std::collections::HashSet<String> =
                supplied.iter().map(|(key, _)| base(key)).collect();
            // A failure here must not hide the outcome of the first read
            let values = if dependencies.is_empty() {
                Default::default()
            } else {
                let read = crate::daemon::resolve_batch(
                    cli,
                    &config,
                    &profile,
                    &dependencies,
                    crate::daemon::Purpose::Get,
                    true,
                );
                let names = dependencies.keys().cloned();
                crate::secret_resolver::on_behalf_of(self.key(), names, read)
                    .await
                    .unwrap_or_else(|e| {
                        tracing::debug!("could not resolve dependencies of {}: {e}", self.key());
                        Default::default()
                    })
            };
            // Resolving may have overwritten supplied variables in this process
            for (key, value) in &supplied {
                fnox_core::env::set_var(key, value);
            }
            let mut exposed = false;
            for (key, value) in values {
                if let Some(value) = value
                    && !supplied_names.contains(&base(&key))
                {
                    fnox_core::env::set_var(key, value);
                    exposed = true;
                }
            }
            if exposed {
                let retried = crate::daemon::resolve_one(
                    cli,
                    &config,
                    &profile,
                    self.key(),
                    secret_config,
                    crate::daemon::Purpose::Get,
                )
                .await;
                // Keep an allowed missing result if the retry only fails to reach the
                // provider; errors reading the returned value still surface
                let provider_unavailable = matches!(
                    &retried,
                    Err(FnoxError::Provider(_)
                        | FnoxError::ProviderAuthFailed { .. }
                        | FnoxError::ProviderSecretNotFound { .. }
                        | FnoxError::ProviderCliFailed { .. }
                        | FnoxError::ProviderApiError { .. }
                        | FnoxError::TimedOut { .. })
                );
                if resolved.is_err() || !provider_unavailable {
                    resolved = retried;
                    retry_replaced_first = true;
                }
            }
        }
        if !retry_replaced_first {
            for problem in first_attempt_warnings {
                crate::secret_resolver::relay_problem(problem);
            }
        }
        match resolved {
            Ok(Some(value)) => self.print_value(value, secret_config.as_file),
            Ok(None) => {
                // Secret not found but if_missing allows it
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Print the secret, or for an `as_file` secret the path of a file holding it.
    ///
    /// With `--base64-decode`, a value that decodes to text prints as before, with a
    /// trailing newline. One that decodes to binary data is written to stdout byte for
    /// byte with nothing added, so `fnox get KEY --base64-decode > file` recreates it.
    fn print_value(&self, value: String, as_file: bool) -> Result<()> {
        let value = self.maybe_base64_decode(value)?;
        if as_file {
            let file_path = create_persistent_secret_file("fnox-", self.key(), &value)?;
            println!("{}", file_path);
            return Ok(());
        }
        match as_text(&value) {
            Some(text) => println!("{}", text),
            // Without --base64-decode the value is a String already; print it as
            // it always was, newline included, whatever control characters it holds
            None if !self.base64_decode => println!("{}", String::from_utf8_lossy(&value)),
            None => {
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&value).and_then(|()| stdout.flush())?;
            }
        }
        Ok(())
    }

    fn maybe_base64_decode(&self, value: String) -> Result<Vec<u8>> {
        if !self.base64_decode {
            return Ok(value.into_bytes());
        }
        data_encoding::BASE64
            .decode(value.as_bytes())
            .map_err(|e| FnoxError::SecretDecodeFailed {
                details: format!("Failed to base64 decode secret: {}", e),
            })
    }

    /// Check if the requested key is produced by a lease backend.
    /// If so, resolve the lease and return the credential value alongside
    /// the profile secrets map (to avoid a redundant `get_secrets` call).
    async fn resolve_from_lease(
        &self,
        cli: &Cli,
        config: &Config,
        profile: &[String],
    ) -> Result<Option<(String, IndexMap<String, SecretConfig>)>> {
        let leases = config.get_leases(profile)?;

        // Fast path: check if any lease backend produces this key (pure config
        // lookup — no network calls or backend instantiation needed).
        // Use rfind to match exec's last-wins semantics when multiple leases
        // produce the same key.
        let matching_lease = leases
            .iter()
            .rfind(|(_, lease_config)| lease_config.produces_env_var(self.key()));

        let Some((name, lease_config)) = matching_lease else {
            return Ok(None);
        };
        resolve_named_lease(cli, config, profile, name, lease_config, self.key()).await
    }
}

/// Resolve `key` from the lease backend `name`, reusing a cached lease when one
/// is valid. Returns the value alongside the profile secrets map (to avoid a
/// redundant `get_secrets` call).
pub(crate) async fn resolve_named_lease(
    cli: &Cli,
    config: &Config,
    profile: &[String],
    name: &str,
    lease_config: &crate::lease_backends::LeaseBackendConfig,
    key: &str,
) -> Result<Option<(String, IndexMap<String, SecretConfig>)>> {
    let project_dir = lease::project_dir_from_config(config, &cli.config);
    let config_hash = lease_config.config_hash();

    // Cache-first fast path for plaintext cached entries: no secret
    // resolution or env injection needed, so we can return immediately.
    // Encrypted entries are deferred until after secret injection below,
    // since the encryption provider may need credentials from profile
    // secrets (e.g. VAULT_TOKEN stored as a secret).
    let cached_entry = {
        let _lock = LeaseLedger::lock(&project_dir)?;
        let ledger = LeaseLedger::load(&project_dir)?;
        lease::find_cached_entry(&ledger, name, &config_hash)
    };

    if let Some(ref entry) = cached_entry
        && entry.encryption_provider.is_none()
    {
        tracing::debug!(
            "Reusing cached plaintext lease '{}' for backend '{}'",
            entry.lease_id,
            name
        );
        let all_secrets = config.get_secrets(profile).unwrap_or_default();
        return extract_key_from_creds(key, name, entry.credentials.clone(), all_secrets);
    }

    // Only an encrypted cache entry is left to stand in for a backend left
    // out of this build; without one, name the missing feature before any
    // consumed secret is resolved.
    if cached_entry.is_none() {
        lease_config.ensure_in_build()?;
    }

    // Resolve consumed secrets and inject them as env vars so that:
    // 1. The encryption provider can initialize (e.g. VAULT_TOKEN)
    // 2. The backend SDK can authenticate for fresh lease creation
    // A backend left out of this build (the case above) can only serve the
    // encrypted cache, which needs the encryption provider's inputs alone.
    let mut consumed: std::collections::HashSet<&str> = match lease_config.ensure_in_build() {
        Ok(()) => lease_config.consumed_env_vars().iter().copied().collect(),
        Err(_) => Default::default(),
    };

    // Always include the default encryption provider's env deps so that
    // create_and_record_lease can encrypt cached credentials even on a cold
    // start (no cached_entry). Without this, the provider's credentials
    // (e.g. VAULT_TOKEN) would never be injected and encryption would fail
    // permanently, forcing a fresh API call on every invocation.
    if let Ok(Some(ref default_provider_name)) = config.get_default_provider(profile) {
        let providers_map = config.get_providers(profile)?;
        if let Some(provider_config) = providers_map.get(default_provider_name) {
            for dep in provider_config.env_dependencies() {
                consumed.insert(dep);
            }
        }
    }

    // When consumed is empty the backend needs no profile secrets (e.g. it
    // authenticates via instance metadata). Avoid aborting on a transient
    // secrets-config read error that would be irrelevant in that case.
    let all_secrets = if consumed.is_empty() {
        config.get_secrets(profile).unwrap_or_default()
    } else {
        config.get_secrets(profile)?
    };
    let consumed_secrets: indexmap::IndexMap<_, _> = all_secrets
        .iter()
        .filter(|(k, _)| consumed.contains(k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    // Add what those secrets must read: a `default` that is the secret's
    // only source (such as `default = "${BASE_TOKEN}"`) and its provider's
    // credentials. A fallback behind a provider is left out, so an unused
    // backup cannot block the read.
    let needed_secrets =
        crate::secret_resolver::with_read_dependencies(config, profile, &consumed_secrets, &|_| {
            false
        });
    let resolved_secrets =
        crate::secret_resolver::resolve_secrets_batch(config, profile, &needed_secrets).await?;

    let mut temp_env_guard = lease::TempEnvGuard::default();
    let _temp_files =
        lease::set_secrets_as_env(&resolved_secrets, &needed_secrets, &mut temp_env_guard)?;

    // Now that credentials are in the environment, attempt encrypted cache
    // decryption. This must happen after set_secrets_as_env so the
    // encryption provider (e.g. Vault) can find its credentials.
    // On failure, fall through to create a fresh lease — matching exec's
    // behaviour. create_and_record_lease handles encryption failure
    // gracefully by storing (None, None) for cached credentials.
    if let Some(entry) = cached_entry {
        // entry.encryption_provider is guaranteed Some here (plaintext
        // was handled above), so resolve_cached_entry will attempt decrypt.
        if let Some(creds) = lease::resolve_cached_entry(entry, config, profile, name).await {
            return extract_key_from_creds(key, name, creds, all_secrets.clone());
        }
    }

    // check_prerequisites is intentionally called after set_secrets_as_env:
    // profile secrets (e.g. AWS_ACCESS_KEY_ID) are already injected into the
    // process env, so prerequisites that are met via profile secrets will pass.
    // This matches exec.rs behaviour.
    let prereq_missing = lease_config.check_prerequisites();

    // skip_cache: true — we already performed the full cache lookup and
    // decryption attempt above (with encryption-provider credentials
    // injected). Skipping avoids a redundant network round-trip to the
    // encryption provider on cache-miss.
    let creds = lease::resolve_lease(
        name,
        lease_config,
        config,
        profile,
        &project_dir,
        prereq_missing.as_deref(),
        "get",
        true,
    )
    .await?;

    extract_key_from_creds(key, name, creds, all_secrets)
}

fn extract_key_from_creds(
    key: &str,
    name: &str,
    creds: IndexMap<String, String>,
    all_secrets: IndexMap<String, SecretConfig>,
) -> Result<Option<(String, IndexMap<String, SecretConfig>)>> {
    match creds.get(key) {
        Some(value) => Ok(Some((value.clone(), all_secrets))),
        None => Err(FnoxError::LeaseContractViolation {
            lease: name.to_string(),
            key: key.to_string(),
        }),
    }
}

/// The value as text, or `None` when it is binary data.
///
/// Binary data is anything that is not UTF-8 or holds a control character other
/// than tab, newline or carriage return, so a payload such as `00 01 0a` that
/// happens to be valid UTF-8 is still kept byte for byte: `fnox set --base64-encode`
/// does not trim it, and `fnox get --base64-decode` adds no newline to it.
pub(crate) fn as_text(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    let binary = text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'));
    (!binary).then_some(text)
}
