//! Loading the provider credentials a config keeps as secrets.

use crate::commands::Cli;
use crate::config::{Config, SecretConfig};
use crate::daemon::Purpose;
use crate::secret_resolver::{self, ResolutionProblem};
use indexmap::IndexMap;

/// The secrets that hold credentials for the providers reading `targets` calls,
/// such as `BWS_ACCESS_TOKEN` kept as another secret, with whatever they need in
/// turn.
pub fn secrets(
    config: &Config,
    profile: &[String],
    targets: &IndexMap<String, SecretConfig>,
) -> IndexMap<String, SecretConfig> {
    let closure = secret_resolver::with_read_dependencies(config, profile, targets, &|_| false);
    let providers = config.get_providers(profile).unwrap_or_default();
    let default_provider = config.get_default_provider(profile).ok().flatten();
    let is_read_by_a_provider = |credential: &str| {
        closure.iter().any(|(key, secret)| {
            let provider = match &secret.sync {
                Some(sync) => Some(sync.provider.as_str()),
                None if secret.value().is_some() => {
                    secret.provider().or(default_provider.as_deref())
                }
                None => None,
            };
            key != credential
                && !fnox_core::forward::forwards(config, key, secret)
                && provider
                    .and_then(|name| providers.get(name))
                    .is_some_and(|provider| provider.env_dependencies().contains(&credential))
        })
    };
    let credentials = closure
        .iter()
        .filter(|(key, _)| is_read_by_a_provider(key))
        .map(|(key, secret)| (key.clone(), secret.clone()))
        .collect();
    secret_resolver::with_read_dependencies(config, profile, &credentials, &|_| false)
}

/// Resolves `credentials` and sets them in this process's environment, where
/// providers read them. A value kept in the config replaces one inherited from
/// the environment, as it does under `fnox exec`.
///
/// Failures do not stop the caller, whose own reads report what they could not
/// do without. They are returned for the caller to report.
pub async fn load(
    cli: &Cli,
    config: &Config,
    profile: &[String],
    credentials: &IndexMap<String, SecretConfig>,
    purpose: Purpose,
) -> Vec<ResolutionProblem> {
    if credentials.is_empty() {
        return Vec::new();
    }
    let (result, problems) = secret_resolver::collect_problems(
        true,
        crate::daemon::resolve_batch(cli, config, profile, credentials, purpose, true),
    )
    .await;
    match result {
        Ok(values) => {
            for (key, value) in values {
                if let Some(value) = value {
                    fnox_core::env::set_var(key, value);
                }
            }
        }
        Err(e) => tracing::warn!("could not load provider credentials: {e}"),
    }
    problems
}

/// Loads the credentials for reading `selected` when some are not among them,
/// such as an `env = false` token. Resolving `selected` reads the rest itself.
///
/// Only credentials are read ahead: other hidden secrets, such as a fallback
/// named in `default`, must not block a value that resolves without them.
pub async fn load_hidden(
    cli: &Cli,
    config: &Config,
    profile: &[String],
    selected: &IndexMap<String, SecretConfig>,
    purpose: Purpose,
) {
    let credentials = secrets(config, profile, selected);
    if credentials.keys().all(|key| selected.contains_key(key)) {
        return;
    }
    for problem in load(cli, config, profile, &credentials, purpose).await {
        // A selected secret reports its own failure when it is resolved
        if !selected.contains_key(&problem.key) {
            secret_resolver::relay_problem(problem);
        }
    }
}
