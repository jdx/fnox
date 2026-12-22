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
    let (loaded, mut problems) = read_into_env(cli, config, profile, credentials, purpose).await;
    let Err(error) = loaded else {
        return problems;
    };
    tracing::warn!("could not load provider credentials: {error}");
    // One that cannot be post-processed fails the whole batch, so read each
    // by itself to keep the others
    if credentials.len() > 1 {
        for (key, secret) in credentials {
            let alone = secret_resolver::with_read_dependencies(
                config,
                profile,
                &IndexMap::from([(key.clone(), secret.clone())]),
                &|_| false,
            );
            let (loaded, more) = read_into_env(cli, config, profile, &alone, purpose).await;
            if let Err(error) = loaded {
                tracing::debug!("could not load provider credential '{key}': {error}");
            }
            problems.extend(more);
        }
    }
    problems
}

async fn read_into_env(
    cli: &Cli,
    config: &Config,
    profile: &[String],
    credentials: &IndexMap<String, SecretConfig>,
    purpose: Purpose,
) -> (crate::error::Result<()>, Vec<ResolutionProblem>) {
    let (result, problems) = secret_resolver::collect_problems(
        true,
        crate::daemon::resolve_batch(cli, config, profile, credentials, purpose, true),
    )
    .await;
    let result = result.map(|values| {
        for (key, value) in values {
            if let Some(value) = value {
                fnox_core::env::set_var(key, value);
            }
        }
    });
    (result, problems)
}

/// The failures from [`load`] worth reporting: not those of secrets in `reads`,
/// which report their own, nor of credentials the environment already supplies.
pub fn unsupplied(
    problems: Vec<ResolutionProblem>,
    reads: &IndexMap<String, SecretConfig>,
) -> impl Iterator<Item = ResolutionProblem> {
    problems.into_iter().filter(|problem| {
        if reads.contains_key(&problem.key) {
            return false;
        }
        let supplied = is_in_environment(&problem.key);
        if supplied {
            tracing::debug!("using '{}' from the environment", problem.key);
        }
        !supplied
    })
}

/// Whether a provider would find the credential `key` in the environment, under
/// that name or its `FNOX_` form.
fn is_in_environment(key: &str) -> bool {
    let name = key.strip_prefix("FNOX_").unwrap_or(key);
    [name.to_string(), format!("FNOX_{name}")]
        .iter()
        .any(|name| fnox_core::env::var_os(name).is_some())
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
    let problems = load(cli, config, profile, &credentials, purpose).await;
    for problem in unsupplied(problems, selected) {
        secret_resolver::relay_problem(problem);
    }
}
