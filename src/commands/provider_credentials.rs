//! Loading the provider credentials a config keeps as secrets.

use crate::config::{Config, SecretConfig};
use crate::daemon::{Purpose, ResolveContext};
use crate::secret_resolver::{self, ResolutionProblem};
use indexmap::IndexMap;
use std::collections::{BTreeSet, HashSet};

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

/// Failures from [`load`], by what became of the secret.
#[derive(Default)]
pub struct Problems {
    /// Its `default` was used in place of the configured value.
    pub fallbacks: Vec<ResolutionProblem>,
    /// It was left unset.
    pub unloaded: Vec<ResolutionProblem>,
    /// It was left unset, and providers find it in the environment instead.
    pub supplied: Vec<ResolutionProblem>,
}

impl Problems {
    /// Those worth reporting whether or not the caller's reads succeed, leaving
    /// out secrets in `reads`, which report their own.
    pub fn unless_read(
        self,
        reads: &IndexMap<String, SecretConfig>,
    ) -> impl Iterator<Item = ResolutionProblem> {
        self.fallbacks
            .into_iter()
            .chain(self.unloaded)
            .filter(|problem| !reads.contains_key(&problem.key))
    }
}

/// Resolves `credentials` and sets them in this process's environment, where
/// providers read them. A value kept in the config replaces one inherited from
/// the environment, as it does under `fnox exec`.
///
/// Failures do not stop the caller, whose own reads report what they could not
/// do without. They are returned for the caller to report.
pub async fn load(
    ctx: &ResolveContext,
    config: &Config,
    profile: &[String],
    credentials: &IndexMap<String, SecretConfig>,
    purpose: Purpose,
) -> Problems {
    if credentials.is_empty() {
        return Problems::default();
    }
    let mut loaded = HashSet::new();
    // The secrets a `default` was read from, which the environment cannot
    // stand in for
    let mut inputs = BTreeSet::new();
    let (result, mut problems) = read_into_env(
        ctx,
        config,
        profile,
        credentials,
        purpose,
        &mut loaded,
        &mut inputs,
    )
    .await;
    if let Err(error) = result {
        tracing::debug!("could not load provider credentials together: {error}");
        // One that cannot be post-processed fails the whole batch, so read each
        // by itself to keep the others and to name the ones that fail
        if credentials.len() == 1 {
            let key = credentials.keys().next().expect("one credential");
            problems.push(load_failure(key, &error));
        } else {
            // The reads below report afresh. What failed in the batch may
            // succeed this time
            problems.clear();
            inputs.clear();
            for (key, secret) in credentials {
                let alone = secret_resolver::with_read_dependencies(
                    config,
                    profile,
                    &IndexMap::from([(key.clone(), secret.clone())]),
                    &|_| false,
                );
                let (result, more) = read_into_env(
                    ctx,
                    config,
                    profile,
                    &alone,
                    purpose,
                    &mut loaded,
                    &mut inputs,
                )
                .await;
                if let Err(error) = result {
                    problems.push(load_failure(key, &error));
                }
                problems.extend(more);
            }
        }
    }

    let mut seen = HashSet::new();
    let mut sorted = Problems::default();
    for problem in problems {
        if !seen.insert(problem.message.clone()) {
            continue;
        }
        if loaded.contains(&problem.key) {
            sorted.fallbacks.push(problem);
        } else if !inputs.contains(&problem.key) && is_in_environment(&problem.key) {
            tracing::debug!("using '{}' from the environment", problem.key);
            sorted.supplied.push(problem);
        } else {
            sorted.unloaded.push(problem);
        }
    }
    sorted
}

/// The problem for a credential whose read failed outright, such as one that
/// cannot be post-processed.
fn load_failure(key: &str, error: &crate::error::FnoxError) -> ResolutionProblem {
    ResolutionProblem {
        key: key.to_string(),
        detail: error.to_string(),
        message: format!("Error resolving secret '{key}': {error}"),
        fatal: false,
    }
}

/// Resolves `credentials` into the environment, adding those that got a value to
/// `loaded`, and the secrets any `default` was read from to `inputs`.
async fn read_into_env(
    ctx: &ResolveContext,
    config: &Config,
    profile: &[String],
    credentials: &IndexMap<String, SecretConfig>,
    purpose: Purpose,
    loaded: &mut HashSet<String>,
    inputs: &mut BTreeSet<String>,
) -> (crate::error::Result<()>, Vec<ResolutionProblem>) {
    let read = secret_resolver::collect_problems(
        true,
        crate::daemon::resolve_batch_with_context(ctx, config, profile, credentials, purpose, true),
    );
    let ((result, problems), used) = secret_resolver::collect_default_inputs(read).await;
    inputs.extend(used);
    let result = result.map(|values| {
        for (key, value) in values {
            if let Some(value) = value {
                loaded.insert(key.clone());
                crate::daemon::note_loaded_into_env(&key);
                fnox_core::env::set_var(key, value);
            }
        }
    });
    (result, problems)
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
    ctx: &ResolveContext,
    config: &Config,
    profile: &[String],
    selected: &IndexMap<String, SecretConfig>,
    purpose: Purpose,
) {
    let credentials = secrets(config, profile, selected);
    if credentials.keys().all(|key| selected.contains_key(key)) {
        return;
    }
    let problems = load(ctx, config, profile, &credentials, purpose).await;
    for problem in problems.unless_read(selected) {
        secret_resolver::relay_problem(problem);
    }
}
