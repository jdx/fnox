use crate::auth_prompt::prompt_and_run_auth;
use crate::config::{Config, IfMissing, SecretConfig};
use crate::env;
use crate::error::{FnoxError, Result};
use crate::providers::{ProviderConfig, get_provider_resolved};
use crate::settings::Settings;
use crate::source_registry;
use crate::suggest::{find_similar, format_suggestions};
use indexmap::IndexMap;
use miette::SourceSpan;
use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Extract a value from JSON using dot notation (e.g., "nested.path")
/// Supports escaped dots: "foo\.bar" accesses the literal key "foo.bar"
fn extract_json_path(json_str: &str, path: &str) -> Result<String> {
    let value: serde_json::Value = serde_json::from_str(json_str)
        .map_err(|e| FnoxError::Config(format!("Failed to parse JSON secret: {}", e)))?;

    let mut current = &value;
    for part in split_key_path(path) {
        current = current.get(&part).ok_or_else(|| {
            FnoxError::Config(format!("JSON path '{}' not found in secret", path))
        })?;
    }

    match current {
        serde_json::Value::String(s) => Ok(s.clone()),
        serde_json::Value::Null => Ok("null".to_string()),
        other => Ok(other.to_string()), // Numbers, bools, arrays, objects
    }
}

/// Split a key path on unescaped dots, unescaping `\.` to `.` in each part.
/// Examples:
///   "foo.bar" -> ["foo", "bar"]
///   "foo\.bar" -> ["foo.bar"]
///   "a.b\.c.d" -> ["a", "b.c", "d"]
///   "foo\\\.bar" -> ["foo\.bar"] (escaped backslash + escaped dot)
fn split_key_path(key: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut chars = key.chars();

    while let Some(c) = chars.next() {
        if c == '\\' {
            // Escape the next character.
            if let Some(next_char) = chars.next() {
                current.push(next_char);
            } else {
                // A trailing backslash is treated as a literal backslash.
                current.push('\\');
            }
        } else if c == '.' {
            parts.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }

    parts.push(current);
    parts
}

/// Extract the Nth (1-indexed) line from a multi-line value.
///
/// Uses `str::lines()` so both `\n` and `\r\n` line endings are handled and a
/// single trailing newline is not counted as an extra empty line.
fn extract_line(value: &str, line: usize) -> Result<String> {
    if line == 0 {
        return Err(FnoxError::Config(
            "`line` must be a 1-indexed line number (got 0)".to_string(),
        ));
    }

    if let Some(l) = value.lines().nth(line - 1) {
        return Ok(l.to_string());
    }

    let count = value.lines().count();
    Err(FnoxError::Config(format!(
        "`line = {line}` is out of range; secret has {count} line(s)"
    )))
}

/// Apply post-processing to a secret value based on SecretConfig settings.
/// `json_path` extracts a path from a JSON value; `line` returns the Nth
/// line (1-indexed) of the raw value. The two are mutually exclusive.
pub fn apply_post_processing(value: String, secret_config: &SecretConfig) -> Result<String> {
    if secret_config.json_path.is_some() && secret_config.line.is_some() {
        return Err(FnoxError::Config(
            "`json_path` and `line` are mutually exclusive on a secret".to_string(),
        ));
    }
    if let Some(ref json_path) = secret_config.json_path {
        if json_path.is_empty() {
            return Err(FnoxError::Config("json_path must not be empty".to_string()));
        }
        return extract_json_path(&value, json_path);
    }
    if let Some(line) = secret_config.line {
        return extract_line(&value, line);
    }
    Ok(value)
}

fn extract_default_references(default: &str) -> Vec<String> {
    let mut refs = Vec::new();
    let mut rest = default;

    while let Some(start) = rest.find("${") {
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find('}') else {
            break;
        };

        let name = &after_start[..end];
        if !name.is_empty() && !refs.iter().any(|existing| existing == name) {
            refs.push(name.to_string());
        }
        rest = &after_start[end + 1..];
    }

    refs
}

fn has_default_interpolation(default: &str) -> bool {
    default.contains("${")
}

fn render_default_template(
    key: &str,
    default: &str,
    resolved: &HashMap<String, Option<String>>,
) -> Result<String> {
    let mut rendered = String::with_capacity(default.len());
    let mut rest = default;

    while let Some(start) = rest.find("${") {
        rendered.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        let Some(end) = after_start.find('}') else {
            rendered.push_str(&rest[start..]);
            return Ok(rendered);
        };

        let name = &after_start[..end];
        if name.is_empty() {
            return Err(FnoxError::Config(format!(
                "Secret '{}' has an empty interpolation reference in default value",
                key
            )));
        }

        let value = resolved.get(name).ok_or_else(|| {
            FnoxError::Config(format!(
                "Secret '{}' references '{}' in default value, but '{}' did not resolve",
                key, name, name
            ))
        })?;
        let _ = INCOMPLETE.try_with(|incomplete| {
            let mut incomplete = incomplete.lock().unwrap_or_else(|e| e.into_inner());
            if value.is_none() || incomplete.contains(name) {
                incomplete.insert(key.to_string());
            }
        });
        if let Some(value) = value {
            rendered.push_str(value);
        }
        rest = &after_start[end + 1..];
    }

    rendered.push_str(rest);
    Ok(rendered)
}

fn default_reference_error(key: &str, reference: &str) -> FnoxError {
    FnoxError::Config(format!(
        "Secret '{}' references undefined secret '{}' in default value",
        key, reference
    ))
}

fn default_can_be_used_in_batch(
    config: &Config,
    profile: &[String],
    secret_config: &SecretConfig,
) -> bool {
    if secret_config.sync.is_some() {
        return false;
    }

    if secret_config.value().is_none() {
        return true;
    }

    secret_config.provider().is_none()
        && !matches!(config.get_default_provider(profile), Ok(Some(_)))
}

fn collect_interpolation_closure(
    config: &Config,
    profile: &[String],
    key: &str,
    secrets: &IndexMap<String, SecretConfig>,
) -> Result<IndexMap<String, SecretConfig>> {
    struct ClosureCollector<'a> {
        config: &'a Config,
        profile: &'a [String],
        root_key: &'a str,
        secrets: &'a IndexMap<String, SecretConfig>,
        visiting: HashSet<String>,
        visited: HashSet<String>,
        subset: IndexMap<String, SecretConfig>,
    }

    impl ClosureCollector<'_> {
        fn visit(&mut self, key: &str) -> Result<()> {
            if self.visited.contains(key) {
                return Ok(());
            }
            if !self.visiting.insert(key.to_string()) {
                return Err(FnoxError::Config(format!(
                    "Interpolation dependency cycle among secrets: {}",
                    key
                )));
            }

            let secret_config = self.secrets.get(key).ok_or_else(|| {
                FnoxError::Config(format!(
                    "Secret '{}' is not defined in the active profile",
                    key
                ))
            })?;

            if (key == self.root_key
                || default_can_be_used_in_batch(self.config, self.profile, secret_config))
                && let Some(default) = &secret_config.default
            {
                for reference in default_references(self.profile, key, default) {
                    if !self.secrets.contains_key(&reference) {
                        return Err(default_reference_error(key, &reference));
                    }
                    self.visit(&reference)?;
                }
            }

            self.visiting.remove(key);
            self.visited.insert(key.to_string());
            self.subset.insert(key.to_string(), secret_config.clone());
            Ok(())
        }
    }

    let mut collector = ClosureCollector {
        config,
        profile,
        root_key: key,
        secrets,
        visiting: HashSet::new(),
        visited: HashSet::new(),
        subset: IndexMap::new(),
    };
    collector.visit(key)?;
    Ok(collector.subset)
}

/// Returns the secrets that must be resolved together with `roots`.
///
/// This is a breadth-first walk from the roots that follows the two edges the
/// batch resolver orders by: every `${X}` reference in a secret's `default`
/// (soft and fallback defaults included), and the `env_dependencies()` of the
/// provider that resolves the secret (chosen as the batch resolver does).
/// Only secrets defined in `all_secrets` are added; an undefined reference is
/// skipped here because the batch resolver reports it. Cycles terminate through
/// the visited set and are reported by the batch resolver too. The result keeps
/// the config order of `all_secrets`.
pub fn dependency_closure(
    config: &Config,
    profile: &[String],
    all_secrets: &IndexMap<String, SecretConfig>,
    roots: &[String],
) -> Result<IndexMap<String, SecretConfig>> {
    let providers = config.get_providers(profile)?;
    let default_provider = config.get_default_provider(profile).ok().flatten();

    let mut visited: HashSet<String> = HashSet::new();
    let mut queue: std::collections::VecDeque<String> = std::collections::VecDeque::new();
    for root in roots {
        if all_secrets.contains_key(root) && visited.insert(root.clone()) {
            queue.push_back(root.clone());
        }
    }

    while let Some(key) = queue.pop_front() {
        let Some(secret) = all_secrets.get(&key) else {
            continue;
        };
        let mut deps: Vec<String> = Vec::new();

        if let Some(default) = &secret.default {
            deps.extend(default_references(profile, &key, default));
        }

        let provider_name = if crate::forward::forwards(config, &key, secret) {
            None
        } else if let Some(sync) = &secret.sync {
            Some(sync.provider.as_str())
        } else if secret.value().is_some() {
            secret.provider().or(default_provider.as_deref())
        } else {
            None
        };
        if let Some(provider) = provider_name.and_then(|name| providers.get(name)) {
            deps.extend(provider.env_dependencies().iter().map(|d| d.to_string()));
        }

        for dep in deps {
            if all_secrets.contains_key(&dep) && visited.insert(dep.clone()) {
                queue.push_back(dep);
            }
        }
    }

    Ok(all_secrets
        .iter()
        .filter(|(key, _)| visited.contains(key.as_str()))
        .map(|(key, secret)| (key.clone(), secret.clone()))
        .collect())
}

/// Creates a ProviderNotConfigured error, using source spans when available for better error display.
fn create_provider_not_configured_error(
    provider_name: &str,
    profile: &[String],
    secret_config: &SecretConfig,
    config: &Config,
) -> FnoxError {
    // Find similar provider names for suggestion
    let providers = config.get_providers(profile).unwrap_or_default();
    let available_providers: Vec<_> = providers.keys().map(|s| s.as_str()).collect();
    let similar = find_similar(provider_name, available_providers);
    let suggestion = format_suggestions(&similar);

    // Try to create a source-aware error if we have both source path and span
    if let (Some(path), Some(span)) = (&secret_config.source_path, secret_config.provider_span())
        && let Some(src) = source_registry::get_named_source(path)
    {
        return FnoxError::ProviderNotConfiguredWithSource {
            provider: provider_name.to_string(),
            profile: profile.join(","),
            suggestion,
            src,
            span: SourceSpan::new(span.start.into(), span.end - span.start),
        };
    }

    // Fall back to the basic error without source highlighting
    FnoxError::ProviderNotConfigured {
        provider: provider_name.to_string(),
        profile: profile.join(","),
        config_path: secret_config.source_path.clone(),
        suggestion,
    }
}

/// Resolves the if_missing behavior using the complete priority chain:
/// 1. CLI flag (--if-missing) via Settings
/// 2. Environment variable (FNOX_IF_MISSING) via Settings
/// 3. Secret-level if_missing
/// 4. Top-level config if_missing
/// 5. Base default environment variable (FNOX_IF_MISSING_DEFAULT) via Settings
/// 6. Hard-coded default (warn)
pub fn resolve_if_missing_behavior(secret_config: &SecretConfig, config: &Config) -> IfMissing {
    Settings::try_get()
        .ok()
        .and_then(|s| {
            // CLI flag or FNOX_IF_MISSING env var (highest priority)
            s.if_missing
                .as_ref()
                .map(|value| match value.to_lowercase().as_str() {
                    "error" => IfMissing::Error,
                    "warn" => IfMissing::Warn,
                    "ignore" => IfMissing::Ignore,
                    _ => {
                        eprintln!(
                            "Warning: Invalid if_missing value '{}', using 'warn'",
                            value
                        );
                        IfMissing::Warn
                    }
                })
        })
        .or(secret_config.if_missing)
        .or(config.if_missing)
        .or_else(|| {
            // FNOX_IF_MISSING_DEFAULT fallback before hard-coded default
            Settings::try_get().ok().and_then(|s| {
                s.if_missing_default
                    .as_ref()
                    .map(|value| match value.to_lowercase().as_str() {
                        "error" => IfMissing::Error,
                        "warn" => IfMissing::Warn,
                        "ignore" => IfMissing::Ignore,
                        _ => {
                            eprintln!(
                                "Warning: Invalid FNOX_IF_MISSING_DEFAULT value '{}', using 'warn'",
                                value
                            );
                            IfMissing::Warn
                        }
                    })
            })
        })
        .unwrap_or(IfMissing::Warn)
}

/// A per-secret problem that resolution reported instead of returning an error,
/// such as a provider failure for a secret whose `if_missing` is `warn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionProblem {
    pub key: String,
    /// Why the secret has no value, without the secret's name.
    pub detail: String,
    /// The line fnox prints for it.
    pub message: String,
    /// Only a lenient resolution got past this: any other fails on it.
    pub fatal: bool,
}

struct ProblemSink {
    /// Also collect failures that `if_missing = "error"` would make fatal, and
    /// keep resolving the other secrets.
    lenient: bool,
    problems: std::sync::Arc<std::sync::Mutex<Vec<ResolutionProblem>>>,
}

tokio::task_local! {
    static PROBLEMS: ProblemSink;
    /// The secrets whose `default` covered a failed provider read.
    static FALLBACKS: std::sync::Arc<std::sync::Mutex<HashSet<String>>>;
}

/// Runs `future` and returns the keys of the secrets whose `default` covered a
/// failed provider read, with those read using one of them: through a `default`
/// that was rendered from it, or a provider that found it in the environment.
/// Such values stand in for the real ones, so must not be cached.
pub async fn collect_fallbacks<F: std::future::Future>(future: F) -> (F::Output, HashSet<String>) {
    collect_fallbacks_after(HashSet::new(), future).await
}

/// [`collect_fallbacks`], for a resolution that reads the environment an earlier
/// one left `known` fallbacks in, such as a credential it loaded. They are
/// returned along with the new ones.
pub async fn collect_fallbacks_after<F: std::future::Future>(
    known: HashSet<String>,
    future: F,
) -> (F::Output, HashSet<String>) {
    let fallbacks = std::sync::Arc::new(std::sync::Mutex::new(known));
    // Boxed, so the layer does not add to the stack of the task that runs it
    let output = FALLBACKS.scope(fallbacks.clone(), Box::pin(future)).await;
    let keys = std::mem::take(&mut *fallbacks.lock().unwrap_or_else(|e| e.into_inner()));
    (output, keys)
}

/// Counts `key` as a fallback when any of the `inputs` its value was read with
/// is one. Returns whether it was newly counted.
fn note_built_on_fallback<'a>(key: &str, inputs: impl IntoIterator<Item = &'a str>) -> bool {
    FALLBACKS
        .try_with(|fallbacks| {
            let mut fallbacks = fallbacks.lock().unwrap_or_else(|e| e.into_inner());
            inputs.into_iter().any(|input| fallbacks.contains(input))
                && fallbacks.insert(key.to_string())
        })
        .unwrap_or(false)
}

/// Records the values whose provider found a fallback in the environment and
/// read with it.
fn note_read_with_fallback(
    providers: &IndexMap<String, ProviderConfig>,
    secret_provider: &HashMap<String, (String, String)>,
    values: &HashMap<String, Option<String>>,
) {
    let read: Vec<(&String, Vec<String>)> = values
        .iter()
        .filter(|(_, value)| value.is_some())
        .filter_map(|(key, _)| {
            let (provider_name, _) = secret_provider.get(key)?;
            Some((key, fallback_inputs(providers.get(provider_name)?)))
        })
        .collect();
    // One of these may have been read with another, in no particular order, so
    // go again until nothing more is marked
    let mut marked = true;
    while marked {
        marked = false;
        for (key, inputs) in &read {
            marked |= note_built_on_fallback(key, inputs.iter().map(String::as_str));
        }
    }
}

/// Counts `key`, read on its own or on the way to setting up another provider,
/// as a fallback when what its own `provider` read it with is one.
pub(crate) fn note_read_through(key: &str, provider: &ProviderConfig) {
    let inputs = fallback_inputs(provider);
    note_built_on_fallback(key, inputs.iter().map(String::as_str));
}

/// What a provider may read its credentials from, for spotting a read made with
/// a fallback: the environment variables it consults, minus those a credential
/// in its own config overrides, and the secrets its config refers to.
fn fallback_inputs(provider: &ProviderConfig) -> Vec<String> {
    let fields = serde_json::to_value(provider).unwrap_or_default();
    // Only where the environment can't be read instead: a wrong exclusion
    // caches a backup value, a missed one only reads again. An empty literal
    // may count as unset, a template may render empty, and so may a referenced
    // `bot_token`. Vault drops a referenced token it can replace by logging in.
    let configured = |field: &str| match fields.get(field) {
        Some(serde_json::Value::String(literal)) => {
            !literal.is_empty() && !crate::template::has_marker(literal)
        }
        Some(value) => {
            field == "token" && !value.is_null() && fields["credential_command"].is_null()
        }
        None => false,
    };
    // These two read the password variables before their configured password
    let env_first = matches!(
        fields.get("type").and_then(|t| t.as_str()),
        Some("keepass" | "enpass")
    );
    // Each credential field, with how the variables it overrides end
    let overridden: Vec<&str> = [
        ("token", "_TOKEN"),
        ("bot_token", "_BOT_TOKEN"),
        ("api_key", "_API_KEY"),
        ("password", "_PASSWORD"),
    ]
    .into_iter()
    .filter(|(field, _)| configured(field) && !(env_first && *field == "password"))
    .map(|(_, suffix)| suffix)
    .collect();
    let referenced = fields
        .as_object()
        .into_iter()
        .flat_map(|fields| fields.values())
        .filter_map(|value| value.get("secret")?.as_str());
    provider
        .env_dependencies()
        .iter()
        .copied()
        .filter(|name| !overridden.iter().any(|suffix| name.ends_with(suffix)))
        .chain(referenced)
        .map(str::to_string)
        .collect()
}

/// Runs `future`, collecting the per-secret problems that resolution would
/// otherwise print. They are returned instead of printed, so a caller in
/// another process (the daemon) or one that reports them itself (`fnox check`)
/// can pass them on.
///
/// With `lenient`, a secret whose `if_missing` is `error` is collected too and
/// left unset, instead of failing the whole resolution.
pub async fn collect_problems<F: std::future::Future>(
    lenient: bool,
    future: F,
) -> (F::Output, Vec<ResolutionProblem>) {
    let problems = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = ProblemSink {
        lenient,
        problems: problems.clone(),
    };
    let output = PROBLEMS.scope(sink, future).await;
    let problems = std::mem::take(&mut *problems.lock().unwrap_or_else(|e| e.into_inner()));
    (output, problems)
}

tokio::task_local! {
    static DEFAULT_INPUTS: std::sync::Arc<std::sync::Mutex<BTreeSet<String>>>;
    static INCOMPLETE: std::sync::Arc<std::sync::Mutex<BTreeSet<String>>>;
}

/// Runs `future`, also returning the secrets whose value came from a `default`
/// that had to do without one of its inputs, directly or through another such
/// secret. A cache must not keep them: a later hit would not read the missing
/// input again, so its failure would go unreported.
pub async fn collect_incomplete_defaults<F: std::future::Future>(
    future: F,
) -> (F::Output, BTreeSet<String>) {
    let incomplete = std::sync::Arc::new(std::sync::Mutex::new(BTreeSet::new()));
    // Boxed for the same reason as in [`collect_default_inputs`]
    let output = INCOMPLETE.scope(incomplete.clone(), Box::pin(future)).await;
    let incomplete = std::mem::take(&mut *incomplete.lock().unwrap_or_else(|e| e.into_inner()));
    (output, incomplete)
}

/// Runs `future`, also returning the secrets named by each `default` that
/// resolution turned to, whether or not it could be rendered. A `default` that
/// was never needed, or a value served from a cache, names none.
pub async fn collect_default_inputs<F: std::future::Future>(
    future: F,
) -> (F::Output, BTreeSet<String>) {
    let inputs = std::sync::Arc::new(std::sync::Mutex::new(BTreeSet::new()));
    // Boxed: the daemon's resolution future is large enough that holding it
    // inline overflows a worker's stack in debug builds
    let output = DEFAULT_INPUTS.scope(inputs.clone(), Box::pin(future)).await;
    let inputs = std::mem::take(&mut *inputs.lock().unwrap_or_else(|e| e.into_inner()));
    (output, inputs)
}

/// Records inputs for [`collect_default_inputs`], including those another
/// process collected. Does nothing when collection is not active.
pub fn note_default_inputs(names: impl IntoIterator<Item = String>) {
    let _ = DEFAULT_INPUTS.try_with(|inputs| {
        inputs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend(names);
    });
}

/// Records that resolving `key` turned to its `default`.
fn note_default_use(profile: &[String], key: &str, secret: &SecretConfig) {
    note_default_inputs(interpolated_references(profile, key, secret));
}

/// Whether failures that `if_missing = "error"` makes fatal are collected instead.
pub fn collecting_leniently() -> bool {
    PROBLEMS.try_with(|sink| sink.lenient).unwrap_or(false)
}

/// How many fatal failures have been collected so far, to tell whether a
/// lenient resolution got past one.
pub fn fatal_problem_count() -> usize {
    PROBLEMS
        .try_with(|sink| {
            let problems = sink.problems.lock().unwrap_or_else(|e| e.into_inner());
            problems.iter().filter(|problem| problem.fatal).count()
        })
        .unwrap_or(0)
}

/// Whether reading `key` hit a fatal failure that was collected instead.
fn failed_fatally(key: &str) -> bool {
    PROBLEMS
        .try_with(|sink| {
            let problems = sink.problems.lock().unwrap_or_else(|e| e.into_inner());
            problems.iter().any(|p| p.fatal && p.key == key)
        })
        .unwrap_or(false)
}

/// Collects a problem when [`collect_problems`] is active. Returns false, and
/// collects nothing, otherwise; the caller then prints it.
fn collect_problem(key: &str, detail: String, message: String, fatal: bool) -> bool {
    PROBLEMS
        .try_with(|sink| {
            sink.problems
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(ResolutionProblem {
                    key: key.to_string(),
                    detail,
                    message,
                    fatal,
                });
        })
        .is_ok()
}

/// Reports a warning another process collected (see [`collect_problems`]):
/// collected again when collection is active here, printed otherwise.
pub fn relay_problem(problem: ResolutionProblem) {
    let ResolutionProblem {
        key,
        detail,
        message,
        fatal,
    } = problem;
    if !collect_problem(&key, detail, message.clone(), fatal) {
        tracing::warn!("{}", message);
    }
}

/// The text of a warning for `error`. The warning is all the user sees, so a
/// left-out provider's warning keeps its rebuild guidance and an auth failure
/// keeps its setup hint.
pub fn warning_detail(error: &FnoxError) -> String {
    match error {
        FnoxError::NotInBuild { help, .. } => format!("{error}\n{help}"),
        FnoxError::ProviderAuthFailed { hint, .. } if !hint.is_empty() => {
            format!("{error}\n{hint}")
        }
        _ => error.to_string(),
    }
}

/// Handles provider errors according to if_missing behavior.
/// Returns Some(err) if the error should be propagated, None if it should be ignored.
/// Say that `key` failed on this host because it isn't forwarded, unless the
/// failure will go unreported.
fn explain_local_failure(config: &Config, key: &str, secret: &SecretConfig, error: &FnoxError) {
    if error.is_provider_config_failure()
        || !matches!(
            resolve_if_missing_behavior(secret, config),
            IfMissing::Ignore
        )
    {
        crate::forward::explain_local_failure(config, key);
    }
}

pub fn handle_provider_error(
    key: &str,
    error: FnoxError,
    if_missing: IfMissing,
    use_tracing: bool,
) -> Option<FnoxError> {
    // A provider whose own settings don't resolve can't serve any secret, so
    // `if_missing` (which is about a key missing from the store) doesn't apply.
    let if_missing = if error.is_provider_config_failure() {
        IfMissing::Error
    } else {
        if_missing
    };
    match if_missing {
        IfMissing::Error => {
            if collecting_leniently() {
                let detail = warning_detail(&error);
                let message = format!("Error resolving secret '{}': {}", key, detail);
                collect_problem(key, detail, message, true);
                return None;
            }
            if use_tracing {
                tracing::error!("Error resolving secret '{}': {}", key, error);
            } else {
                eprintln!("Error resolving secret '{}': {}", key, error);
            }
            Some(error)
        }
        IfMissing::Warn => {
            let error = warning_detail(&error);
            let message = format!("Error resolving secret '{}': {}", key, error);
            if collect_problem(key, error.clone(), message, false) {
                return None;
            }
            if use_tracing {
                tracing::warn!("Error resolving secret '{}': {}", key, error);
            } else {
                eprintln!("Warning: Error resolving secret '{}': {}", key, error);
            }
            None
        }
        IfMissing::Ignore => {
            // Silently skip
            None
        }
    }
}

fn log_provider_default_fallback(key: &str, error: &FnoxError, if_missing: IfMissing) {
    // Noted whether or not it is reported
    let _ = FALLBACKS.try_with(|fallbacks| {
        fallbacks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.to_string());
    });
    if if_missing == IfMissing::Ignore
        || matches!(
            error,
            FnoxError::ProviderNotConfigured { .. }
                | FnoxError::ProviderNotConfiguredWithSource { .. }
        )
    {
        tracing::debug!(
            "Falling back to default value for secret '{}' after provider resolution failed: {}",
            key,
            error
        );
    } else {
        let message = format!(
            "Falling back to default value for secret '{}' after provider resolution failed: {}",
            key, error
        );
        if !collect_problem(key, error.to_string(), message.clone(), false) {
            tracing::warn!("{}", message);
        }
    }
}

fn default_context(
    resolved_so_far: &HashMap<String, Option<String>>,
    results: &HashMap<String, Option<String>>,
) -> HashMap<String, Option<String>> {
    let mut context = resolved_so_far.clone();
    context.extend(
        results
            .iter()
            .map(|(key, value)| (key.clone(), value.clone())),
    );
    context
}

fn resolve_default_fallbacks(
    profile: &[String],
    keys: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    resolved_so_far: &HashMap<String, Option<String>>,
    results: &mut HashMap<String, Option<String>>,
) -> Result<HashSet<String>> {
    let mut context = default_context(resolved_so_far, results);
    let mut pending: Vec<String> = keys
        .iter()
        .filter(|key| secrets[*key].default.is_some())
        .cloned()
        .collect();
    for key in &pending {
        note_default_use(profile, key, &secrets[key]);
    }
    let mut resolved = HashSet::new();

    while !pending.is_empty() {
        let pending_set: HashSet<String> = pending.iter().cloned().collect();
        let mut progressed = false;
        let mut next_pending = Vec::new();

        for key in pending {
            let secret_config = &secrets[&key];
            let refs = secret_config
                .default
                .as_deref()
                .map(|default| default_references(profile, &key, default))
                .unwrap_or_default();
            let unresolved_external_ref = refs.iter().any(|reference| {
                !context.contains_key(reference) && !pending_set.contains(reference)
            });
            if unresolved_external_ref {
                continue;
            }

            if refs.iter().any(|reference| {
                pending_set.contains(reference) && !context.contains_key(reference)
            }) {
                next_pending.push(key);
                continue;
            }

            if let Some(default) = resolve_default_value(profile, &key, secret_config, &context)? {
                results.insert(key.clone(), Some(default.clone()));
                context.insert(key.clone(), Some(default));
                resolved.insert(key);
                progressed = true;
            }
        }

        if !progressed && !next_pending.is_empty() {
            return Err(FnoxError::Config(format!(
                "Interpolation dependency cycle among fallback defaults: {}",
                next_pending.join(", ")
            )));
        }

        pending = next_pending;
    }

    Ok(resolved)
}

/// `secrets` plus the other secrets that resolving them must read: `${NAME}` references
/// in the default of a secret with no provider (so the default is its source), and
/// secrets that supply the environment variables of a provider that will be called
/// (such as a vault token). A secret for which `served_without_providers` is true,
/// for example one the daemon answered from cache, adds nothing. The audit log uses it
/// so a read names what it actually needed rather than everything it could use.
pub fn with_read_dependencies(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    served_without_providers: &dyn Fn(&str) -> bool,
) -> IndexMap<String, SecretConfig> {
    let Ok(all) = config.get_secrets(profile) else {
        return secrets.clone();
    };
    let providers = config.get_providers(profile).unwrap_or_default();
    let default_provider = config.get_default_provider(profile).ok().flatten();
    let mut out = secrets.clone();
    let mut queue: Vec<String> = out.keys().cloned().collect();
    while let Some(key) = queue.pop() {
        let Some(secret) = out.get(&key) else {
            continue;
        };
        if served_without_providers(&key) || crate::forward::forwards(config, &key, secret) {
            continue;
        }
        let mut deps: Vec<String> = Vec::new();
        let provider_name = match &secret.sync {
            Some(sync) => Some(sync.provider.as_str()),
            None if secret.value().is_some() => secret.provider().or(default_provider.as_deref()),
            None => None,
        };
        match provider_name {
            Some(name) => {
                if let Some(provider) = providers.get(name) {
                    deps.extend(provider.env_dependencies().iter().map(|d| d.to_string()));
                }
            }
            None => {
                if let Some(default) = &secret.default {
                    deps.extend(default_references(profile, &key, default));
                }
            }
        }
        for dep in deps {
            if !out.contains_key(&dep)
                && let Some(dep_config) = all.get(&dep)
            {
                out.insert(dep.clone(), dep_config.clone());
                queue.push(dep);
            }
        }
    }
    out
}

/// Resolves a secret value using the correct priority order:
/// 1. Provider (if specified)
/// 2. Default value (if specified)
/// 3. Environment variable
///
/// The raw `value` field is NEVER used directly - it's only used as input to providers.
/// Post-processing (e.g., JSON path extraction) is applied to all sources consistently.
pub async fn resolve_secret(
    config: &Config,
    profile: &[String],
    key: &str,
    secret_config: &SecretConfig,
) -> Result<Option<String>> {
    crate::providers::age::with_decrypt_scope(resolve_secret_raw(
        config,
        profile,
        key,
        secret_config,
    ))
    .await
}

/// A secret's `default` with Tera templates rendered for the active profile.
///
/// Templates render before `${NAME}` interpolation, and only where the default is
/// used or scanned, so an unused default with a bad template doesn't block a
/// secret whose provider returns a value. Always render from the raw config
/// value: rendering the output again would break `{% raw %}` escapes.
fn rendered_default<'a>(
    profile: &[String],
    key: &str,
    default: &'a str,
) -> Result<std::borrow::Cow<'a, str>> {
    crate::template::render(default, profile, &format!("default of secret '{key}'"))
}

/// The secrets whose values a secret's `default` interpolates.
pub fn interpolated_references(
    profile: &[String],
    key: &str,
    secret: &SecretConfig,
) -> Vec<String> {
    secret
        .default
        .as_deref()
        .map(|default| default_references(profile, key, default))
        .unwrap_or_default()
}

/// The `${NAME}` references in a secret's rendered default.
///
/// A template that fails to render yields no references here. The error surfaces
/// when the default is actually used.
fn default_references(profile: &[String], key: &str, default: &str) -> Vec<String> {
    rendered_default(profile, key, default)
        .map(|rendered| extract_default_references(&rendered))
        .unwrap_or_default()
}

async fn resolve_interpolated_default_value(
    config: &Config,
    profile: &[String],
    key: &str,
    secret_config: &SecretConfig,
) -> Result<Option<String>> {
    let Some(default) = &secret_config.default else {
        return Ok(None);
    };
    let default = rendered_default(profile, key, default)?;
    if !has_default_interpolation(&default) {
        return Ok(None);
    }

    note_default_use(profile, key, secret_config);
    let secrets = config.get_secrets(profile)?;
    if !secrets.contains_key(key) {
        return Ok(None);
    }

    let mut subset = collect_interpolation_closure(config, profile, key, &secrets)?;
    // The caller has already attempted the root secret's provider. Keep the
    // root in the dependency graph for cycle detection, but remove the source
    // that would cause the provider to be retried.
    let root = subset
        .get_mut(key)
        .expect("interpolation closure contains its root");
    root.set_provider(None);
    root.set_value(None);
    root.sync = None;

    // Boxed: a daemon worker's stack cannot hold this inline in debug builds
    let mut resolved = Box::pin(resolve_secrets_batch(config, profile, &subset)).await?;
    if let Some(Some(value)) = resolved.shift_remove(key) {
        return Ok(Some(value));
    }
    let resolved_context: HashMap<String, Option<String>> = resolved.into_iter().collect();
    note_built_on_fallback(
        key,
        extract_default_references(&default)
            .iter()
            .map(String::as_str),
    );
    let default = render_default_template(key, &default, &resolved_context)?;
    Ok(Some(apply_post_processing(default, secret_config)?))
}

async fn resolve_secret_raw(
    config: &Config,
    profile: &[String],
    key: &str,
    secret_config: &SecretConfig,
) -> Result<Option<String>> {
    // Priority 1: Provider (if specified and has a value)
    let from_provider = if crate::forward::forwards(config, key, secret_config) {
        // The forwarding host has already post-processed the value
        match read_forwarded(key).await {
            Ok(value) => return Ok(Some(value)),
            Err(error) => Err(error),
        }
    } else {
        crate::providers::unlocking::for_secrets(
            vec![key.to_string()],
            try_resolve_from_provider(config, profile, key, secret_config),
        )
        .await
    };
    let provider_value = match from_provider {
        Ok(value) => value,
        Err(error) if secret_config.default.is_some() => {
            log_provider_default_fallback(
                key,
                &error,
                resolve_if_missing_behavior(secret_config, config),
            );
            None
        }
        Err(error) => {
            explain_local_failure(config, key, secret_config, &error);
            return Err(error);
        }
    };

    if let Some(value) = provider_value {
        let processed = apply_post_processing(value, secret_config)?;
        return Ok(Some(processed));
    }

    // Priority 2: Default value
    if let Some(default) = secret_config.default.as_deref()
        && has_default_interpolation(&rendered_default(profile, key, default)?)
        && let Some(value) =
            resolve_interpolated_default_value(config, profile, key, secret_config).await?
    {
        return Ok(Some(value));
    }

    if let Some(value) = resolve_default_value(profile, key, secret_config, &HashMap::new())? {
        return Ok(Some(value));
    }

    // Priority 3: Environment variable
    let value_to_process = if let Ok(env_value) = env::var(key) {
        tracing::debug!("Found secret '{}' in current environment", key);
        Some(env_value)
    } else {
        None
    };

    // Apply post-processing to whatever value we found (e.g., JSON path extraction)
    if let Some(value) = value_to_process {
        let processed = apply_post_processing(value, secret_config)?;
        return Ok(Some(processed));
    }

    // No value found - handle based on if_missing with priority chain
    handle_missing_secret(key, secret_config, config)
}

async fn read_forwarded(key: &str) -> Result<String> {
    crate::forward::read(&[key.to_string()])
        .await
        .remove(key)
        .expect("every requested name has a result")
}

async fn try_resolve_from_provider(
    config: &Config,
    profile: &[String],
    key: &str,
    secret_config: &SecretConfig,
) -> Result<Option<String>> {
    // If a sync cache exists, resolve from the sync provider/value instead
    let (provider_name, provider_value) = if let Some(ref sync) = secret_config.sync {
        (sync.provider.clone(), sync.value.clone())
    } else {
        // Only try provider if we have a value to pass to it
        let Some(pv) = secret_config.value() else {
            return Ok(None);
        };

        // Determine which provider to use
        let pn = if let Some(provider_name) = secret_config.provider() {
            // Explicit provider specified
            provider_name.to_string()
        } else if let Some(default_provider) = config.get_default_provider(profile)? {
            // Use default provider
            default_provider
        } else {
            // No provider configured, can't resolve
            return Ok(None);
        };
        (pn, pv.to_string())
    };

    // Get the provider config
    let providers = config.get_providers(profile)?;
    let provider_config = providers.get(&provider_name).ok_or_else(|| {
        create_provider_not_configured_error(&provider_name, profile, secret_config, config)
    })?;

    // Try to resolve the secret, with auth retry on failure
    let value = try_resolve_with_auth_retry(
        config,
        profile,
        &provider_name,
        provider_config,
        &provider_value,
    )
    .await?;
    if value.is_some() {
        note_read_through(key, provider_config);
    }
    Ok(value)
}

/// Attempts to resolve a secret from a provider, with optional auth retry.
/// If the initial attempt fails and we're in a TTY with auth prompting enabled,
/// prompts the user to run the auth command and retries once.
async fn try_resolve_with_auth_retry(
    config: &Config,
    profile: &[String],
    provider_name: &str,
    provider_config: &ProviderConfig,
    provider_value: &str,
) -> Result<Option<String>> {
    // Initial secret retrieval attempt before any authentication retry logic
    let mut auth_command = None;
    match try_get_secret(
        config,
        profile,
        provider_name,
        provider_config,
        provider_value,
        &mut auth_command,
    )
    .await
    {
        Ok(value) => Ok(Some(value)),
        Err(error) => {
            // Try auth prompt and retry
            if prompt_and_run_auth(
                config,
                provider_config,
                provider_name,
                auth_command.as_deref(),
                &error,
            )? {
                // Auth command ran successfully, retry
                try_get_secret(
                    config,
                    profile,
                    provider_name,
                    provider_config,
                    provider_value,
                    &mut auth_command,
                )
                .await
                .map(Some)
            } else {
                // No auth prompt or user declined
                Err(error)
            }
        }
    }
}

/// Helper to get a single secret from a provider without auth retry logic.
/// Creates the provider instance and calls `get_secret`. Stores the instance's auth
/// command in `auth_command` for the auth prompt.
async fn try_get_secret(
    config: &Config,
    profile: &[String],
    provider_name: &str,
    provider_config: &ProviderConfig,
    provider_value: &str,
    auth_command: &mut Option<String>,
) -> Result<String> {
    if let Some(error) = crate::providers::unusable_provider_error(provider_name, provider_config) {
        return Err(error);
    }

    crate::read_timeout::bounded(|| format!("provider '{provider_name}'"), async {
        let provider =
            get_provider_resolved(config, profile, provider_name, provider_config).await?;
        *auth_command = provider.auth_command();
        provider.get_secret(provider_value).await
    })
    .await
}

/// Explain why a secret resolved to nothing.
///
/// A secret that names a provider but has no `value` never reaches the
/// provider, so say so instead of only reporting that it was not found.
fn missing_secret_message(key: &str, secret_config: &SecretConfig) -> String {
    match secret_config.provider() {
        Some(provider) if secret_config.provider_without_value() => format!(
            "Secret '{key}' not found: it uses provider '{provider}' but has no `value`, \
             so the provider was not asked. Set `value` to the key to look up in '{provider}'"
        ),
        _ => format!("Secret '{key}' not found and no default provided"),
    }
}

fn handle_missing_secret(
    key: &str,
    secret_config: &SecretConfig,
    config: &Config,
) -> Result<Option<String>> {
    let if_missing = resolve_if_missing_behavior(secret_config, config);
    let message = missing_secret_message(key, secret_config);
    let detail = message.clone();
    match if_missing {
        IfMissing::Error if collecting_leniently() => {
            collect_problem(key, detail, message, true);
            Ok(None)
        }
        IfMissing::Error => Err(FnoxError::Config(message)),
        IfMissing::Warn => {
            if !collect_problem(key, detail, message.clone(), false) {
                eprintln!("Warning: {}", message);
            }
            Ok(None)
        }
        IfMissing::Ignore => Ok(None),
    }
}

fn resolve_default_value(
    profile: &[String],
    key: &str,
    secret_config: &SecretConfig,
    resolved_so_far: &HashMap<String, Option<String>>,
) -> Result<Option<String>> {
    let Some(default) = &secret_config.default else {
        return Ok(None);
    };

    tracing::debug!("Using default value for secret '{}'", key);
    note_default_use(profile, key, secret_config);
    let default = rendered_default(profile, key, default)?;
    let value = if has_default_interpolation(&default) {
        note_built_on_fallback(
            key,
            extract_default_references(&default)
                .iter()
                .map(String::as_str),
        );
        render_default_template(key, &default, resolved_so_far)?
    } else {
        default.into_owned()
    };
    Ok(Some(apply_post_processing(value, secret_config)?))
}

/// Runs `future`, which reads `dependencies` only so that `secret` can be read,
/// so that an approval prompt raised meanwhile names `secret`.
pub async fn on_behalf_of<F: std::future::Future>(
    secret: &str,
    dependencies: impl IntoIterator<Item = String>,
    future: F,
) -> F::Output {
    let needs = [(secret, dependencies.into_iter().collect())];
    crate::providers::unlocking::for_dependents(&needs, future).await
}

/// Resolves multiple secrets efficiently using batch operations when possible.
///
/// Secrets are resolved in dependency order using Kahn's algorithm. If a provider
/// declares env var dependencies (e.g., 1Password needs `OP_SERVICE_ACCOUNT_TOKEN`),
/// and another secret provides that env var (e.g., an age-encrypted secret named
/// `OP_SERVICE_ACCOUNT_TOKEN`), the dependency is resolved first. Between resolution
/// levels, resolved values are set as environment variables so subsequent providers
/// can read them.
///
/// Returns an error immediately if any secret with `if_missing = "error"` fails to resolve.
pub async fn resolve_secrets_batch(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
) -> Result<IndexMap<String, Option<String>>> {
    resolve_secrets_batch_with_pre_resolved(config, profile, secrets, &IndexMap::new()).await
}

/// Resolves multiple secrets while treating previously resolved values as
/// dependencies that are already available.
pub async fn resolve_secrets_batch_with_pre_resolved(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    pre_resolved: &IndexMap<String, Option<String>>,
) -> Result<IndexMap<String, Option<String>>> {
    let requested = age_values(config, profile, secrets)?;
    let resolve = resolve_secrets_batch_in_scope(config, profile, secrets, pre_resolved);
    crate::providers::age::with_decrypt_scope(crate::providers::unlocking::for_request(
        requested, resolve,
    ))
    .await
}

/// The secrets resolved through an age provider, with the value each one
/// decrypts. Only these can reuse one another's decrypts.
fn age_values(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
) -> Result<Vec<(String, String)>> {
    let providers = config.get_providers(profile)?;
    let default_provider = config.get_default_provider(profile).ok().flatten();
    let values = secrets.iter().filter_map(|(key, secret)| {
        // Nothing is decrypted here for a forwarded secret
        if crate::forward::forwards(config, key, secret) {
            return None;
        }
        let (provider, value) = match &secret.sync {
            Some(sync) => (sync.provider.as_str(), sync.value.as_str()),
            None => (
                secret.provider().or(default_provider.as_deref())?,
                secret.value()?,
            ),
        };
        (providers.get(provider)?.provider_type() == "age")
            .then(|| (key.clone(), value.to_string()))
    });
    Ok(values.collect())
}

async fn resolve_secrets_batch_in_scope(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    pre_resolved: &IndexMap<String, Option<String>>,
) -> Result<IndexMap<String, Option<String>>> {
    // Classify each secret: provider-backed vs no-provider
    let mut secret_provider: HashMap<String, (String, String)> = HashMap::new(); // key -> (provider_name, provider_value)
    let mut no_provider = Vec::new();

    let providers = config.get_providers(profile)?;
    let all_keys: Vec<String> = secrets.keys().cloned().collect();
    let secret_keys: HashSet<&str> = all_keys
        .iter()
        .map(|key| key.as_str())
        .chain(pre_resolved.keys().map(|key| key.as_str()))
        .collect();
    let mut default_deps: HashMap<String, Vec<String>> = HashMap::new();
    let mut hard_default_deps: HashMap<String, Vec<String>> = HashMap::new();

    for (key, secret_config) in secrets {
        if crate::forward::forwards(config, key, secret_config) {
            let provider = crate::forward::PROVIDER.to_string();
            secret_provider.insert(key.clone(), (provider, key.clone()));
            continue;
        }

        // If a sync cache exists, use the sync provider/value
        if let Some(ref sync) = secret_config.sync {
            secret_provider.insert(key.clone(), (sync.provider.clone(), sync.value.clone()));
            continue;
        }

        if let Some(provider_value) = secret_config.value() {
            let provider_name = if let Some(provider_name) = secret_config.provider() {
                provider_name.to_string()
            } else if let Ok(Some(default_provider)) = config.get_default_provider(profile) {
                default_provider
            } else {
                no_provider.push(key.clone());
                continue;
            };

            secret_provider.insert(key.clone(), (provider_name, provider_value.to_string()));
        } else {
            no_provider.push(key.clone());
        }
    }

    let no_provider_set: HashSet<&str> = no_provider.iter().map(|s| s.as_str()).collect();
    for (key, secret_config) in secrets {
        let provider_is_unconfigured =
            secret_provider.get(key).is_some_and(|(provider_name, _)| {
                provider_name != crate::forward::PROVIDER && !providers.contains_key(provider_name)
            });
        let hard_default = no_provider_set.contains(key.as_str()) || provider_is_unconfigured;

        let Some(default) = &secret_config.default else {
            continue;
        };

        let refs = default_references(profile, key, default);
        if hard_default && refs.iter().any(|reference| reference == key) {
            return Err(FnoxError::Config(format!(
                "Secret '{}' has an interpolation cycle in default value",
                key
            )));
        }

        let mut deps = Vec::new();
        for reference in refs {
            if secret_keys.contains(reference.as_str()) {
                deps.push(reference);
            } else if hard_default {
                return Err(default_reference_error(key, &reference));
            }
        }

        if !deps.is_empty() {
            default_deps.insert(key.clone(), deps.clone());
            if hard_default {
                hard_default_deps.insert(key.clone(), deps);
            }
        }
    }

    // Build dependency graph and compute resolution levels using Kahn's algorithm.
    let mut deps_for_secret: HashMap<String, Vec<String>> = HashMap::new();
    let mut provider_env_dependencies = HashSet::new();
    for (key, (provider_name, _)) in &secret_provider {
        let deps = providers
            .get(provider_name)
            .map(|pc| pc.env_dependencies())
            .unwrap_or(&[]);
        provider_env_dependencies.extend(deps.iter().copied());
        deps_for_secret.insert(
            key.clone(),
            deps.iter().map(|dep| dep.to_string()).collect(),
        );
    }
    for (key, refs) in &default_deps {
        match deps_for_secret.entry(key.clone()) {
            Entry::Occupied(mut entry) => {
                let deps = entry.get_mut();
                for reference in refs {
                    if !deps.iter().any(|dep| dep == reference) {
                        deps.push(reference.clone());
                    }
                }
            }
            Entry::Vacant(entry) => {
                entry.insert(refs.clone());
            }
        }
    }

    let (levels, cycle) = compute_resolution_levels(&all_keys, &deps_for_secret, &no_provider_set);

    // Resolve each level in order
    let mut temp_results: HashMap<String, Option<String>> =
        pre_resolved.clone().into_iter().collect();
    for (key, value) in pre_resolved {
        if provider_env_dependencies.contains(key.as_str())
            && let Some(value) = value
        {
            env::set_var(key, value);
        }
    }

    // What each secret can't be read without, so an approval prompt raised
    // while reading a dependency names the secrets it is for. A default that
    // only backs up a provider doesn't count.
    let needs: Vec<(&str, Vec<String>)> = all_keys
        .iter()
        .map(|key| {
            let mut needed = hard_default_deps.get(key).cloned().unwrap_or_default();
            if let Some((provider_name, _)) = secret_provider.get(key)
                && let Some(provider) = providers.get(provider_name)
            {
                needed.extend(provider.env_dependencies().iter().map(|d| d.to_string()));
            }
            (key.as_str(), needed)
        })
        .collect();

    let resolve_in_order = async {
        // Secrets a lenient resolution left unset though they are required.
        // Nothing is built from them: an empty value would replace a working
        // one in the environment, and could be cached as if it were whole.
        let mut unreadable: HashSet<String> = HashSet::new();

        for ready in &levels {
            let (blocked, ready): (Vec<String>, Vec<String>) =
                ready.iter().cloned().partition(|key| {
                    hard_default_deps
                        .get(key)
                        .is_some_and(|refs| refs.iter().any(|dep| unreadable.contains(dep)))
                });
            for key in &blocked {
                note_default_use(profile, key, &secrets[key]);
            }
            let level_results = resolve_level(
                config,
                profile,
                secrets,
                &secret_provider,
                &no_provider,
                &ready,
                &temp_results,
            )
            .await?;

            note_read_with_fallback(&providers, &secret_provider, &level_results);
            if collecting_leniently() {
                for (key, value) in &level_results {
                    let is_required = || {
                        secrets.get(key).is_some_and(|secret| {
                            matches!(
                                resolve_if_missing_behavior(secret, config),
                                IfMissing::Error
                            )
                        })
                    };
                    // Optional or not, one whose fallback was passed over, or
                    // whose provider could not be set up, is unreadable too: a
                    // secret built from it must not see it as empty
                    let lost_its_fallback = || {
                        default_deps
                            .get(key)
                            .is_some_and(|refs| refs.iter().any(|dep| unreadable.contains(dep)))
                    };
                    if value.is_none()
                        && (is_required() || lost_its_fallback() || failed_fatally(key))
                    {
                        unreadable.insert(key.clone());
                    }
                }
            }
            unreadable.extend(blocked);

            // Set resolved env vars so next level's providers can see them
            for (key, value) in &level_results {
                if let Some(val) = value {
                    env::set_var(key, val);
                }
            }

            // An unreadable secret is left out, not recorded as empty, so that
            // a `default` referring to it is passed over too
            temp_results.extend(
                level_results
                    .into_iter()
                    .filter(|(key, _)| !unreadable.contains(key)),
            );
        }

        // Handle any remaining secrets (cycles) - resolve best-effort
        if !cycle.is_empty() {
            let cycle_keys: HashSet<&str> = cycle.iter().map(|key| key.as_str()).collect();
            let has_default_cycle = cycle.iter().any(|key| {
                hard_default_deps.get(key).is_some_and(|refs| {
                    refs.iter()
                        .any(|reference| cycle_keys.contains(reference.as_str()))
                })
            });
            if has_default_cycle {
                let mut sorted_cycle = cycle.clone();
                sorted_cycle.sort();
                return Err(FnoxError::Config(format!(
                    "Interpolation dependency cycle among secrets: {}",
                    sorted_cycle.join(", ")
                )));
            }

            tracing::warn!(
                "Detected dependency cycle among secrets: {}. Resolving best-effort.",
                cycle.join(", ")
            );
            let level_results = resolve_level(
                config,
                profile,
                secrets,
                &secret_provider,
                &no_provider,
                &cycle,
                &temp_results,
            )
            .await?;
            note_read_with_fallback(&providers, &secret_provider, &level_results);
            temp_results.extend(level_results);
        }
        temp_results.extend(unreadable.into_iter().map(|key| (key, None)));

        Ok::<_, FnoxError>(())
    };
    crate::providers::unlocking::for_dependents(&needs, resolve_in_order).await?;

    // Build final results in the original order from the input secrets IndexMap
    let mut results = IndexMap::new();
    for (key, _secret_config) in secrets {
        if let Some(value) = temp_results.remove(key) {
            results.insert(key.clone(), value);
        }
    }

    Ok(results)
}

/// Build a dependency graph and compute resolution levels using Kahn's algorithm.
///
/// Returns `(levels, cycle)` where `levels` is a vec of vecs (each inner vec is a set of
/// secrets that can be resolved in parallel), and `cycle` contains any secrets involved
/// in dependency cycles that couldn't be ordered.
///
/// A secret S depends on secret D if S's provider declares an env var dependency
/// (via `env_dependencies()`) that matches D's key name.
fn compute_resolution_levels(
    all_keys: &[String],
    deps_for_secret: &HashMap<String, Vec<String>>,
    no_provider: &HashSet<&str>,
) -> (Vec<Vec<String>>, Vec<String>) {
    let secret_keys: HashSet<&str> = all_keys.iter().map(|k| k.as_str()).collect();
    let mut in_degree: HashMap<String, usize> = HashMap::new();
    let mut dependents: HashMap<String, Vec<String>> = HashMap::new();

    for (key, deps) in deps_for_secret {
        let mut degree = 0usize;
        for dep_env in deps {
            if secret_keys.contains(dep_env.as_str()) && dep_env != key {
                degree += 1;
                dependents
                    .entry(dep_env.clone())
                    .or_default()
                    .push(key.clone());
            }
        }
        in_degree.insert(key.clone(), degree);
    }

    // No-provider secrets without dependency entries start at in_degree 0.
    for key in all_keys {
        if no_provider.contains(key.as_str()) {
            in_degree.entry(key.clone()).or_insert(0);
        }
    }

    let mut remaining: std::collections::HashSet<String> = in_degree.keys().cloned().collect();
    let mut levels = Vec::new();

    loop {
        let ready: Vec<String> = remaining
            .iter()
            .filter(|k| in_degree.get(*k).copied().unwrap_or(0) == 0)
            .cloned()
            .collect();

        if ready.is_empty() {
            break;
        }

        for k in &ready {
            remaining.remove(k);
        }

        // Decrement in-degrees for dependents of this level
        for key in &ready {
            if let Some(deps) = dependents.get(key) {
                for dep in deps {
                    if let Some(d) = in_degree.get_mut(dep) {
                        *d = d.saturating_sub(1);
                    }
                }
            }
        }

        levels.push(ready);
    }

    let cycle: Vec<String> = remaining.into_iter().collect();
    (levels, cycle)
}

/// Resolve a single level of secrets (all can be resolved in parallel).
async fn resolve_level(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    secret_provider: &HashMap<String, (String, String)>,
    no_provider: &[String],
    ready: &[String],
    resolved_so_far: &HashMap<String, Option<String>>,
) -> Result<HashMap<String, Option<String>>> {
    use futures::stream::{self, StreamExt};

    // Split ready keys into provider-backed and no-provider
    let mut by_provider: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut level_no_provider = Vec::new();

    for key in ready {
        if let Some((provider_name, provider_value)) = secret_provider.get(key) {
            by_provider
                .entry(provider_name.clone())
                .or_default()
                .push((key.clone(), provider_value.clone()));
        } else if no_provider.contains(key) {
            level_no_provider.push(key.clone());
        }
    }

    let mut temp_results = HashMap::new();

    // Resolve provider-backed secrets in parallel by provider
    let provider_results: Vec<_> = stream::iter(by_provider)
        .map(|(provider_name, provider_secrets)| async move {
            resolve_provider_batch(
                config,
                profile,
                secrets,
                &provider_name,
                provider_secrets,
                resolved_so_far,
            )
            .await
        })
        .buffer_unordered(10)
        .collect()
        .await;

    for provider_result in provider_results {
        temp_results.extend(provider_result?);
    }

    // Resolve no-provider secrets in parallel
    let no_provider_results: Vec<Result<_>> = stream::iter(level_no_provider)
        .map(|key| async move {
            let secret_config = &secrets[&key];
            let value =
                resolve_no_provider_secret(config, profile, &key, secret_config, resolved_so_far)
                    .await?;
            Ok((key, value))
        })
        .buffer_unordered(10)
        .collect()
        .await;

    for result in no_provider_results {
        let (key, value) = result?;
        temp_results.insert(key, value);
    }

    Ok(temp_results)
}

async fn resolve_no_provider_secret(
    config: &Config,
    profile: &[String],
    key: &str,
    secret_config: &SecretConfig,
    resolved_so_far: &HashMap<String, Option<String>>,
) -> Result<Option<String>> {
    if let Some(value) = resolve_default_value(profile, key, secret_config, resolved_so_far)? {
        return Ok(Some(value));
    }

    resolve_secret_raw(config, profile, key, secret_config).await
}

/// Resolve all secrets for a single provider using batch operations
async fn resolve_provider_batch(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    provider_name: &str,
    provider_secrets: Vec<(String, String)>,
    resolved_so_far: &HashMap<String, Option<String>>,
) -> Result<HashMap<String, Option<String>>> {
    let mut results = HashMap::new();

    tracing::debug!(
        "Resolving {} secrets from provider '{}' using batch",
        provider_secrets.len(),
        provider_name
    );

    if provider_name == crate::forward::PROVIDER {
        resolve_forwarded_batch(
            config,
            profile,
            secrets,
            &provider_secrets,
            resolved_so_far,
            &mut results,
        )
        .await?;
        return Ok(results);
    }

    // Get the provider config
    let providers = config.get_providers(profile)?;
    let provider_config = match providers.get(provider_name) {
        Some(config) => config,
        None => {
            // Find similar provider names for suggestion
            let available_providers: Vec<_> = providers.keys().map(|s| s.as_str()).collect();
            let similar = find_similar(provider_name, available_providers);
            let suggestion = format_suggestions(&similar);

            // Provider not configured, handle errors for all secrets
            let fallback_keys: Vec<String> = provider_secrets
                .iter()
                .map(|(key, _)| key.clone())
                .collect();
            let fallback_resolved = resolve_default_fallbacks(
                profile,
                &fallback_keys,
                secrets,
                resolved_so_far,
                &mut results,
            )?;
            for (key, _) in &provider_secrets {
                if fallback_resolved.contains(key) {
                    let secret_config = &secrets[key];
                    log_provider_default_fallback(
                        key,
                        &FnoxError::ProviderNotConfigured {
                            provider: provider_name.to_string(),
                            profile: profile.join(","),
                            config_path: None,
                            suggestion: suggestion.clone(),
                        },
                        resolve_if_missing_behavior(secret_config, config),
                    );
                    continue;
                }

                let secret_config = &secrets[key];
                let if_missing = resolve_if_missing_behavior(secret_config, config);
                let error = FnoxError::ProviderNotConfigured {
                    provider: provider_name.to_string(),
                    profile: profile.join(","),
                    config_path: config.provider_sources.get(provider_name).cloned(),
                    suggestion: suggestion.clone(),
                };
                explain_local_failure(config, key, secret_config, &error);
                if let Some(error) = handle_provider_error(key, error, if_missing, true) {
                    // Fail fast if if_missing is error
                    return Err(error);
                }
                results.insert(key.clone(), None);
            }
            return Ok(results);
        }
    };

    // Skip providers left out of this build, and interactive providers in
    // non-interactive mode (e.g. TUI), before resolving their settings.
    // Handle per-secret if_missing policy (like ProviderNotConfigured above)
    // so other providers at the same resolution level are not affected.
    let unusable = || crate::providers::unusable_provider_error(provider_name, provider_config);
    if unusable().is_some() {
        let fallback_keys: Vec<String> = provider_secrets
            .iter()
            .map(|(key, _)| key.clone())
            .collect();
        let fallback_resolved = resolve_default_fallbacks(
            profile,
            &fallback_keys,
            secrets,
            resolved_so_far,
            &mut results,
        )?;
        for (key, _) in &provider_secrets {
            if fallback_resolved.contains(key) {
                let secret_config = &secrets[key];
                log_provider_default_fallback(
                    key,
                    &unusable().expect("checked above"),
                    resolve_if_missing_behavior(secret_config, config),
                );
                continue;
            }

            let secret_config = &secrets[key];
            let if_missing = resolve_if_missing_behavior(secret_config, config);
            let error = unusable().expect("checked above");
            explain_local_failure(config, key, secret_config, &error);
            if let Some(error) = handle_provider_error(key, error, if_missing, true) {
                return Err(error);
            }
            results.insert(key.clone(), None);
        }
        return Ok(results);
    }

    let ctx = ProviderBatchContext {
        config,
        profile,
        secrets,
        provider_name,
        provider_config,
        resolved_so_far,
    };

    // Try to get secrets with auth retry on failure
    try_batch_with_auth_retry(&ctx, &provider_secrets, &mut results).await
}

/// Read a level's forwarded secrets in one request.
async fn resolve_forwarded_batch(
    config: &Config,
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    provider_secrets: &[(String, String)],
    resolved_so_far: &HashMap<String, Option<String>>,
    results: &mut HashMap<String, Option<String>>,
) -> Result<()> {
    let names: Vec<String> = provider_secrets
        .iter()
        .map(|(key, _)| key.clone())
        .collect();
    let mut failed = HashMap::new();
    for (key, answer) in crate::forward::read(&names).await {
        match answer {
            // The forwarding host has already post-processed the value
            Ok(value) => {
                results.insert(key, Some(value));
            }
            Err(error) => {
                failed.insert(key, Err(error));
            }
        }
    }
    process_batch_results(profile, secrets, config, failed, resolved_so_far, results)
}

struct ProviderBatchContext<'a> {
    config: &'a Config,
    profile: &'a [String],
    secrets: &'a IndexMap<String, SecretConfig>,
    provider_name: &'a str,
    provider_config: &'a ProviderConfig,
    resolved_so_far: &'a HashMap<String, Option<String>>,
}

/// Attempts to resolve secrets in batch with optional auth retry.
/// If the initial attempt fails and we're in a TTY with auth prompting enabled,
/// prompts the user to run the auth command and retries once.
async fn try_batch_with_auth_retry(
    ctx: &ProviderBatchContext<'_>,
    provider_secrets: &[(String, String)],
    results: &mut HashMap<String, Option<String>>,
) -> Result<HashMap<String, Option<String>>> {
    // Initial batch secret retrieval attempt before any authentication retry logic
    let mut auth_command = None;
    match try_get_secrets_batch(ctx, provider_secrets, &mut auth_command).await {
        Ok(batch_results) => {
            let auth_error = extract_auth_error_from_batch(&batch_results);
            if let Some(ref auth_err) = auth_error
                && prompt_and_run_auth(
                    ctx.config,
                    ctx.provider_config,
                    ctx.provider_name,
                    auth_command.as_deref(),
                    auth_err,
                )?
            {
                // Auth prompt successful, retry the batch operation.
                return match try_get_secrets_batch(ctx, provider_secrets, &mut auth_command).await {
                    Ok(retry_results) => {
                        process_batch_results(
                            ctx.profile,
                            ctx.secrets,
                            ctx.config,
                            retry_results,
                            ctx.resolved_so_far,
                            results,
                        )?;
                        Ok(std::mem::take(results))
                    }
                    Err(retry_error) => handle_batch_error(
                        ctx.profile,
                        ctx.secrets,
                        ctx.config,
                        provider_secrets,
                        &retry_error,
                        ctx.resolved_so_far,
                        results,
                    ),
                };
            }
            // No auth error, or user declined auth prompt. Process original results.
            process_batch_results(
                ctx.profile,
                ctx.secrets,
                ctx.config,
                batch_results,
                ctx.resolved_so_far,
                results,
            )?;
            Ok(std::mem::take(results))
        }
        Err(error) => {
            // Try auth prompt and retry
            if prompt_and_run_auth(
                ctx.config,
                ctx.provider_config,
                ctx.provider_name,
                auth_command.as_deref(),
                &error,
            )? {
                // Auth command ran successfully, retry
                match try_get_secrets_batch(ctx, provider_secrets, &mut auth_command).await {
                    Ok(batch_results) => {
                        process_batch_results(
                            ctx.profile,
                            ctx.secrets,
                            ctx.config,
                            batch_results,
                            ctx.resolved_so_far,
                            results,
                        )?;
                        Ok(std::mem::take(results))
                    }
                    Err(retry_error) => handle_batch_error(
                        ctx.profile,
                        ctx.secrets,
                        ctx.config,
                        provider_secrets,
                        &retry_error,
                        ctx.resolved_so_far,
                        results,
                    ),
                }
            } else {
                // No auth prompt or user declined - apply if_missing handling per secret
                handle_batch_error(
                    ctx.profile,
                    ctx.secrets,
                    ctx.config,
                    provider_secrets,
                    &error,
                    ctx.resolved_so_far,
                    results,
                )
            }
        }
    }
}

/// Handle a batch error by applying if_missing logic to each secret
fn handle_batch_error(
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    config: &Config,
    provider_secrets: &[(String, String)],
    error: &FnoxError,
    resolved_so_far: &HashMap<String, Option<String>>,
    results: &mut HashMap<String, Option<String>>,
) -> Result<HashMap<String, Option<String>>> {
    let fallback_keys: Vec<String> = provider_secrets
        .iter()
        .map(|(key, _)| key.clone())
        .collect();
    let fallback_resolved =
        resolve_default_fallbacks(profile, &fallback_keys, secrets, resolved_so_far, results)?;
    for (key, _) in provider_secrets {
        if fallback_resolved.contains(key) {
            let secret_config = &secrets[key];
            log_provider_default_fallback(
                key,
                error,
                resolve_if_missing_behavior(secret_config, config),
            );
            continue;
        }

        let secret_config = &secrets[key];
        let if_missing = resolve_if_missing_behavior(secret_config, config);
        let provider_error = error
            .clone_not_in_build()
            .or_else(|| error.clone_provider_config_failure())
            .or_else(|| match error {
                FnoxError::TimedOut { what, timeout } => Some(FnoxError::TimedOut {
                    what: what.clone(),
                    timeout: timeout.clone(),
                }),
                _ => None,
            })
            .unwrap_or_else(|| FnoxError::Provider(error.to_string()));
        explain_local_failure(config, key, secret_config, &provider_error);
        if let Some(err) = handle_provider_error(key, provider_error, if_missing, true) {
            // Fail fast if if_missing is error
            return Err(err);
        }
        results.insert(key.clone(), None);
    }
    Ok(std::mem::take(results))
}

/// Extract the first auth error from batch results, if any.
/// Returns an owned clone so we can use it without borrowing `batch_results`.
fn extract_auth_error_from_batch(
    batch_results: &HashMap<String, Result<String>>,
) -> Option<FnoxError> {
    batch_results.values().find_map(|result| match result {
        Err(FnoxError::ProviderAuthFailed {
            provider,
            details,
            hint,
            url,
        }) => Some(FnoxError::ProviderAuthFailed {
            provider: provider.clone(),
            details: details.clone(),
            hint: hint.clone(),
            url: url.clone(),
        }),
        _ => None,
    })
}

/// Helper to get multiple secrets in batch from a provider without auth retry logic.
/// Creates the provider instance and calls `get_secrets_batch` on it. Stores the
/// instance's auth command in `auth_command` for the auth prompt.
async fn try_get_secrets_batch(
    ctx: &ProviderBatchContext<'_>,
    provider_secrets: &[(String, String)],
    auth_command: &mut Option<String>,
) -> Result<HashMap<String, Result<String>>> {
    let names: Vec<_> = provider_secrets
        .iter()
        .map(|(key, _)| key.clone())
        .collect();
    let read = async {
        let provider = get_provider_resolved(
            ctx.config,
            ctx.profile,
            ctx.provider_name,
            ctx.provider_config,
        )
        .await?;
        *auth_command = provider.auth_command();
        Ok(provider.get_secrets_batch(provider_secrets).await)
    };
    crate::providers::unlocking::for_secrets(
        names,
        crate::read_timeout::bounded(|| format!("provider '{}'", ctx.provider_name), read),
    )
    .await
}

/// Process batch results and populate the results map
fn process_batch_results(
    profile: &[String],
    secrets: &IndexMap<String, SecretConfig>,
    config: &Config,
    batch_results: HashMap<String, Result<String>>,
    resolved_so_far: &HashMap<String, Option<String>>,
    results: &mut HashMap<String, Option<String>>,
) -> Result<()> {
    let mut failed = Vec::new();

    for (key, result) in batch_results {
        let secret_config = &secrets[&key];
        match result {
            Ok(value) => {
                // Apply post-processing (e.g., JSON path extraction)
                match apply_post_processing(value, secret_config) {
                    Ok(processed) => {
                        results.insert(key, Some(processed));
                    }
                    Err(e) => {
                        // Post-processing errors (invalid JSON, missing key) are config/data errors,
                        // not "missing secret" — always fail hard regardless of if_missing.
                        return Err(e);
                    }
                }
            }
            Err(e) => {
                failed.push((key, e));
            }
        }
    }

    let fallback_keys: Vec<String> = failed.iter().map(|(key, _)| key.clone()).collect();
    let fallback_resolved =
        resolve_default_fallbacks(profile, &fallback_keys, secrets, resolved_so_far, results)?;

    for (key, e) in failed {
        if fallback_resolved.contains(&key) {
            let secret_config = &secrets[&key];
            log_provider_default_fallback(
                &key,
                &e,
                resolve_if_missing_behavior(secret_config, config),
            );
            continue;
        }

        let secret_config = &secrets[&key];
        explain_local_failure(config, &key, secret_config, &e);
        let if_missing = resolve_if_missing_behavior(secret_config, config);
        if let Some(error) = handle_provider_error(&key, e, if_missing, true) {
            // Fail fast if if_missing is error
            return Err(error);
        }
        results.insert(key, None);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ProfileConfig;

    #[test]
    fn warning_keeps_not_in_build_help() {
        let detail = warning_detail(&FnoxError::not_in_build("Provider", "aws-sm", "aws"));
        assert!(detail.contains("'aws-sm'"), "{detail}");
        assert!(detail.contains("`aws` Cargo feature"), "{detail}");
        assert_eq!(
            warning_detail(&FnoxError::Provider("boom".into())),
            "Provider error: boom"
        );
    }

    /// Helper to call compute_resolution_levels and sort each level for deterministic assertions.
    fn compute_sorted(
        all_keys: &[&str],
        env_deps: &[(&str, &[&str])],
        no_provider: &[&str],
    ) -> (Vec<Vec<String>>, Vec<String>) {
        let all: Vec<String> = all_keys.iter().map(|s| s.to_string()).collect();
        let deps: HashMap<String, Vec<String>> = env_deps
            .iter()
            .map(|(k, v)| (k.to_string(), v.iter().map(|dep| dep.to_string()).collect()))
            .collect();
        let np: HashSet<&str> = no_provider.iter().copied().collect();
        let (mut levels, mut cycle) = compute_resolution_levels(&all, &deps, &np);
        for level in &mut levels {
            level.sort();
        }
        cycle.sort();
        (levels, cycle)
    }

    fn default_secret(value: &str) -> SecretConfig {
        let mut secret = SecretConfig::new();
        secret.default = Some(value.to_string());
        secret
    }

    fn profile(name: &str) -> Vec<String> {
        vec![name.to_string()]
    }

    fn plain_provider_secret(value: &str) -> SecretConfig {
        let mut secret = SecretConfig::new();
        secret.set_provider(Some("plain".to_string()));
        secret.set_value(Some(value.to_string()));
        secret
    }

    fn provider_secret_not_found(secret: &str) -> FnoxError {
        FnoxError::ProviderSecretNotFound {
            provider: "plain".to_string(),
            secret: secret.to_string(),
            hint: String::new(),
            url: "https://fnox.jdx.dev/providers".to_string(),
        }
    }

    #[test]
    fn test_no_dependencies() {
        // All secrets independent — resolved in a single level.
        let (levels, cycle) =
            compute_sorted(&["A", "B", "C"], &[("A", &[]), ("B", &[]), ("C", &[])], &[]);
        assert!(cycle.is_empty());
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0], vec!["A", "B", "C"]);
    }

    #[test]
    fn test_linear_dependency_chain() {
        // A has no deps, B depends on A, C depends on B.
        let (levels, cycle) = compute_sorted(
            &["A", "B", "C"],
            &[("A", &[]), ("B", &["A"]), ("C", &["B"])],
            &[],
        );
        assert!(cycle.is_empty());
        assert_eq!(levels.len(), 3);
        assert_eq!(levels[0], vec!["A"]);
        assert_eq!(levels[1], vec!["B"]);
        assert_eq!(levels[2], vec!["C"]);
    }

    #[test]
    fn test_diamond_dependency() {
        // A has no deps, B and C both depend on A, D depends on B and C.
        let (levels, cycle) = compute_sorted(
            &["A", "B", "C", "D"],
            &[("A", &[]), ("B", &["A"]), ("C", &["A"]), ("D", &["B", "C"])],
            &[],
        );
        assert!(cycle.is_empty());
        assert_eq!(levels.len(), 3);
        assert_eq!(levels[0], vec!["A"]);
        assert_eq!(levels[1], vec!["B", "C"]);
        assert_eq!(levels[2], vec!["D"]);
    }

    #[test]
    fn test_cycle_detection() {
        // A depends on B, B depends on A — cycle.
        let (levels, cycle) = compute_sorted(&["A", "B"], &[("A", &["B"]), ("B", &["A"])], &[]);
        assert!(levels.is_empty());
        assert_eq!(cycle, vec!["A", "B"]);
    }

    #[test]
    fn test_partial_cycle() {
        // A has no deps, B depends on C, C depends on B — B/C cycle, A resolves fine.
        let (levels, cycle) = compute_sorted(
            &["A", "B", "C"],
            &[("A", &[]), ("B", &["C"]), ("C", &["B"])],
            &[],
        );
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0], vec!["A"]);
        assert_eq!(cycle, vec!["B", "C"]);
    }

    #[test]
    fn test_no_provider_secrets_at_level_zero() {
        // NO_PROV has no provider (env-only), OP_SECRET depends on it via env.
        let (levels, cycle) = compute_sorted(
            &["NO_PROV", "OP_SECRET"],
            &[("OP_SECRET", &["NO_PROV"])],
            &["NO_PROV"],
        );
        assert!(cycle.is_empty());
        assert_eq!(levels.len(), 2);
        assert_eq!(levels[0], vec!["NO_PROV"]);
        assert_eq!(levels[1], vec!["OP_SECRET"]);
    }

    #[test]
    fn test_dep_on_nonexistent_key_ignored() {
        // B declares a dependency on "MISSING" which isn't a secret key — ignored.
        let (levels, cycle) = compute_sorted(&["A", "B"], &[("A", &[]), ("B", &["MISSING"])], &[]);
        assert!(cycle.is_empty());
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0], vec!["A", "B"]);
    }

    #[test]
    fn test_self_dependency_ignored() {
        // A declares itself as a dependency — should be ignored (not a cycle).
        let (levels, cycle) = compute_sorted(&["A"], &[("A", &["A"])], &[]);
        assert!(cycle.is_empty());
        assert_eq!(levels.len(), 1);
        assert_eq!(levels[0], vec!["A"]);
    }

    #[test]
    fn test_real_world_scenario() {
        // OP_SERVICE_ACCOUNT_TOKEN is age-encrypted (no env deps).
        // TUNNEL_TOKEN uses 1Password provider which depends on OP_SERVICE_ACCOUNT_TOKEN.
        // DB_PASSWORD also uses 1Password.
        // PLAIN_VAR has no provider.
        let (levels, cycle) = compute_sorted(
            &[
                "OP_SERVICE_ACCOUNT_TOKEN",
                "TUNNEL_TOKEN",
                "DB_PASSWORD",
                "PLAIN_VAR",
            ],
            &[
                ("OP_SERVICE_ACCOUNT_TOKEN", &[]), // age provider
                (
                    "TUNNEL_TOKEN",
                    &["OP_SERVICE_ACCOUNT_TOKEN", "FNOX_OP_SERVICE_ACCOUNT_TOKEN"],
                ), // 1password
                (
                    "DB_PASSWORD",
                    &["OP_SERVICE_ACCOUNT_TOKEN", "FNOX_OP_SERVICE_ACCOUNT_TOKEN"],
                ), // 1password
            ],
            &["PLAIN_VAR"],
        );
        assert!(cycle.is_empty());
        assert_eq!(levels.len(), 2);
        // Level 0: age secret + no-provider secret
        assert_eq!(levels[0], vec!["OP_SERVICE_ACCOUNT_TOKEN", "PLAIN_VAR"]);
        // Level 1: 1Password secrets that depend on the token
        assert_eq!(levels[1], vec!["DB_PASSWORD", "TUNNEL_TOKEN"]);
    }

    #[tokio::test]
    async fn test_interpolated_default_resolves_independent_of_order() {
        let config = Config::new();
        let mut secrets = IndexMap::new();
        secrets.insert(
            "DATABASE_URL".to_string(),
            default_secret("postgres://${POSTGRES_USER}:${POSTGRES_PASSWORD}@${POSTGRES_HOST}:${POSTGRES_PORT}/${POSTGRES_DB}"),
        );
        secrets.insert("POSTGRES_PASSWORD".to_string(), default_secret("secret"));
        secrets.insert("POSTGRES_USER".to_string(), default_secret("app"));
        secrets.insert("POSTGRES_DB".to_string(), default_secret("fnox"));
        secrets.insert("POSTGRES_HOST".to_string(), default_secret("localhost"));
        secrets.insert("POSTGRES_PORT".to_string(), default_secret("5432"));

        let resolved = resolve_secrets_batch(&config, &profile("default"), &secrets)
            .await
            .unwrap();

        assert_eq!(
            resolved
                .get("DATABASE_URL")
                .and_then(|value| value.as_ref()),
            Some(&"postgres://app:secret@localhost:5432/fnox".to_string())
        );
    }

    #[tokio::test]
    async fn test_interpolated_default_uses_profile_overrides() {
        let mut config = Config::new();
        config.secrets.insert(
            "DATABASE_URL".to_string(),
            default_secret("postgres://${POSTGRES_USER}:${POSTGRES_PASSWORD}@db/fnox"),
        );
        config
            .secrets
            .insert("POSTGRES_USER".to_string(), default_secret("base"));
        config.secrets.insert(
            "POSTGRES_PASSWORD".to_string(),
            default_secret("base-password"),
        );

        let mut dev = ProfileConfig::new();
        dev.secrets
            .insert("POSTGRES_USER".to_string(), default_secret("dev"));
        dev.secrets.insert(
            "POSTGRES_PASSWORD".to_string(),
            default_secret("dev-password"),
        );
        let mut secrets = config.secrets.clone();
        secrets.extend(dev.secrets.clone());
        config.profiles.insert("dev".to_string(), dev);

        let resolved = resolve_secrets_batch(&config, &profile("dev"), &secrets)
            .await
            .unwrap();

        assert_eq!(
            resolved
                .get("DATABASE_URL")
                .and_then(|value| value.as_ref()),
            Some(&"postgres://dev:dev-password@db/fnox".to_string())
        );
    }

    #[tokio::test]
    async fn test_interpolated_default_errors_for_missing_reference() {
        let config = Config::new();
        let mut secrets = IndexMap::new();
        secrets.insert(
            "DATABASE_URL".to_string(),
            default_secret("postgres://${POSTGRES_USER}@localhost/fnox"),
        );

        let err = resolve_secrets_batch(&config, &profile("default"), &secrets)
            .await
            .unwrap_err();
        let msg = format!("{err}");

        assert!(
            msg.contains("undefined secret 'POSTGRES_USER'"),
            "unexpected error: {msg}"
        );
    }

    #[tokio::test]
    async fn test_interpolated_default_errors_for_cycle() {
        let config = Config::new();
        let mut secrets = IndexMap::new();
        secrets.insert("A".to_string(), default_secret("${B}"));
        secrets.insert("B".to_string(), default_secret("${A}"));

        let err = resolve_secrets_batch(&config, &profile("default"), &secrets)
            .await
            .unwrap_err();
        let msg = format!("{err}");

        assert!(
            msg.contains("Interpolation dependency cycle"),
            "unexpected error: {msg}"
        );
    }

    #[tokio::test]
    async fn test_interpolated_default_can_use_provider_backed_reference() {
        let mut config = Config::new();
        config.providers.insert(
            "plain".to_string(),
            ProviderConfig::Plain {
                file: crate::providers::OptionStringOrSecretRef::none(),
                format: crate::providers::OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            },
        );

        let mut secrets = IndexMap::new();
        secrets.insert("POSTGRES_USER".to_string(), plain_provider_secret("app"));
        secrets.insert(
            "DATABASE_URL".to_string(),
            default_secret("postgres://${POSTGRES_USER}@localhost/fnox"),
        );

        let resolved = resolve_secrets_batch(&config, &profile("default"), &secrets)
            .await
            .unwrap();

        assert_eq!(
            resolved
                .get("DATABASE_URL")
                .and_then(|value| value.as_ref()),
            Some(&"postgres://app@localhost/fnox".to_string())
        );
    }

    #[tokio::test]
    async fn test_interpolated_default_can_use_pre_resolved_reference() {
        let config = Config::new();
        let secrets = IndexMap::from([(
            "DATABASE_URL".to_string(),
            default_secret("postgres://${POSTGRES_USER}@localhost/fnox"),
        )]);
        let pre_resolved =
            IndexMap::from([("POSTGRES_USER".to_string(), Some("cached-user".to_string()))]);

        let resolved = resolve_secrets_batch_with_pre_resolved(
            &config,
            &profile("default"),
            &secrets,
            &pre_resolved,
        )
        .await
        .unwrap();

        assert_eq!(
            resolved
                .get("DATABASE_URL")
                .and_then(|value| value.as_ref()),
            Some(&"postgres://cached-user@localhost/fnox".to_string())
        );
    }

    #[test]
    fn only_age_secrets_can_share_a_decrypt() {
        let config: Config = toml_edit::de::from_str(
            r#"
            default_provider = "age"
            [providers.age]
            type = "age"
            recipients = []
            [providers.plain]
            type = "plain"
            [secrets]
            NAMED = { provider = "age", value = "ciphertext" }
            DEFAULTED = { value = "ciphertext" }
            EXPORTED = { provider = "plain", value = "ciphertext" }
            "#,
        )
        .unwrap();
        let profile = profile("default");
        let secrets = config.get_secrets(&profile).unwrap();

        let values = age_values(&config, &profile, &secrets).unwrap();

        let names: Vec<_> = values.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["NAMED", "DEFAULTED"]);
    }

    #[tokio::test]
    async fn test_provider_value_wins_over_interpolated_default() {
        let mut config = Config::new();
        config.providers.insert(
            "plain".to_string(),
            ProviderConfig::Plain {
                file: crate::providers::OptionStringOrSecretRef::none(),
                format: crate::providers::OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            },
        );

        let mut secret = plain_provider_secret("provider-value");
        secret.default = Some("${MISSING_REF}".to_string());

        let mut secrets = IndexMap::new();
        secrets.insert("API_KEY".to_string(), secret);

        let resolved = resolve_secrets_batch(&config, &profile("default"), &secrets)
            .await
            .unwrap();

        assert_eq!(
            resolved.get("API_KEY").and_then(|value| value.as_ref()),
            Some(&"provider-value".to_string())
        );
    }

    #[tokio::test]
    async fn test_resolve_secret_provider_value_wins_over_interpolated_default() {
        let mut config = Config::new();
        config.providers.insert(
            "plain".to_string(),
            ProviderConfig::Plain {
                file: crate::providers::OptionStringOrSecretRef::none(),
                format: crate::providers::OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            },
        );

        let mut secret = plain_provider_secret("provider-value");
        secret.default = Some("${MISSING_REF}".to_string());
        config.secrets.insert("API_KEY".to_string(), secret);

        let secret_config = config.secrets.get("API_KEY").unwrap();
        let resolved = resolve_secret(&config, &profile("default"), "API_KEY", secret_config)
            .await
            .unwrap();

        assert_eq!(resolved, Some("provider-value".to_string()));
    }

    #[test]
    fn test_batch_default_fallback_can_use_same_batch_success() {
        let config = Config::new();
        let mut secrets = IndexMap::new();
        secrets.insert("HOSTNAME".to_string(), SecretConfig::new());
        secrets.insert(
            "DATABASE_URL".to_string(),
            default_secret("postgres://${HOSTNAME}/fnox"),
        );

        let mut batch_results = HashMap::new();
        batch_results.insert("HOSTNAME".to_string(), Ok("localhost".to_string()));
        batch_results.insert(
            "DATABASE_URL".to_string(),
            Err(provider_secret_not_found("DATABASE_URL")),
        );

        let resolved_so_far = HashMap::new();
        let mut results = HashMap::new();
        process_batch_results(
            &profile("default"),
            &secrets,
            &config,
            batch_results,
            &resolved_so_far,
            &mut results,
        )
        .unwrap();

        assert_eq!(
            results.get("DATABASE_URL").and_then(|value| value.as_ref()),
            Some(&"postgres://localhost/fnox".to_string())
        );
    }

    #[test]
    fn test_batch_default_fallback_skips_unresolved_reference() {
        let config = Config::new();
        let mut secrets = IndexMap::new();
        let mut host = SecretConfig::new();
        host.if_missing = Some(IfMissing::Ignore);
        let mut database_url = default_secret("postgres://${DB_HOST}/fnox");
        database_url.if_missing = Some(IfMissing::Ignore);
        secrets.insert("DB_HOST".to_string(), host);
        secrets.insert("DATABASE_URL".to_string(), database_url);

        let mut batch_results = HashMap::new();
        batch_results.insert(
            "DB_HOST".to_string(),
            Err(provider_secret_not_found("DB_HOST")),
        );
        batch_results.insert(
            "DATABASE_URL".to_string(),
            Err(provider_secret_not_found("DATABASE_URL")),
        );

        let resolved_so_far = HashMap::new();
        let mut results = HashMap::new();
        process_batch_results(
            &profile("default"),
            &secrets,
            &config,
            batch_results,
            &resolved_so_far,
            &mut results,
        )
        .unwrap();

        assert_eq!(results.get("DB_HOST"), Some(&None));
        assert_eq!(results.get("DATABASE_URL"), Some(&None));
    }

    #[test]
    fn test_batch_default_fallback_reports_cycle() {
        let config = Config::new();
        let mut secrets = IndexMap::new();
        secrets.insert("A".to_string(), default_secret("${B}"));
        secrets.insert("B".to_string(), default_secret("${A}"));

        let mut batch_results = HashMap::new();
        batch_results.insert("A".to_string(), Err(provider_secret_not_found("A")));
        batch_results.insert("B".to_string(), Err(provider_secret_not_found("B")));

        let resolved_so_far = HashMap::new();
        let mut results = HashMap::new();
        let err = process_batch_results(
            &profile("default"),
            &secrets,
            &config,
            batch_results,
            &resolved_so_far,
            &mut results,
        )
        .unwrap_err();
        let msg = format!("{err}");

        assert!(
            msg.contains("Interpolation dependency cycle among fallback defaults"),
            "unexpected error: {msg}"
        );
    }

    #[tokio::test]
    async fn test_configured_provider_default_reference_orders_fallback_dependency() {
        let mut config = Config::new();
        config.providers.insert(
            "plain".to_string(),
            ProviderConfig::Plain {
                file: crate::providers::OptionStringOrSecretRef::none(),
                format: crate::providers::OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            },
        );

        let mut database_url = plain_provider_secret("provider-value");
        database_url.default = Some("postgres://${DB_HOST}/fnox".to_string());

        let mut secrets = IndexMap::new();
        secrets.insert("DATABASE_URL".to_string(), database_url);
        secrets.insert("DB_HOST".to_string(), default_secret("localhost"));

        let resolved = resolve_secrets_batch(&config, &profile("default"), &secrets)
            .await
            .unwrap();

        assert_eq!(
            resolved
                .get("DATABASE_URL")
                .and_then(|value| value.as_ref()),
            Some(&"provider-value".to_string())
        );
        assert_eq!(
            resolved.get("DB_HOST").and_then(|value| value.as_ref()),
            Some(&"localhost".to_string())
        );
    }

    #[tokio::test]
    async fn test_interpolated_default_errors_for_empty_reference() {
        let config = Config::new();
        let mut secrets = IndexMap::new();
        secrets.insert("DATABASE_URL".to_string(), default_secret("${}"));

        let err = resolve_secrets_batch(&config, &profile("default"), &secrets)
            .await
            .unwrap_err();
        let msg = format!("{err}");

        assert!(
            msg.contains("empty interpolation reference"),
            "unexpected error: {msg}"
        );
    }

    #[tokio::test]
    async fn test_interpolated_default_renders_missing_allowed_reference_as_empty() {
        let config = Config::new();
        let mut secrets = IndexMap::new();
        let mut user = SecretConfig::new();
        user.if_missing = Some(IfMissing::Ignore);
        secrets.insert("FNOX_TEST_MISSING_OPTIONAL_REF".to_string(), user);
        secrets.insert(
            "DATABASE_URL".to_string(),
            default_secret("postgres://${FNOX_TEST_MISSING_OPTIONAL_REF}@localhost/fnox"),
        );

        let resolved = resolve_secrets_batch(&config, &profile("default"), &secrets)
            .await
            .unwrap();

        assert_eq!(
            resolved
                .get("DATABASE_URL")
                .and_then(|value| value.as_ref()),
            Some(&"postgres://@localhost/fnox".to_string())
        );
    }

    #[tokio::test]
    async fn test_resolve_secret_renders_template_default_for_active_profile() {
        let mut config = Config::new();
        config.secrets.insert(
            "AWS_PROFILE".to_string(),
            default_secret("{{ fnox.profile }}"),
        );

        let secret_config = config.secrets.get("AWS_PROFILE").unwrap();
        let resolved = resolve_secret(&config, &profile("staging"), "AWS_PROFILE", secret_config)
            .await
            .unwrap();

        assert_eq!(resolved, Some("staging".to_string()));
    }

    #[tokio::test]
    async fn test_template_renders_before_secret_interpolation() {
        let mut config = Config::new();
        config.secrets.insert(
            "DB_URL".to_string(),
            default_secret("postgres://${DB_USER}@{{ fnox.profile }}.db/fnox"),
        );
        // Declare everything in the profile so the test does not depend on the
        // process-wide `no_defaults` setting other tests may change.
        let mut prod = crate::config::ProfileConfig::new();
        prod.secrets
            .insert("DB_URL".to_string(), config.secrets["DB_URL"].clone());
        prod.secrets
            .insert("DB_USER".to_string(), default_secret("app"));
        config.profiles.insert("prod".to_string(), prod);

        let secret_config = config.secrets.get("DB_URL").unwrap();
        let single = resolve_secret(&config, &profile("prod"), "DB_URL", secret_config)
            .await
            .unwrap();
        assert_eq!(single, Some("postgres://app@prod.db/fnox".to_string()));

        let prod_secrets = config.get_secrets(&profile("prod")).unwrap();
        let batch = resolve_secrets_batch(&config, &profile("prod"), &prod_secrets)
            .await
            .unwrap();
        assert_eq!(
            batch.get("DB_URL").and_then(|v| v.as_ref()),
            Some(&"postgres://app@prod.db/fnox".to_string())
        );
    }

    #[tokio::test]
    async fn test_unused_default_with_bad_template_does_not_block_provider_value() {
        let mut config = Config::new();
        config.providers.insert(
            "plain".to_string(),
            ProviderConfig::Plain {
                file: crate::providers::OptionStringOrSecretRef::none(),
                format: crate::providers::OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            },
        );
        let mut secret = plain_provider_secret("from-provider");
        secret.default = Some("{{ nope }}".to_string());
        config.secrets.insert("TOKEN".to_string(), secret);

        let secret_config = config.secrets.get("TOKEN").unwrap();
        let single = resolve_secret(&config, &profile("default"), "TOKEN", secret_config)
            .await
            .unwrap();
        assert_eq!(single, Some("from-provider".to_string()));

        let batch = resolve_secrets_batch(&config, &profile("default"), &config.secrets)
            .await
            .unwrap();
        assert_eq!(
            batch.get("TOKEN").and_then(|v| v.as_ref()),
            Some(&"from-provider".to_string())
        );
    }

    #[tokio::test]
    async fn test_bad_template_errors_when_the_default_is_used() {
        let mut config = Config::new();
        config
            .secrets
            .insert("BAD".to_string(), default_secret("{{ nope }}"));

        let secret_config = config.secrets.get("BAD").unwrap();
        let err = resolve_secret(&config, &profile("default"), "BAD", secret_config)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("default of secret 'BAD'"), "{err}");
    }

    #[tokio::test]
    async fn test_unselected_template_branch_does_not_require_its_references() {
        let mut config = Config::new();
        let template =
            r#"{% if fnox.profile == "prod" %}${PROD_HOST}{% else %}${DEV_HOST}{% endif %}"#;
        let mut staging = crate::config::ProfileConfig::new();
        staging
            .secrets
            .insert("HOST".to_string(), default_secret(template));
        staging
            .secrets
            .insert("DEV_HOST".to_string(), default_secret("dev.example.com"));
        config.profiles.insert("staging".to_string(), staging);

        let secrets = config.get_secrets(&profile("staging")).unwrap();
        let secret_config = secrets.get("HOST").unwrap();
        let single = resolve_secret(&config, &profile("staging"), "HOST", secret_config)
            .await
            .unwrap();
        assert_eq!(single, Some("dev.example.com".to_string()));

        let batch = resolve_secrets_batch(&config, &profile("staging"), &secrets)
            .await
            .unwrap();
        assert_eq!(
            batch.get("HOST").and_then(|v| v.as_ref()),
            Some(&"dev.example.com".to_string())
        );
    }

    #[tokio::test]
    async fn test_raw_block_survives_resolution_without_double_rendering() {
        let mut config = Config::new();
        config.secrets.insert(
            "LITERAL".to_string(),
            default_secret("{% raw %}{{ keep }}{% endraw %}"),
        );

        let secret_config = config.secrets.get("LITERAL").unwrap();
        let single = resolve_secret(&config, &profile("default"), "LITERAL", secret_config)
            .await
            .unwrap();
        assert_eq!(single, Some("{{ keep }}".to_string()));

        let batch = resolve_secrets_batch(&config, &profile("default"), &config.secrets)
            .await
            .unwrap();
        assert_eq!(
            batch.get("LITERAL").and_then(|v| v.as_ref()),
            Some(&"{{ keep }}".to_string())
        );
    }

    #[tokio::test]
    async fn test_resolve_secret_resolves_interpolated_default() {
        let mut config = Config::new();
        config.secrets.insert(
            "DATABASE_URL".to_string(),
            default_secret("postgres://${POSTGRES_USER}@localhost/fnox"),
        );
        config
            .secrets
            .insert("POSTGRES_USER".to_string(), default_secret("app"));

        let secret_config = config.secrets.get("DATABASE_URL").unwrap();
        let resolved = resolve_secret(&config, &profile("default"), "DATABASE_URL", secret_config)
            .await
            .unwrap();

        assert_eq!(resolved, Some("postgres://app@localhost/fnox".to_string()));
    }

    #[tokio::test]
    async fn test_resolve_secret_closure_includes_chained_defaults_without_default_provider() {
        let mut config = Config::new();
        config.root = true;
        let mut database_url = default_secret("${DB_HOST}");
        database_url.set_value(Some("provider-ref-without-provider".to_string()));
        config
            .secrets
            .insert("DATABASE_URL".to_string(), database_url);
        config
            .secrets
            .insert("DB_HOST".to_string(), default_secret("${HOSTNAME}"));
        config
            .secrets
            .insert("HOSTNAME".to_string(), default_secret("localhost"));

        let secret_config = config.secrets.get("DATABASE_URL").unwrap();
        let resolved = resolve_secret(&config, &profile("default"), "DATABASE_URL", secret_config)
            .await
            .unwrap();

        assert_eq!(resolved, Some("localhost".to_string()));
    }

    #[tokio::test]
    async fn test_resolve_secret_uses_interpolated_default_when_provider_missing_is_allowed() {
        let mut config = Config::new();
        config
            .secrets
            .insert("HOSTNAME".to_string(), default_secret("localhost"));

        let mut database_url = default_secret("postgres://${HOSTNAME}/fnox");
        database_url.set_provider(Some("missing-provider".to_string()));
        database_url.set_value(Some("Database/url".to_string()));
        database_url.if_missing = Some(IfMissing::Ignore);
        config
            .secrets
            .insert("DATABASE_URL".to_string(), database_url);

        let secret_config = config.secrets.get("DATABASE_URL").unwrap();
        let resolved = resolve_secret(&config, &profile("default"), "DATABASE_URL", secret_config)
            .await
            .unwrap();

        assert_eq!(resolved, Some("postgres://localhost/fnox".to_string()));
    }

    #[tokio::test]
    async fn test_resolve_secret_preserves_cycle_through_root_fallback() {
        use crate::providers::OptionStringOrSecretRef;

        let mut config = Config::new();
        config.providers.insert(
            "onepassword".to_string(),
            ProviderConfig::OnePassword {
                vault: OptionStringOrSecretRef::none(),
                account: OptionStringOrSecretRef::none(),
                token: OptionStringOrSecretRef::none(),
                auth_command: None,
                daemon_cache: None,
                merge: None,
                cache_ttl: None,
                max_cache_ttl: None,
            },
        );

        let mut root = default_secret("${DEPENDENT_SECRET}");
        root.set_provider(Some("missing-provider".to_string()));
        root.set_value(Some("encrypted-root".to_string()));
        root.if_missing = Some(IfMissing::Ignore);
        config
            .secrets
            .insert("OP_SERVICE_ACCOUNT_TOKEN".to_string(), root);

        let mut dependent = SecretConfig::new();
        dependent.set_provider(Some("onepassword".to_string()));
        dependent.set_value(Some("op://vault/item/field".to_string()));
        config
            .secrets
            .insert("DEPENDENT_SECRET".to_string(), dependent);

        let root_config = &config.secrets["OP_SERVICE_ACCOUNT_TOKEN"];
        let err = resolve_secret(
            &config,
            &profile("default"),
            "OP_SERVICE_ACCOUNT_TOKEN",
            root_config,
        )
        .await
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("Interpolation dependency cycle among secrets"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_resolve_secret_interpolation_ignores_unrelated_invalid_default() {
        let mut config = Config::new();
        config.secrets.insert(
            "DATABASE_URL".to_string(),
            default_secret("postgres://${POSTGRES_USER}@localhost/fnox"),
        );
        config
            .secrets
            .insert("POSTGRES_USER".to_string(), default_secret("app"));
        config.secrets.insert(
            "UNRELATED".to_string(),
            default_secret("${MISSING_UNRELATED}"),
        );

        let secret_config = config.secrets.get("DATABASE_URL").unwrap();
        let resolved = resolve_secret(&config, &profile("default"), "DATABASE_URL", secret_config)
            .await
            .unwrap();

        assert_eq!(resolved, Some("postgres://app@localhost/fnox".to_string()));
    }

    #[test]
    fn test_split_key_path_simple() {
        assert_eq!(split_key_path("foo"), vec!["foo"]);
        assert_eq!(split_key_path("foo.bar"), vec!["foo", "bar"]);
        assert_eq!(split_key_path("a.b.c"), vec!["a", "b", "c"]);
    }

    #[test]
    fn test_split_key_path_escaped_dot() {
        // Single escaped dot
        assert_eq!(split_key_path(r"foo\.bar"), vec!["foo.bar"]);
        // Escaped dot in the middle of a path
        assert_eq!(split_key_path(r"a.b\.c.d"), vec!["a", "b.c", "d"]);
        // Multiple escaped dots
        assert_eq!(split_key_path(r"foo\.bar\.baz"), vec!["foo.bar.baz"]);
    }

    #[test]
    fn test_split_key_path_escaped_backslash() {
        // Escaped backslash followed by dot (literal backslash + path separator)
        assert_eq!(split_key_path(r"foo\\.bar"), vec!["foo\\", "bar"]);
        // Escaped backslash followed by escaped dot
        assert_eq!(split_key_path(r"foo\\\.bar"), vec!["foo\\.bar"]);
    }

    #[test]
    fn test_split_key_path_edge_cases() {
        // Empty string
        assert_eq!(split_key_path(""), vec![""]);
        // Just a dot
        assert_eq!(split_key_path("."), vec!["", ""]);
        // Trailing dot
        assert_eq!(split_key_path("foo."), vec!["foo", ""]);
        // Leading dot
        assert_eq!(split_key_path(".foo"), vec!["", "foo"]);
        // Backslash at end (kept as-is)
        assert_eq!(split_key_path(r"foo\"), vec!["foo\\"]);
    }

    fn secret_with_line(line: Option<usize>) -> SecretConfig {
        let mut s = SecretConfig::new();
        s.line = line;
        s
    }

    #[test]
    fn test_extract_line_first_and_subsequent() {
        let value = "hunter2\nuser: alice\nhttps://example.com";
        assert_eq!(extract_line(value, 1).unwrap(), "hunter2");
        assert_eq!(extract_line(value, 2).unwrap(), "user: alice");
        assert_eq!(extract_line(value, 3).unwrap(), "https://example.com");
    }

    #[test]
    fn test_extract_line_single_line_value() {
        assert_eq!(extract_line("just-one-line", 1).unwrap(), "just-one-line");
    }

    #[test]
    fn test_extract_line_preserves_intra_line_whitespace() {
        // Leading and trailing whitespace within a line must not be trimmed.
        let value = "pw\n  spaced  ";
        assert_eq!(extract_line(value, 2).unwrap(), "  spaced  ");
    }

    #[test]
    fn test_extract_line_zero_is_rejected() {
        let err = extract_line("foo\nbar", 0).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("1-indexed"), "unexpected error: {msg}");
    }

    #[test]
    fn test_extract_line_out_of_range() {
        let err = extract_line("foo\nbar", 5).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("out of range"), "unexpected error: {msg}");
        assert!(
            msg.contains("2 line"),
            "expected line count in error: {msg}"
        );
    }

    #[test]
    fn test_extract_line_ignores_trailing_newline() {
        // A trailing newline must not count as a fourth empty line — otherwise
        // values from providers that emit "<value>\n" would silently shift.
        let value = "a\nb\nc\n";
        assert_eq!(extract_line(value, 3).unwrap(), "c");
        let err = extract_line(value, 4).unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("out of range"), "unexpected error: {msg}");
        assert!(
            msg.contains("3 line"),
            "expected line count in error: {msg}"
        );
    }

    #[test]
    fn test_extract_line_handles_crlf() {
        // Windows-style line endings should not leak `\r` into the returned line.
        let value = "first\r\nsecond\r\nthird";
        assert_eq!(extract_line(value, 1).unwrap(), "first");
        assert_eq!(extract_line(value, 2).unwrap(), "second");
        assert_eq!(extract_line(value, 3).unwrap(), "third");
    }

    #[test]
    fn test_apply_post_processing_line() {
        let cfg = secret_with_line(Some(2));
        let out = apply_post_processing("a\nb\nc".to_string(), &cfg).unwrap();
        assert_eq!(out, "b");
    }

    #[test]
    fn test_apply_post_processing_unset_returns_value_unchanged() {
        let cfg = secret_with_line(None);
        let out = apply_post_processing("a\nb\nc".to_string(), &cfg).unwrap();
        assert_eq!(out, "a\nb\nc");
    }

    #[test]
    fn test_apply_post_processing_line_and_json_path_are_mutually_exclusive() {
        let mut cfg = secret_with_line(Some(1));
        cfg.json_path = Some("user".to_string());
        let err = apply_post_processing(r#"{"user":"x"}"#.to_string(), &cfg).unwrap_err();
        let msg = format!("{err}");
        assert!(
            msg.contains("mutually exclusive"),
            "unexpected error: {msg}"
        );
    }

    fn closure_config(toml: &str) -> (Config, IndexMap<String, SecretConfig>) {
        let config: Config = toml_edit::de::from_str(toml).unwrap();
        let secrets = config.get_secrets(&profile("default")).unwrap();
        (config, secrets)
    }

    fn closure_keys(
        config: &Config,
        secrets: &IndexMap<String, SecretConfig>,
        roots: &[&str],
    ) -> Vec<String> {
        let roots: Vec<String> = roots.iter().map(|r| r.to_string()).collect();
        dependency_closure(config, &profile("default"), secrets, &roots)
            .unwrap()
            .keys()
            .cloned()
            .collect()
    }

    #[test]
    fn dependency_closure_follows_transitive_default_references() {
        let (config, secrets) = closure_config(
            r#"
root = true
[secrets]
UNRELATED = { default = "x" }
C = { default = "c" }
B = { default = "b-${C}" }
A = { default = "a-${B}" }
"#,
        );
        // Config order is kept, not discovery order.
        assert_eq!(closure_keys(&config, &secrets, &["A"]), ["C", "B", "A"]);
    }

    #[test]
    fn dependency_closure_pulls_provider_env_dependencies() {
        let (config, secrets) = closure_config(
            r#"
root = true
[providers.op]
type = "1password"
vault = "v"
[secrets]
OP_SERVICE_ACCOUNT_TOKEN = { default = "tok" }
OTHER = { default = "x" }
DB = { provider = "op", value = "item/field" }
"#,
        );
        assert_eq!(
            closure_keys(&config, &secrets, &["DB"]),
            ["OP_SERVICE_ACCOUNT_TOKEN", "DB"]
        );
    }

    #[cfg(feature = "kubernetes")]
    #[test]
    fn dependency_closure_pulls_kubernetes_client_selection() {
        let (config, secrets) = closure_config(
            r#"
root = true
[providers.cluster]
type = "kubernetes"
[secrets]
FNOX_K8S_CONTEXT = { default = "production" }
KUBECONFIG = { default = "/tmp/production-kubeconfig" }
OTHER = { default = "x" }
DB = { provider = "cluster", value = "database/password" }
"#,
        );
        assert_eq!(
            closure_keys(&config, &secrets, &["DB"]),
            ["FNOX_K8S_CONTEXT", "KUBECONFIG", "DB"]
        );
    }

    #[test]
    fn dependency_closure_uses_the_default_provider_when_value_is_set() {
        let (config, secrets) = closure_config(
            r#"
root = true
default_provider = "op"
[providers.op]
type = "1password"
vault = "v"
[secrets]
OP_SERVICE_ACCOUNT_TOKEN = { default = "tok" }
DB = { value = "item/field" }
NO_VALUE = { default = "d" }
"#,
        );
        assert_eq!(
            closure_keys(&config, &secrets, &["DB"]),
            ["OP_SERVICE_ACCOUNT_TOKEN", "DB"]
        );
        assert_eq!(closure_keys(&config, &secrets, &["NO_VALUE"]), ["NO_VALUE"]);
    }

    #[test]
    fn dependency_closure_uses_the_sync_provider() {
        let (config, mut secrets) = closure_config(
            r#"
root = true
[providers.op]
type = "1password"
vault = "v"
[secrets]
OP_SERVICE_ACCOUNT_TOKEN = { default = "tok" }
DB = { default = "d" }
"#,
        );
        secrets.get_mut("DB").unwrap().sync = Some(crate::config::SyncConfig {
            provider: "op".to_string(),
            value: "item".to_string(),
            local_source: false,
        });
        assert_eq!(
            closure_keys(&config, &secrets, &["DB"]),
            ["OP_SERVICE_ACCOUNT_TOKEN", "DB"]
        );
    }

    #[test]
    fn dependency_closure_skips_undefined_references_and_ends_on_cycles() {
        let (config, secrets) = closure_config(
            r#"
root = true
[secrets]
A = { default = "${MISSING}${B}" }
B = { default = "${A}" }
"#,
        );
        assert_eq!(closure_keys(&config, &secrets, &["A"]), ["A", "B"]);
    }

    #[test]
    fn dependency_closure_includes_env_false_dependencies() {
        let (config, secrets) = closure_config(
            r#"
root = true
[secrets]
HIDDEN = { default = "h", env = false }
APP = { default = "pg://${HIDDEN}@db" }
"#,
        );
        assert_eq!(closure_keys(&config, &secrets, &["APP"]), ["HIDDEN", "APP"]);
    }

    #[test]
    fn a_configured_password_hides_the_variable_only_where_it_wins() {
        let inputs = |toml: &str| fallback_inputs(&toml_edit::de::from_str(toml).unwrap());
        let mut env_first = vec!["keepass\"\ndatabase = \"a.kdbx"];
        // A provider left out of the build lists no variables
        if cfg!(feature = "enpass") {
            env_first.push("enpass\"\nvault = \"v");
        }
        for provider in env_first {
            let inputs = inputs(&format!("type = \"{provider}\"\npassword = \"p\""));
            assert!(
                inputs.iter().any(|name| name.ends_with("_PASSWORD")),
                "{inputs:?}"
            );
        }
        let inputs = inputs("type = \"1password\"\ntoken = \"t\"");
        assert!(
            !inputs.iter().any(|name| name.ends_with("_TOKEN")),
            "{inputs:?}"
        );
    }

    #[tokio::test]
    async fn a_fallback_is_followed_through_a_chain_of_credentials() {
        // S1 reads with the environment token, and each later one with a token
        // taken from the one before it
        let mut providers = IndexMap::new();
        let mut secret_provider = HashMap::new();
        let mut values = HashMap::new();
        for i in 1..=16 {
            let token = match i {
                1 => String::new(),
                _ => format!("\ntoken = {{ secret = \"S{}\" }}", i - 1),
            };
            let provider = toml_edit::de::from_str(&format!("type = \"1password\"{token}"));
            providers.insert(format!("p{i}"), provider.unwrap());
            secret_provider.insert(format!("S{i}"), (format!("p{i}"), "ref".to_string()));
            values.insert(format!("S{i}"), Some("value".to_string()));
        }

        let ((), fallbacks) = collect_fallbacks(async {
            FALLBACKS.with(|fallbacks| {
                let mut fallbacks = fallbacks.lock().unwrap();
                fallbacks.insert("OP_SERVICE_ACCOUNT_TOKEN".to_string());
            });
            note_read_with_fallback(&providers, &secret_provider, &values);
        })
        .await;

        assert_eq!(fallbacks.len(), 17);
    }

    #[test]
    fn a_configured_credential_overrides_its_fallback_variables() {
        let inputs = |toml: &str| fallback_inputs(&toml_edit::de::from_str(toml).unwrap());
        let has = |inputs: &[String], name: &str| inputs.iter().any(|input| input == name);

        let unset = inputs("type = \"1password\"");
        assert!(has(&unset, "OP_SERVICE_ACCOUNT_TOKEN"));

        let literal = inputs("type = \"1password\"\ntoken = \"t\"");
        assert!(!has(&literal, "OP_SERVICE_ACCOUNT_TOKEN"));

        let referenced = inputs("type = \"1password\"\ntoken = { secret = \"TOK\" }");
        assert!(!has(&referenced, "OP_SERVICE_ACCOUNT_TOKEN"));
        assert!(has(&referenced, "TOK"));

        let foks = inputs("type = \"foks\"\nbot_token = \"t\"");
        assert!(!has(&foks, "FOKS_BOT_TOKEN"));
        assert!(!has(&foks, "FNOX_FOKS_BOT_TOKEN"));
        assert!(has(&foks, "FOKS_HOST"));

        let empty = inputs("type = \"foks\"\nbot_token = \"\"");
        assert!(has(&empty, "FOKS_BOT_TOKEN"));

        let templated = inputs("type = \"foks\"\nbot_token = \"{{ '' }}\"");
        assert!(has(&templated, "FOKS_BOT_TOKEN"));

        let saved_login = inputs(
            "type = \"vault\"\ntoken = { secret = \"TOK\" }\ncredential_command = \"login\"",
        );
        assert!(has(&saved_login, "VAULT_TOKEN"));
        assert!(has(&saved_login, "TOK"));
    }
}
