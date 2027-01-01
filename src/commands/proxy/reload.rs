//! `fnox proxy run --reload`: notices that the config changed and works out
//! what a running proxy has to replace.

use super::*;
use crate::proxy::{ReloadSource, Reloaded};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often a config that can't be used is read again. What is wrong may be
/// in a file that only the unusable config names, so it isn't watched.
const REJECTED_RETRY: Duration = Duration::from_secs(3);

/// Refuses a changed config that the sandboxed command could have written, or
/// that names files its sandbox doesn't hide
pub(super) fn sandbox_check(
    source: ConfigSource,
    policy: SandboxPolicy,
    proxy: &ProxyConfig,
    backend: SandboxBackend,
) -> impl Fn(&Config) -> Result<()> + Send + Sync + use<> {
    let proxy = proxy.clone();
    move |config| policy.check_reload(&source, config, &proxy, backend)
}

/// Each file and a hash of what it holds, or `None` if it can't be read
type Contents = BTreeMap<PathBuf, Option<blake3::Hash>>;

pub(super) struct ConfigReload {
    source: ConfigSource,
    profile: Vec<String>,
    session: Arc<SecretSession>,
    /// Whether the project's own config is ignored
    ignores_project: bool,
    state: Mutex<State>,
    /// Whether `State::rejected` is set, readable while a reload runs
    is_rejected: AtomicBool,
}

struct State {
    /// The config in use
    config: Arc<Config>,
    /// The files when a config was last read, usable or not. Unset at first,
    /// so an edit made while the proxy started is noticed too.
    seen: Option<Contents>,
    /// Why the config last read can't be used, and when it was read
    rejected: Option<(String, Instant)>,
}

impl ConfigReload {
    pub(super) fn new(inputs: &Inputs, session: Arc<SecretSession>) -> Self {
        let config = &inputs.config;
        Self {
            source: inputs.config_source(),
            profile: Config::get_profiles(&inputs.cli.profile),
            session,
            ignores_project: inputs.ignored.is_some(),
            state: Mutex::new(State {
                config: Arc::new(config.clone()),
                seen: None,
                rejected: None,
            }),
            is_rejected: AtomicBool::new(false),
        }
    }

    /// The files that `config` was read from, as they are now
    fn contents(&self, config: &Config) -> Result<Contents> {
        let mut files = self.source.files(config)?;
        // `fnox set` writes only this file for a secret that has one
        for secret in config.get_secrets(&self.profile)?.values() {
            if let (Some(source), Some(path)) = (&secret.source, &secret.source_path) {
                files.push(crate::config_path::resolve_relative_to_dir(
                    source,
                    path.parent(),
                ));
            }
        }
        Ok(files
            .into_iter()
            .map(|file| {
                let hash = std::fs::read(&file).ok().map(|text| blake3::hash(&text));
                (file, hash)
            })
            .collect())
    }

    /// The rule secrets that `new` may resolve to another value than `old`
    fn changed(&self, old: &Config, new: &Config) -> HashSet<String> {
        new.proxy
            .iter()
            .flat_map(|proxy| &proxy.rules)
            .filter_map(|rule| rule.secret.clone())
            .filter(|secret| {
                let before = resolution_inputs(old, &self.profile, secret).ok();
                before.is_none() || before != resolution_inputs(new, &self.profile, secret).ok()
            })
            .collect()
    }
}

/// Everything in `config` that the value of `name` depends on: the secret, the
/// secrets it and its provider refer to, and their providers
fn resolution_inputs(config: &Config, profile: &[String], name: &str) -> Result<serde_json::Value> {
    let all_secrets = config.get_secrets(profile)?;
    let providers = config.get_providers(profile)?;
    let default_provider = config.get_default_provider(profile)?;
    let mut roots = vec![name.to_string()];
    let (secrets, used) = loop {
        let secrets =
            crate::secret_resolver::dependency_closure(config, profile, &all_secrets, &roots)?;
        let used: BTreeMap<&String, (serde_json::Value, Vec<Option<PathBuf>>)> = secrets
            .values()
            .flat_map(|secret| {
                let sync = secret.sync.as_ref().map(|sync| sync.provider.as_str());
                [sync, secret.provider(), default_provider.as_deref()]
            })
            .flatten()
            .filter_map(|name| providers.get_key_value(name))
            .map(|(name, provider)| {
                let settings = to_json(provider)?;
                let files = declaring_files(config, profile, name, &settings);
                Ok((name, (settings, files)))
            })
            .collect::<Result<_>>()?;
        // A provider's own settings can be `{ secret = "NAME" }`
        let mut found: Vec<String> = Vec::new();
        for (provider, _) in used.values() {
            secret_references(provider, &mut found);
        }
        found.retain(|name| all_secrets.contains_key(name) && !roots.contains(name));
        if found.is_empty() {
            break (secrets, used);
        }
        roots.extend(found);
    };
    let secrets = secrets
        .iter()
        // `value()` covers one read from a `source` file, which isn't serialized
        .map(|(name, secret)| Ok((name, to_json(secret)?, secret.value())))
        .collect::<Result<Vec<_>>>()?;
    to_json(&(secrets, used, default_provider, &config.age_key_file))
}

/// The config files that the settings of a provider come from. A relative path
/// in a setting starts at the file's directory, so moving the setting to
/// another file can change what the provider reads.
fn declaring_files(
    config: &Config,
    profile: &[String],
    provider: &str,
    settings: &serde_json::Value,
) -> Vec<Option<PathBuf>> {
    let source_of = crate::providers::path_sources(config, profile, provider);
    let Some(settings) = settings.as_object() else {
        return vec![source_of("", None)];
    };
    settings
        .iter()
        .flat_map(|(field, value)| {
            let entries = value.as_object().into_iter().flat_map(|value| value.keys());
            std::iter::once(source_of(field, None))
                .chain(entries.map(|entry| source_of(field, Some(entry))))
                .collect::<Vec<_>>()
        })
        .collect()
}

fn to_json(value: &impl serde::Serialize) -> Result<serde_json::Value> {
    serde_json::to_value(value)
        .map_err(|error| FnoxError::Config(format!("failed to compare configs: {error}")))
}

fn secret_references(value: &serde_json::Value, found: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(fields) => {
            if let Some(serde_json::Value::String(name)) = fields.get("secret") {
                found.push(name.clone());
            }
            fields
                .values()
                .for_each(|value| secret_references(value, found));
        }
        serde_json::Value::Array(values) => {
            values
                .iter()
                .for_each(|value| secret_references(value, found));
        }
        _ => {}
    }
}

impl ReloadSource for ConfigReload {
    fn reload(&self, apply: &mut dyn FnMut(Reloaded) -> Result<()>) -> Result<bool> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let previous = state.rejected.clone();
        let result = self.reload_changed(&mut state, apply);
        let result = match &result {
            Err(error) => {
                let reason = error.to_string();
                let known = previous.is_some_and(|(previous, _)| previous == reason);
                state.rejected = Some((reason, Instant::now()));
                // Reported already
                if known { Ok(false) } else { result }
            }
            Ok(_) => result,
        };
        self.is_rejected
            .store(state.rejected.is_some(), Ordering::Release);
        result
    }

    fn is_rejected(&self) -> bool {
        self.is_rejected.load(Ordering::Acquire)
    }
}

impl ConfigReload {
    fn reload_changed(
        &self,
        state: &mut State,
        apply: &mut dyn FnMut(Reloaded) -> Result<()>,
    ) -> Result<bool> {
        let before = self.contents(&state.config)?;
        let retry = state
            .rejected
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() >= REJECTED_RETRY);
        if state.seen.as_ref() == Some(&before) && !retry {
            return Ok(false);
        }
        let loaded = self.session.load_config();
        // A file that is being written can read as valid but incomplete, so
        // only use what is still there. The next request looks again.
        if self.contents(&state.config)? != before {
            return Ok(false);
        }
        state.seen = Some(before);
        let named = self.contents(&loaded?)?;
        // The files that only the new config names weren't in `before`, so
        // read it again between two looks at them. `seen` then describes what
        // `config` was read from, and a later edit is noticed.
        let mut config = self.session.load_config()?;
        if let Some(proxy) = &mut config.proxy {
            proxy.add_project_rules(&crate::env::current_dir()?)?;
        }
        if self.ignores_project {
            check_ignores_project_files(&config, &self.profile)?;
        }
        mark_dormant_rules(&mut config, &self.profile)?;
        let config = Arc::new(config);
        let seen = self.contents(&config)?;
        if seen != named {
            state.seen = None;
            return Ok(false);
        }
        for rule in config.proxy.iter().flat_map(|proxy| &proxy.rules) {
            if !rule.dormant
                && let Some(secret) = &rule.secret
                && !config.get_secrets(&self.profile)?.contains_key(secret)
            {
                return Err(FnoxError::Config(format!(
                    "Proxy rule references unknown secret '{secret}'"
                )));
            }
        }
        let changed = self.changed(&state.config, &config);
        // The first look, which only makes sure that nothing was edited while
        // the proxy started, or an edit that was undone
        if changed.is_empty() && to_json(&*config)? == to_json(&*state.config)? {
            state.seen = Some(seen);
            state.config = config;
            state.rejected = None;
            return Ok(false);
        }
        apply(Reloaded {
            leases: config.get_leases(&self.profile)?,
            changed,
            config: config.clone(),
        })?;
        // Not only `changed`, which leaves out secrets that no rule names now.
        // The MCP tools would otherwise say that one still has its old value.
        self.session.forget_all_blocking();
        state.seen = Some(seen);
        state.config = config;
        state.rejected = None;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
default_provider = "plain"
[providers.plain]
type = "plain"
[providers.vault]
type = "vault"
address = "https://vault.example.com"
token = { secret = "VAULT_LOGIN" }
[secrets]
PLAIN = { provider = "plain", value = "one" }
DERIVED = { default = "x-${PLAIN}" }
VAULT_LOGIN = { provider = "plain", value = "login" }
STORED = { provider = "vault", value = "app/key" }
[proxy]
[[proxy.rules]]
secret = "PLAIN"
domain = "a.example.com"
[[proxy.rules]]
secret = "DERIVED"
domain = "b.example.com"
[[proxy.rules]]
secret = "STORED"
domain = "c.example.com"
"#;

    fn changed(edit: (&str, &str)) -> Vec<&'static str> {
        let profile = ["default".to_string()];
        let old: Config = toml_edit::de::from_str(BASE).unwrap();
        assert!(BASE.contains(edit.0));
        let new: Config = toml_edit::de::from_str(&BASE.replace(edit.0, edit.1)).unwrap();
        ["PLAIN", "DERIVED", "STORED"]
            .into_iter()
            .filter(|name| {
                resolution_inputs(&old, &profile, name).unwrap()
                    != resolution_inputs(&new, &profile, name).unwrap()
            })
            .collect()
    }

    #[test]
    fn only_secrets_whose_value_may_differ_are_resolved_again() {
        assert_eq!(changed(("a.example.com", "d.example.com")), [""; 0]);
        assert_eq!(changed(("\"one\"", "\"two\"")), ["PLAIN", "DERIVED"]);
        assert_eq!(changed(("app/key", "app/other")), ["STORED"]);
        assert_eq!(changed(("vault.example.com", "v.example.com")), ["STORED"]);
        // The provider signs in with this one
        assert_eq!(changed(("\"login\"", "\"renewed\"")), ["STORED"]);
    }

    #[test]
    fn a_new_default_provider_counts_as_a_change() {
        let config = |default: &str| -> Config {
            toml_edit::de::from_str(&format!(
                r#"
default_provider = "{default}"
[providers.a]
type = "plain"
[providers.b]
type = "plain"
[secrets]
A = {{ provider = "a", value = "a" }}
B = {{ provider = "b", value = "b" }}
TOKEN = {{ value = "key", default = "${{A}}-${{B}}" }}
"#
            ))
            .unwrap()
        };
        let profile = ["default".to_string()];
        let inputs = |default| resolution_inputs(&config(default), &profile, "TOKEN").unwrap();
        assert_eq!(inputs("a"), inputs("a"));
        assert_ne!(inputs("a"), inputs("b"));
    }

    const PROVIDER: &str = "[providers.files]\ntype = \"plain\"\nfile = \"values.env\"\n";

    #[test]
    fn moving_a_provider_to_another_directory_counts_as_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let inputs = |import: &str| {
            let path = dir.path().join("fnox.toml");
            std::fs::write(
                &path,
                format!(
                    "root = true\nimport = [\"{import}/provider.toml\"]\n[secrets]\nTOKEN = {{ provider = \"files\", value = \"TOKEN\" }}\n"
                ),
            )
            .unwrap();
            let config = Config::load_smart(&path).unwrap();
            resolution_inputs(&config, &["default".to_string()], "TOKEN").unwrap()
        };
        for name in ["a", "b"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
            std::fs::write(dir.path().join(name).join("provider.toml"), PROVIDER).unwrap();
        }
        assert_eq!(inputs("a"), inputs("a"));
        assert_ne!(inputs("a"), inputs("b"));
    }

    /// A `source` file that only the new config names is edited right after it
    /// was read
    #[test]
    fn an_edit_during_a_reload_is_not_missed() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("fnox.toml");
        let token = dir.path().join("token.txt");
        let write = |secret: &str| {
            let text = format!(
                "root = true\n[providers.plain]\ntype = \"plain\"\n[secrets]\nTOKEN = {{ provider = \"plain\", {secret} }}\n"
            );
            std::fs::write(&main, text).unwrap();
        };
        write("value = \"inline\"");
        let config = Config::load_smart(&main).unwrap();
        let profile = vec!["default".to_string()];
        let context = crate::daemon::ResolveContext {
            config: main.clone(),
            profile: profile.clone(),
            age_key_file: None,
            if_missing: None,
            no_defaults: false,
            non_interactive: true,
            no_daemon: true,
        };
        let session = SecretSession::new(
            config.clone(),
            profile.clone(),
            context,
            crate::daemon::Purpose::Proxy,
            Default::default(),
        )
        .with_write_target(main.clone(), None);
        let edited = Mutex::new(false);
        session.set_config_check({
            let token = token.clone();
            move |_| {
                if !std::mem::replace(&mut *edited.lock().unwrap(), true) {
                    std::fs::write(&token, "second").unwrap();
                }
                Ok(())
            }
        });
        let argv = ["-c", main.to_str().unwrap(), "list"].map(std::ffi::OsStr::new);
        let (cli, _) = Cli::parse_from_with_settings(&argv)
            .unwrap_or_else(|error| panic!("parse {argv:?}: {error:?}"));
        let inputs = Inputs {
            cli: &cli,
            config_path: cli.config.clone(),
            config,
            ignored: None,
        };
        let mut source = ConfigReload::new(&inputs, Arc::new(session));
        source.profile = profile.clone();

        std::fs::write(&token, "first").unwrap();
        write("source = \"token.txt\"");
        let mut value = None;
        for _ in 0..3 {
            source
                .reload(&mut |reloaded| {
                    let secrets = reloaded.config.get_secrets(&profile)?;
                    value = secrets["TOKEN"].value().map(String::from);
                    Ok(())
                })
                .unwrap();
        }
        assert_eq!(value.as_deref(), Some("second"));
    }
}
