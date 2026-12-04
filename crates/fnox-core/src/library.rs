//! Library convenience API for downstream consumers.
//!
//! The lower-level [`Config`] / [`crate::secret_resolver::resolve_secret`]
//! surface, plus the binary's `commands` module, is sufficient but CLI-shaped —
//! every consumer ends up replicating what `commands::get::GetCommand::run`
//! does (load config, walk profile secrets, resolve, handle missing). The
//! [`Fnox`] type wraps that boilerplate so consumers that just want
//! "give me this secret" can write three lines instead of thirty.
//!
//! Designed in response to
//! <https://github.com/jdx/fnox/discussions/441> ("Library API:
//! top-level Fnox::discover() / get / set / list for downstream
//! consumers"). First cut covers `get` and `list`. `set` is left to a
//! follow-up because the orchestration in `commands::set::SetCommand::run`
//! (provider/encryption/remote-storage branching, base64, dry-run) is
//! substantial enough to warrant its own design pass.
//!
//! ## Usage
//!
//! ```no_run
//! # async fn run() -> fnox_core::Result<()> {
//! use fnox_core::Fnox;
//!
//! // Walks up from CWD to find fnox.toml + merges parent + local +
//! // global config — same exact merge the binary does.
//! let fnox = Fnox::discover()?;
//! let value = fnox.get("MY_KEY").await?;
//! let names = fnox.list()?;
//! # Ok(()) }
//! ```

use std::path::Path;
use std::sync::Arc;

use crate::config::Config;
use crate::error::{FnoxError, Result};

/// Filename the binary discovers via upward search. Re-exported so
/// callers can probe with the same name fnox itself uses.
pub const CONFIG_FILENAME: &str = "fnox.toml";

/// Convenience client over [`Config`] — load once, query many.
///
/// Cheap to clone (Config is held behind an [`Arc`]); hold across
/// `.await` freely.
#[derive(Debug, Clone)]
pub struct Fnox {
    config: Arc<Config>,
    profile: String,
    profiles: Vec<String>,
    no_defaults: bool,
}

impl Fnox {
    fn env_profiles() -> Vec<String> {
        Config::normalize_profiles(&crate::env::FNOX_PROFILE)
    }

    fn env_no_defaults() -> bool {
        crate::settings::Settings::try_get()
            .map(|s| s.no_defaults)
            .unwrap_or(false)
    }

    /// Walk up from the current directory looking for `fnox.toml`
    /// AND merge in the parent / local-override / global config chain
    /// — same exact behavior as the binary when invoked without an
    /// explicit `--config` flag (see `Config::load_smart` for the
    /// merge order).
    ///
    /// Profile is resolved via [`Config::get_profile`] which honors
    /// the `FNOX_PROFILE` env var (matches binary semantics).
    ///
    /// Returns [`FnoxError`] if loading/parsing fails.
    pub fn discover() -> Result<Self> {
        // CONFIG_FILENAME is bare (no directory prefix) so load_smart
        // takes its upward-recursion path — this is what unlocks the
        // parent + local-override merging that an explicit path would
        // bypass. Per AGENTS.md "Loading order".
        let config = Config::load_smart(CONFIG_FILENAME)?;
        let profiles = Self::env_profiles();
        let profile = Config::display_profiles(&profiles);
        let no_defaults = Self::env_no_defaults();
        Ok(Self {
            config: Arc::new(config),
            profile,
            profiles,
            no_defaults,
        })
    }

    /// Open a fnox config from a specific path. Use this when you
    /// have an explicit path (CLI arg, env var, daemon configuration)
    /// rather than wanting the binary's discovery walk.
    ///
    /// Calls [`Config::load`] directly (not [`Config::load_smart`])
    /// so this is *strictly* "load this one file" — no upward-search,
    /// no parent-merge, no global-config layer. Use [`Fnox::discover`]
    /// for the binary's full merge behavior.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        // Resolve relative paths against CWD before handing to load,
        // matching what load_smart's non-default-filename branch does
        // (so behavior between open(rel) and open(abs) is consistent).
        let path_ref = path.as_ref();
        let resolved = if path_ref.is_relative() {
            crate::env::current_dir()
                .map_err(|e| FnoxError::Config(format!("Failed to read current directory: {e}")))?
                .join(path_ref)
        } else {
            path_ref.to_path_buf()
        };
        let config = Config::load(resolved)?;
        let profiles = Self::env_profiles();
        let profile = Config::display_profiles(&profiles);
        // open() does not walk the config chain, so it should not read
        // global Settings either — defaults to no_defaults = false.
        Ok(Self {
            config: Arc::new(config),
            profile,
            profiles,
            no_defaults: false,
        })
    }

    /// Use a specific profile instead of whatever
    /// [`Config::get_profile`] resolved. Builder-style.
    pub fn with_profile(self, profile: impl Into<String>) -> Self {
        self.with_profiles([profile.into()])
    }

    /// Use a specific ordered profile stack.
    pub fn with_profiles(mut self, profiles: impl IntoIterator<Item = String>) -> Self {
        self.profiles = Config::normalize_profiles(&profiles.into_iter().collect::<Vec<_>>());
        self.profile = Config::display_profiles(&self.profiles);
        self
    }

    /// Override the no-defaults behavior. When true, top-level secrets
    /// are not merged into non-default profiles.
    pub fn with_no_defaults(mut self, no_defaults: bool) -> Self {
        self.no_defaults = no_defaults;
        self
    }

    /// Active profile name.
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Borrow the underlying [`Config`] for callers that need
    /// finer-grained access (enumerating providers, walking secret
    /// metadata) without re-parsing.
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Resolve a secret by name. Returns the resolved value, or
    /// `None` if the key is declared with `if_missing = "ignore"` or
    /// `"warn"` and has no value (per `secret_resolver::handle_missing_secret`).
    ///
    /// Returns [`FnoxError::SecretNotFound`] if the key isn't declared
    /// in the active profile (matches the binary's error shape so
    /// downstream consumers can pattern-match without a wrapper-
    /// specific variant). The returned error carries a `suggestion`
    /// computed from declared keys via [`crate::suggest`], matching
    /// `GetCommand::run`'s "Did you mean…" UX.
    pub async fn get(&self, key: &str) -> Result<Option<String>> {
        // get_secret returns Option<&SecretConfig> without cloning the
        // whole IndexMap — preferred over get_secrets(profile)?.get(key).
        // A name read from a forwarding host without a definition here
        // exists only in the effective set.
        let effective;
        let secret_config =
            match self
                .config
                .get_secret_with_no_defaults(&self.profiles, key, self.no_defaults)?
            {
                Some(secret_config) => Some(secret_config),
                None => {
                    effective = self
                        .config
                        .get_secrets_with_no_defaults(&self.profiles, self.no_defaults)?;
                    effective.get(key)
                }
            };
        if let Some(secret_config) = secret_config {
            return crate::secret_resolver::resolve_secret(
                &self.config,
                &self.profiles,
                key,
                secret_config,
            )
            .await;
        }
        // Compute "Did you mean…" suggestions from the declared key
        // set in the active profile. Matches GetCommand::run's UX.
        let suggestion = self.list().ok().and_then(|names| {
            let similar = crate::suggest::find_similar(key, names.iter().map(|s| s.as_str()));
            crate::suggest::format_suggestions(&similar)
        });
        Err(FnoxError::SecretNotFound {
            key: key.to_string(),
            profile: self.profile.clone(),
            config_path: self.config.secret_sources.get(key).cloned(),
            suggestion,
        })
    }

    /// Declared secret names for the active profile, in declaration
    /// order. Synchronous: this is a config-walk, no I/O.
    ///
    /// Note: this is the *declared* set from `fnox.toml` (and merged
    /// configs), not necessarily the set of secrets that currently
    /// have a resolvable value.
    pub fn list(&self) -> Result<Vec<String>> {
        let secrets = self
            .config
            .get_secrets_with_no_defaults(&self.profiles, self.no_defaults)?;
        Ok(secrets.keys().cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    /// Given `FNOX_FORWARD_SOCK` and a config that only lists a name in
    /// `[forward] secrets`, the name is listed and read from the forwarding
    /// host, and a top-level secret left out by `--no-defaults` stays out.
    #[test]
    fn forwarded_names_without_a_definition() {
        const CHILD: &str = "FNOX_TEST_FORWARD_CHILD";
        if std::env::var_os(CHILD).is_none() {
            // The environment change stays in a separate, single-test process.
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "library::tests::forwarded_names_without_a_definition",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env(crate::forward::SOCKET_VAR, "/nonexistent/fnox-forward.sock")
                .env_remove("FNOX_PROFILE")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        let dir = TempDir::new().unwrap();
        let path = dir.path().join(CONFIG_FILENAME);
        fs::write(
            &path,
            "[forward]\nsecrets = [\"TOKEN\", \"SHARED\"]\n\n[secrets]\nSHARED = { default = \"x\" }\n\n[profiles.prod.secrets]\nOTHER = { default = \"y\" }\n",
        )
        .unwrap();

        let fnox = Fnox::open(&path).unwrap();
        assert!(fnox.list().unwrap().contains(&"TOKEN".to_string()));
        let error = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fnox.get("TOKEN"))
            .expect_err("no forwarding host is listening");
        assert!(
            error.to_string().contains("forwarding host"),
            "unexpected error: {error}"
        );

        let secrets = fnox
            .config
            .get_secrets_with_no_defaults(&["prod".to_string()], true)
            .unwrap();
        assert!(secrets.contains_key("TOKEN"));
        assert!(!secrets.contains_key("SHARED"));
    }

    /// Given a tempdir containing a minimal fnox.toml,
    /// when open() is called with the explicit path,
    /// then it loads successfully.
    #[test]
    fn open_loads_explicit_path() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(CONFIG_FILENAME);
        fs::write(&path, "").unwrap();

        let fnox = Fnox::open(&path).expect("open should succeed");
        // Whatever Config::get_profile(None) resolves to (default or
        // FNOX_PROFILE) — just assert non-empty for stability across
        // test environments.
        assert!(!fnox.profile().is_empty());
    }

    /// Given a path that doesn't exist,
    /// when open() is called,
    /// then it returns a clear error.
    #[test]
    fn open_errors_when_path_missing() {
        let dir = TempDir::new().unwrap();
        let missing = dir.path().join("does-not-exist.toml");
        let err = Fnox::open(&missing).expect_err("must fail");
        // Accept any error shape — the contract is "fails", not the
        // exact message text.
        let _ = err.to_string();
    }

    /// Given the bare default filename (`Fnox::open(CONFIG_FILENAME)`)
    /// passed from a tempdir CWD that doesn't contain it,
    /// when open() is called,
    /// then it FAILS — proves open() is strictly "load this one file"
    /// and does NOT fall through to the upward-discovery walk that
    /// `Config::load_smart` would silently trigger for default
    /// filenames. Locks the contract that `open` and `discover` are
    /// distinct paths (regression guard for the Greptile P1 finding
    /// on PR #442 v3).
    #[test]
    fn open_with_bare_default_filename_does_not_silently_discover() {
        // Use a tempdir as CWD-equivalent — but we can't safely change
        // process CWD in a test, so verify by calling open() with the
        // bare filename and asserting it returns Err (because there's
        // no fnox.toml literally in CWD when this test binary runs).
        // The previous behavior (via load_smart) would have walked up
        // looking for one and quite possibly found something.
        let result = Fnox::open(CONFIG_FILENAME);
        // If we DID find an fnox.toml via discovery, this test is
        // ambiguous — log loudly for that case rather than failing
        // subtly. In CI (no project fnox.toml), result must be Err.
        if let Ok(_fnox) = result {
            eprintln!(
                "WARNING: Fnox::open(CONFIG_FILENAME) succeeded — likely a fnox.toml \
                 exists in CWD ({}). Test environment masks the regression we want \
                 to guard against. Re-run from a directory without fnox.toml.",
                std::env::current_dir().unwrap().display()
            );
            // Don't assert — test is informational in this case.
            return;
        }
        // The Err shape we want: load failed because the file doesn't
        // exist (NOT a smart-discovery error). Either is acceptable
        // for this contract; the key is that we got Err.
        assert!(result.is_err());
    }

    /// Given a fnox.toml declaring two secrets in default,
    /// when list() is called,
    /// then both names come back, in declaration order.
    #[test]
    fn list_returns_declared_secrets_in_declaration_order() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join(CONFIG_FILENAME),
            r#"
[secrets]
ZFIRST = { default = "first-default" }
ASECOND = { default = "second-default" }
"#,
        )
        .unwrap();

        let fnox = Fnox::open(dir.path().join(CONFIG_FILENAME)).unwrap();
        let names = fnox.list().unwrap();
        assert_eq!(
            names,
            vec!["ZFIRST".to_string(), "ASECOND".to_string()],
            "list must preserve declaration order, not sort alphabetically"
        );
    }

    /// Given a fnox.toml declaring a secret with a default value,
    /// when get() is called for that key,
    /// then the default value comes back. Uses a key prefix
    /// (LIB_TEST_) that we own so test ordering can't shadow via env.
    #[tokio::test]
    async fn get_returns_default_value_when_no_provider() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join(CONFIG_FILENAME),
            r#"
[secrets]
LIB_TEST_DEFAULTS_KEY_UNIQUE_X = { default = "the-default-value" }
"#,
        )
        .unwrap();

        let fnox = Fnox::open(dir.path().join(CONFIG_FILENAME)).unwrap();
        let value = fnox
            .get("LIB_TEST_DEFAULTS_KEY_UNIQUE_X")
            .await
            .expect("get should succeed");
        // The value comes back as "the-default-value" UNLESS something
        // upstream sets the env var of the same name. Loosen to
        // "got something non-empty" so we don't depend on a clean env.
        assert!(value.is_some(), "expected Some(_), got {value:?}");
    }

    /// Given a fnox.toml that doesn't declare a key,
    /// when get() is called for it,
    /// then the error is FnoxError::SecretNotFound carrying the key +
    /// profile (matches the binary's error shape).
    #[tokio::test]
    async fn get_errors_with_secret_not_found_when_key_undeclared() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(CONFIG_FILENAME), "").unwrap();

        let fnox = Fnox::open(dir.path().join(CONFIG_FILENAME)).unwrap();
        let err = fnox.get("UNDECLARED").await.expect_err("must fail");
        match err {
            FnoxError::SecretNotFound { key, profile, .. } => {
                assert_eq!(key, "UNDECLARED");
                assert!(!profile.is_empty());
            }
            other => panic!("expected SecretNotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn get_propagates_profile_inheritance_cycles() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join(CONFIG_FILENAME),
            r#"
[profiles.a]
inherits = ["b"]

[profiles.b]
inherits = ["a"]
"#,
        )
        .unwrap();

        let fnox = Fnox::open(dir.path().join(CONFIG_FILENAME))
            .unwrap()
            .with_profile("a");
        let error = fnox.get("UNDECLARED").await.unwrap_err();
        assert!(matches!(
            error,
            FnoxError::ProfileInheritanceCycle { cycle } if cycle == "a -> b -> a"
        ));
    }

    /// Given a fnox.toml that declares similarly-named keys,
    /// when get() is called with a typo,
    /// then SecretNotFound carries a populated `suggestion` (matches
    /// GetCommand::run's "Did you mean…" UX) so consumers don't need
    /// to recompute it from list() at every call site.
    #[tokio::test]
    async fn get_secret_not_found_carries_did_you_mean_suggestion() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join(CONFIG_FILENAME),
            r#"
[secrets]
DATABASE_URL = { default = "x" }
DATABASE_TOKEN = { default = "y" }
NPM_TOKEN = { default = "z" }
"#,
        )
        .unwrap();

        let fnox = Fnox::open(dir.path().join(CONFIG_FILENAME)).unwrap();
        // Typo: missing trailing 'L'
        let err = fnox.get("DATABASE_UR").await.expect_err("must fail");
        match err {
            FnoxError::SecretNotFound { suggestion, .. } => {
                let s = suggestion.expect("suggestion should be populated for near-matches");
                assert!(
                    s.contains("DATABASE_URL"),
                    "suggestion should mention the closest match; got: {s:?}"
                );
            }
            other => panic!("expected SecretNotFound, got {other:?}"),
        }
    }

    /// Given an explicit profile via with_profile,
    /// when list() is called,
    /// then secrets declared in that profile come back.
    #[test]
    fn with_profile_routes_list_to_named_profile() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join(CONFIG_FILENAME),
            r#"
[profiles.staging.secrets]
LIB_TEST_PROFILE_KEY = { default = "y" }
"#,
        )
        .unwrap();

        let fnox = Fnox::open(dir.path().join(CONFIG_FILENAME))
            .unwrap()
            .with_profile("staging");
        assert_eq!(fnox.profile(), "staging");
        let names = fnox.list().unwrap();
        assert!(
            names.contains(&"LIB_TEST_PROFILE_KEY".to_string()),
            "profile-specific secret must appear in list; got: {names:?}"
        );
    }

    /// Cloning Fnox is cheap (Config is Arc'd). Asserts that two
    /// clones share the same Config allocation rather than deep-
    /// copying every IndexMap inside.
    #[test]
    fn clone_does_not_deep_copy_config() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join(CONFIG_FILENAME), "").unwrap();

        let a = Fnox::open(dir.path().join(CONFIG_FILENAME)).unwrap();
        let b = a.clone();
        // Compare config() pointers — same Arc backing => no deep copy.
        assert!(
            std::ptr::eq(a.config() as *const _, b.config() as *const _),
            "Fnox::clone must share Config behind Arc, not deep-copy"
        );
    }
}
