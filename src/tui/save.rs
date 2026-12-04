//! Saving a value entered in the dashboard, through the `fnox set` write path

use std::path::{Path, PathBuf};

use indexmap::IndexMap;

use crate::commands::set::{SetCommand, local_target_path};
use crate::config::{self, Config, ProviderConfig, SecretConfig};
use crate::daemon::ResolveContext;
use crate::error::{FnoxError, Result};
use crate::secret_resolver::apply_post_processing;

/// A value to store, with what decides where it goes
pub(super) struct SaveRequest {
    pub context: ResolveContext,
    pub profile_stack: Vec<String>,
    /// `--write-profile`
    pub write_profile: Option<String>,
    /// `--walk-up`
    pub walk_up: bool,
    pub key: String,
    pub value: String,
}

/// The outcome of a [`SaveRequest`]
#[derive(Debug)]
pub struct Saved {
    /// The config as loaded from disk after the write, unless that failed
    pub config: Option<Config>,
    /// What to tell the user
    pub summary: String,
    /// Set when the value was written but something still needs attention
    pub warning: Option<String>,
    /// A daemon could not be cleared, so its cache may predate this save
    pub daemon_stale: bool,
}

impl SaveRequest {
    /// Store the value as `fnox set KEY VALUE` would, then load the config back
    pub(super) async fn run(self) -> Result<Saved> {
        let Self {
            context,
            profile_stack,
            write_profile,
            walk_up,
            key,
            value,
        } = self;

        // Load from disk, not the dashboard's copy, so changes made since it
        // started (such as with `fnox set` elsewhere) are not undone
        let config = Config::load_smart_for_profiles(&context.config, &profile_stack)?;
        let write_profile =
            Config::resolve_write_profile(&profile_stack, write_profile.as_deref())?;
        config.validate_profiles(&profile_stack, Some(&write_profile))?;
        let write_stack = std::slice::from_ref(&write_profile);

        let mut target = local_target_path(
            &context.config,
            &profile_stack,
            Some(&write_profile),
            walk_up,
        )?;
        let existing = config.get_secret(write_stack, &key)?;
        // Inherited profiles load files of their own, which can override too
        let loaded_profiles = config.resolve_profiles(&profile_stack)?;
        // `fnox set` may pick a file that an existing definition overrides,
        // such as `fnox.toml` under `fnox.local.toml`. Write to that file
        // instead, so the edit takes effect.
        if let Some(secret) = existing
            && let Some(source) = &secret.source_path
            && in_write_layer(&config, &write_profile, &key)
        {
            let redirect = context.config == Path::new(config::DEFAULT_CONFIG_FILENAME)
                && overrides(source, &target, &loaded_profiles);
            if (redirect || same_file(source, &target))
                && !can_update(source, secret, &write_profile, &key)?
            {
                return Err(FnoxError::Config(format!(
                    "{key} is defined under [profiles.{write_profile}] in {}, a table fnox set cannot write. Change it with fnox edit.",
                    source.display()
                )));
            }
            if redirect {
                target = source.clone();
            }
        }

        // A profile file is written through its top-level `[secrets]`, which
        // belongs to that file's profile, so another profile's value would
        // replace it
        if let Some(owner) = config::profile_name_from_file(&target)
            && owner != write_profile
        {
            return Err(FnoxError::Config(format!(
                "{} holds profile {owner}'s secrets, so saving {key} for profile {write_profile} there would change {owner}. Use another config file.",
                target.display()
            )));
        }

        // Refuse a value the secret's `json_path` or `line` can't be read from
        let read = config.get_secrets(&profile_stack)?.shift_remove(&key);
        for secret in read.iter().chain(existing) {
            apply_post_processing(value.clone(), secret)?;
        }

        // Kept for the daemon, which must be told even if reloading fails
        let before = config.clone();
        let stored = SetCommand::with_value(&key, value.clone())
            .store_at(config, &profile_stack, Some(&write_profile), &target, false)
            .await;
        let stored = match stored {
            Err(error) if !changed_something(&error) => return Err(error),
            stored => stored,
        };

        // The value is stored from here on, so later failures are warnings: an
        // error would invite saving it again
        let cleared = crate::daemon::clear_everywhere(&context, &before)
            .await
            .err()
            .map(|e| format!("Saved {key}, but a daemon may serve the old value: {e}"));
        let stored = match stored {
            Ok(stored) => stored,
            // The value may be stored, so this is not a failure to retry blindly
            Err(error) => {
                let failed = match &error {
                    FnoxError::RemoteWriteNotRecorded {
                        provider, source, ..
                    } => format!(
                        "Stored {key} in provider {provider}, but failed to update the config: {}",
                        describe(source)
                    ),
                    error => format!("Failed to save {key} cleanly: {}", describe(error)),
                };
                return Ok(Saved {
                    config: None,
                    summary: String::new(),
                    daemon_stale: cleared.is_some(),
                    warning: Some(
                        std::iter::once(failed)
                            .chain(cleared)
                            .collect::<Vec<_>>()
                            .join("\n"),
                    ),
                });
            }
        };
        let reminder = stored.expires_reminder(&key, &target);
        let written = Written {
            key,
            profile_stack,
            write_profile,
            target,
            secret: stored.secret,
        };
        let mut saved = written.read_back(&context).unwrap_or_else(|e| Saved {
            config: None,
            summary: String::new(),
            daemon_stale: false,
            warning: Some(format!(
                "Saved {} to {}, but failed to reload the config: {}",
                written.key,
                written.target.display(),
                describe(&e)
            )),
        });
        saved.daemon_stale = cleared.is_some();
        let warnings: Vec<String> = cleared
            .into_iter()
            .chain(saved.warning.take())
            .chain(reminder)
            .collect();
        saved.warning = (!warnings.is_empty()).then(|| warnings.join("\n"));
        Ok(saved)
    }
}

/// Whether a failed write left the new value somewhere
fn changed_something(error: &FnoxError) -> bool {
    matches!(
        error,
        FnoxError::RemoteWriteNotRecorded { .. } | FnoxError::SourceNotRestored { .. }
    )
}

/// What [`SaveRequest::run`] wrote
struct Written {
    key: String,
    profile_stack: Vec<String>,
    write_profile: String,
    target: PathBuf,
    secret: SecretConfig,
}

impl Written {
    /// Load the config back and check what the active profiles now read
    fn read_back(&self, context: &ResolveContext) -> Result<Saved> {
        let Self {
            key,
            profile_stack,
            write_profile,
            target,
            secret: written,
        } = self;
        let config = Config::load_smart_for_profiles(&context.config, profile_stack)?;

        let write_stack = std::slice::from_ref(write_profile);
        let effective = config.get_secrets(profile_stack)?.shift_remove(key);
        let own = config.get_secret(write_stack, key)?;
        let in_use = effective.as_ref().filter(|secret| {
            secret
                .source_path
                .as_ref()
                .is_some_and(|source| same_file(source, target))
                // Not another profile's entry in the same file
                && own.is_some_and(|own| {
                    own.source_is_profile == secret.source_is_profile
                        && own.source_profile == secret.source_profile
                })
                && secret.value() == written.value()
                && secret.provider() == written.provider()
        });
        let writer = config.get_providers(write_stack)?;
        let provider = written.provider();
        // Active profiles may define the provider differently, and so read from
        // somewhere the value was not written
        let redefined = match provider {
            Some(name) => {
                let definition = |providers: &IndexMap<String, ProviderConfig>| {
                    providers.get(name).map(serde_json::to_value).transpose()
                };
                definition(&writer)? != definition(&config.get_providers(profile_stack)?)?
            }
            None => false,
        };
        let mut warning = in_use.is_none().then(|| {
            let reader = match effective
                .as_ref()
                .and_then(|secret| secret.source_path.as_ref())
            {
                Some(source) => format!("read {key} from another entry in {}", source.display()),
                None => format!("do not read {key} from it"),
            };
            format!(
                "Saved {key} to {} (profile {write_profile}), but the active profiles {reader}",
                target.display()
            )
        });

        if warning.is_none()
            && redefined
            && let Some(name) = provider
        {
            warning = Some(format!(
                "Saved {key} to {} (profile {write_profile}), but the active profiles define provider {name} differently",
                target.display()
            ));
        }

        let plain_text = match provider {
            Some(name) => matches!(writer.get(name), Some(ProviderConfig::Plain { .. })),
            None => true,
        };
        let mut summary = format!("Saved {key} to {}", target.display());
        if write_profile != "default" {
            summary.push_str(&format!(" (profile {write_profile})"));
        }
        if plain_text {
            summary.push_str(" in plain text");
        }

        Ok(Saved {
            config: Some(config),
            summary,
            warning,
            daemon_stale: false,
        })
    }
}

/// The message to show for a failed save. A validation error only counts its
/// issues when displayed, so list them.
pub(super) fn describe(error: &FnoxError) -> String {
    match error {
        FnoxError::ConfigValidationFailed { issues } => issues
            .iter()
            .map(|issue| issue.message.as_str())
            .collect::<Vec<_>>()
            .join("; "),
        error => error.to_string(),
    }
}

/// Whether the entry `write_profile` reads for `key` is that profile's own,
/// rather than one it inherits from top-level `[secrets]` or another profile.
/// Writing the profile's table in a lower file would not override its own.
pub(super) fn in_write_layer(config: &Config, write_profile: &str, key: &str) -> bool {
    write_profile == "default"
        || config
            .profiles
            .get(write_profile)
            .is_some_and(|profile| profile.secrets.contains_key(key))
}

/// Whether writing `key` for `write_profile` into `source` replaces `secret`.
/// A profile file is written through its top-level `[secrets]`, which holds
/// only that file's own profile.
fn can_update(
    source: &Path,
    secret: &SecretConfig,
    write_profile: &str,
    key: &str,
) -> Result<bool> {
    if !secret.source_is_profile || !config::is_profile_file(source) {
        return Ok(true);
    }
    Ok(
        config::profile_name_from_file(source).as_deref() == Some(write_profile)
            && Config::target_has_secret(key, write_profile, source)?,
    )
}

/// Whether `source` and `target` are config files of one directory and `source`
/// takes precedence
fn overrides(source: &Path, target: &Path, profiles: &[String]) -> bool {
    matches!(ranks(source, target, profiles), (Some(s), Some(t)) if s > t)
}

/// Where `source` and `target` come in the load order of the config files of
/// `target`'s directory; `None` for a file that is not one of them
pub(super) fn ranks(
    source: &Path,
    target: &Path,
    profiles: &[String],
) -> (Option<usize>, Option<usize>) {
    let Some(mut dir) = target.parent() else {
        return (None, None);
    };
    if dir.ends_with(".config") {
        dir = dir.parent().unwrap_or(dir);
    }
    let names = config::all_config_filenames(profiles);
    let rank = |path: &Path| names.iter().position(|name| dir.join(name) == path);
    (rank(source), rank(target))
}

pub(super) fn same_file(a: &Path, b: &Path) -> bool {
    a == b
        || std::fs::canonicalize(a)
            .ok()
            .zip(std::fs::canonicalize(b).ok())
            .is_some_and(|(a, b)| a == b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_file_overrides_the_default_target() {
        let profiles = vec!["staging".to_string()];
        let dir = Path::new("/project");

        assert!(overrides(
            &dir.join("fnox.local.toml"),
            &dir.join("fnox.toml"),
            &profiles
        ));
        assert!(overrides(
            &dir.join("fnox.staging.toml"),
            &dir.join(".config/fnox.toml"),
            &profiles
        ));
        assert!(!overrides(
            &dir.join("fnox.toml"),
            &dir.join("fnox.staging.toml"),
            &profiles
        ));
    }

    #[test]
    fn a_profile_files_table_for_another_profile_cannot_be_updated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fnox.prod.toml");
        std::fs::write(
            &path,
            "[secrets]\nKEY = { default = \"prod\" }\n\n[profiles.staging.secrets]\nKEY = { default = \"staging\" }\n",
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        let entry = |profile: &str| &config.profiles[profile].secrets["KEY"];

        assert!(can_update(&path, entry("prod"), "prod", "KEY").unwrap());
        assert!(!can_update(&path, entry("staging"), "staging", "KEY").unwrap());
    }

    #[test]
    fn files_of_other_directories_do_not_override_the_target() {
        assert!(!overrides(
            Path::new("/fnox.local.toml"),
            Path::new("/project/fnox.toml"),
            &[]
        ));
    }
}
