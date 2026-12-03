//! Saving a value entered in the dashboard, through the `fnox set` write path

use std::path::{Path, PathBuf};

use crate::commands::set::{SetCommand, local_target_path, secret_belongs_to_target};
use crate::config::{self, Config, ProviderConfig};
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
    /// The config as loaded from disk after the write
    pub config: Config,
    /// The value the active profiles now read for the key, if they read the
    /// one just written
    pub value: Option<String>,
    /// What to tell the user
    pub summary: String,
    /// Set when the value was written but something still needs attention
    pub warning: Option<String>,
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
        let config = Config::load_smart(&context.config)?;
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
        // `fnox set` would pick a file that an existing definition overrides,
        // such as `fnox.toml` under `fnox.local.toml`. Update that definition
        // instead, so the edit takes effect and keeps its settings.
        if context.config == Path::new(config::DEFAULT_CONFIG_FILENAME)
            && let Some(secret) = existing
            && let Some(source) = &secret.source_path
            && secret_belongs_to_target(secret, source, &write_profile)
            && overrides(source, &target, &profile_stack)
        {
            target = source.clone();
        }

        // Refuse a value the secret's `json_path` or `line` can't be read from
        let read = config.get_secrets(&profile_stack)?.shift_remove(&key);
        for secret in read.iter().chain(existing) {
            apply_post_processing(value.clone(), secret)?;
        }

        let stored = SetCommand::with_value(&key, value.clone())
            .store_at(config, &profile_stack, Some(&write_profile), &target, false)
            .await?;

        // The value is on disk from here on, so later failures are warnings
        let config = Config::load_smart(&context.config).map_err(|e| {
            FnoxError::Config(format!(
                "Wrote {}, but failed to reload the config: {e}",
                target.display()
            ))
        })?;
        let mut warning =
            crate::daemon::refresh_with_context(&context, &config, std::slice::from_ref(&key))
                .await
                .err()
                .map(|e| format!("Saved {key}, but the daemon may serve the old value: {e}"));

        let effective = config.get_secrets(&profile_stack)?.shift_remove(&key);
        let in_use = effective.as_ref().filter(|secret| {
            secret.source_path.as_ref().is_some_and(|source| {
                same_file(source, &target)
                    && secret_belongs_to_target(secret, source, &write_profile)
            })
        });
        let value = match in_use {
            Some(secret) => Some(apply_post_processing(value, secret)?),
            None => {
                let reader = match effective.and_then(|secret| secret.source_path) {
                    Some(source) => {
                        format!("read {key} from another entry in {}", source.display())
                    }
                    None => format!("do not read {key} from it"),
                };
                warning = Some(format!(
                    "Saved {key} to {} (profile {write_profile}), but the active profiles {reader}",
                    target.display()
                ));
                None
            }
        };

        let plain_text = match stored.secret.provider() {
            Some(name) => matches!(
                config.get_providers(write_stack)?.get(name),
                Some(ProviderConfig::Plain { .. })
            ),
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
            config,
            value,
            summary,
            warning,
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

/// Whether `source` and `target` are config files of one directory and `source`
/// takes precedence
fn overrides(source: &Path, target: &Path, profiles: &[String]) -> bool {
    let Some(mut dir) = target.parent() else {
        return false;
    };
    if dir.ends_with(".config") {
        dir = dir.parent().unwrap_or(dir);
    }
    let names = config::all_config_filenames(profiles);
    let rank = |path: &Path| names.iter().position(|name| dir.join(name) == path);
    matches!((rank(source), rank(target)), (Some(s), Some(t)) if s > t)
}

fn same_file(a: &Path, b: &PathBuf) -> bool {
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
    fn files_of_other_directories_do_not_override_the_target() {
        assert!(!overrides(
            Path::new("/fnox.local.toml"),
            Path::new("/project/fnox.toml"),
            &[]
        ));
    }
}
