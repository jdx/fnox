//! Deleting a secret from the dashboard, through the `fnox remove` write path

use std::path::{Path, PathBuf};

use crate::commands::remove::{check_target, remove_at};
use crate::commands::set::local_target_path;
use crate::config::{self, Config, SecretConfig};
use crate::daemon::ResolveContext;
use crate::error::{FnoxError, Result};
use crate::tui::save::{describe, in_write_layer, ranks, same_file};

/// A secret to delete, with what decides which entry that is
pub(super) struct DeleteRequest {
    pub context: ResolveContext,
    pub profile_stack: Vec<String>,
    /// `--write-profile`
    pub write_profile: Option<String>,
    /// `--walk-up`
    pub walk_up: bool,
    pub key: String,
}

/// The entry a [`DeleteRequest`] removes
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletePlan {
    pub key: String,
    pub write_profile: String,
    pub target: PathBuf,
    /// Whether the entry is in the file's top-level `[secrets]`, rather than
    /// its table for the profile
    pub root_table: bool,
}

/// The outcome of a [`DeleteRequest`]
#[derive(Debug)]
pub struct Deleted {
    /// The config as loaded from disk after the delete, unless that failed
    pub config: Option<Config>,
    /// What to tell the user
    pub summary: String,
    /// Set when the entry was deleted but something still needs attention,
    /// such as another entry that now applies
    pub warning: Option<String>,
    /// A daemon could not be cleared, so its cache may predate this delete
    pub daemon_stale: bool,
}

impl DeleteRequest {
    /// Find the entry to delete, failing if there is none where `fnox remove`
    /// would look
    pub(super) fn plan(&self) -> Result<DeletePlan> {
        self.plan_in(&self.load()?)
    }

    fn load(&self) -> Result<Config> {
        Config::load_smart_for_profiles(&self.context.config, &self.profile_stack)
    }

    fn plan_in(&self, config: &Config) -> Result<DeletePlan> {
        let key = &self.key;
        let write_profile =
            Config::resolve_write_profile(&self.profile_stack, self.write_profile.as_deref())?;
        config.validate_profiles(&self.profile_stack, Some(&write_profile))?;

        // A `--write-profile` outside the viewed profiles may have files of its
        // own, so look for its entry with those loaded too
        let mut write_view = self.profile_stack.clone();
        let wider;
        let write_config = if write_view.contains(&write_profile) {
            config
        } else {
            write_view.push(write_profile.clone());
            wider = Config::load_smart_for_profiles(&self.context.config, &write_view)?;
            &wider
        };
        // Inherited profiles load files of their own, which can hold the entry
        let loaded_profiles = write_config.resolve_profiles(&write_view)?;
        let mut target = local_target_path(
            &self.context.config,
            &self.profile_stack,
            Some(&write_profile),
            self.walk_up,
        )?;
        // The write profile's entry may be in another config file of the same
        // directory than the one `fnox remove` picks, such as `fnox.local.toml`.
        // Delete the entry that is in use.
        if self.context.config == Path::new(config::DEFAULT_CONFIG_FILENAME)
            && let Some(secret) =
                write_config.get_secret(std::slice::from_ref(&write_profile), key)?
            && let Some(source) = &secret.source_path
            && in_write_layer(write_config, &write_profile, key)
            && ranks(source, &target, &loaded_profiles).0.is_some()
        {
            target = source.clone();
        }

        match check_target(key, &write_profile, &target) {
            Ok(()) => {
                // The target's entry may be hidden, such as by an import of a
                // file that overrides it. Deleting it would remove a fallback
                // and leave the entry in use.
                if let Some((source, profile)) =
                    overriding(write_config, &write_profile, key, &target)?
                {
                    return Err(FnoxError::Config(format!(
                        "{key} is inherited. {} It is defined in {} (profile {profile}), which overrides the entry in {}.",
                        how_to_delete(key, source, profile),
                        source.display(),
                        target.display(),
                    )));
                }
                let root_table = Config::removes_from_root_secrets(key, &write_profile, &target)?;
                Ok(DeletePlan {
                    key: key.clone(),
                    write_profile,
                    target,
                    root_table,
                })
            }
            Err(
                error @ (FnoxError::SecretNotFound { .. } | FnoxError::ConfigFileNotFound { .. }),
            ) => {
                // Say where the entry the dashboard shows comes from
                let shown = config.get_secrets(&self.profile_stack)?.shift_remove(key);
                match shown.as_ref().and_then(origin) {
                    // What to do comes first: long paths can push the end of the
                    // message out of the popup
                    Some((source, profile)) => Err(FnoxError::Config(format!(
                        "{key} is inherited. {} It is defined in {} (profile {profile}); {} has no entry for it in profile {write_profile}.",
                        how_to_delete(key, source, profile),
                        source.display(),
                        target.display(),
                    ))),
                    None => Err(error),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// Delete the `confirmed` entry as `fnox remove KEY` would, then load the
    /// config back
    pub(super) async fn run(self, confirmed: DeletePlan) -> Result<Deleted> {
        // Planned again, since the files may have changed during confirmation.
        // The config is kept for the daemon, which must be told even if
        // reloading fails.
        let before = self.load()?;
        let plan = self.plan_in(&before)?;
        if plan != confirmed {
            return Err(FnoxError::Config(format!(
                "Nothing was deleted: the files changed, and the entry in use is no longer the one you confirmed. It is now in {} (profile {}). Press d to confirm again.",
                plan.target.display(),
                plan.write_profile,
            )));
        }
        remove_at(&plan.key, &plan.write_profile, &plan.target)?;

        // The entry is gone from here on, so later failures are warnings
        let cleared = crate::daemon::clear_everywhere(&self.context, &before)
            .await
            .err()
            .map(|e| {
                format!(
                    "Deleted {}, but a daemon may serve the old value: {e}",
                    plan.key
                )
            });
        let mut deleted = self.read_back(&plan).unwrap_or_else(|e| Deleted {
            config: None,
            summary: String::new(),
            daemon_stale: false,
            warning: Some(format!(
                "Deleted {} from {}, but failed to reload the config: {}",
                plan.key,
                plan.target.display(),
                describe(&e)
            )),
        });
        deleted.daemon_stale = cleared.is_some();
        let warnings: Vec<String> = cleared.into_iter().chain(deleted.warning.take()).collect();
        deleted.warning = (!warnings.is_empty()).then(|| warnings.join("\n"));
        Ok(deleted)
    }

    /// Load the config back and check whether the active profiles still read
    /// the key
    fn read_back(&self, plan: &DeletePlan) -> Result<Deleted> {
        let config = self.load()?;
        let mut summary = format!("Deleted {} from {}", plan.key, plan.target.display());
        if plan.write_profile != "default" {
            summary.push_str(&format!(" (profile {})", plan.write_profile));
        }
        let remaining = config
            .get_secrets(&self.profile_stack)?
            .shift_remove(&plan.key);
        let warning = remaining.map(|secret| match origin(&secret) {
            Some((source, profile)) => format!(
                "{summary}, but the active profiles still read it from {} (profile {profile})",
                source.display()
            ),
            None => format!("{summary}, but the active profiles still define it"),
        });

        Ok(Deleted {
            config: Some(config),
            summary,
            warning,
            daemon_stale: false,
        })
    }
}

/// Where `write_profile` reads its own entry for `key`, if that is not
/// `target`, which has an entry too
fn overriding<'a>(
    config: &'a Config,
    write_profile: &str,
    key: &str,
    target: &Path,
) -> Result<Option<(&'a Path, &'a str)>> {
    if !in_write_layer(config, write_profile, key) {
        return Ok(None);
    }
    let secret = config.get_secret(&[write_profile.to_string()], key)?;
    Ok(secret
        .and_then(origin)
        .filter(|(source, _)| !same_file(source, target)))
}

/// The file and profile that define a loaded secret
fn origin(secret: &SecretConfig) -> Option<(&Path, &str)> {
    let source = secret.source_path.as_deref()?;
    let profile = secret.source_profile.as_deref().unwrap_or("default");
    Some((source, profile))
}

/// How to delete an entry that is out of the dashboard's reach
fn how_to_delete(key: &str, source: &Path, profile: &str) -> String {
    if source == Config::global_config_path() {
        // `-P` even for `default`, which `FNOX_PROFILE` would otherwise replace
        format!("To delete it for every project, run: fnox -P {profile} remove {key} --global")
    } else {
        "Delete it where it is defined.".to_string()
    }
}
