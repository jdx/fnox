use crate::commands::Cli;
use crate::config::{Config, SecretConfig};
use crate::error::Result;
use chrono::NaiveDate;
use fnox_core::expiry::ExpiryStatus;
use indexmap::IndexMap;
use tabled::settings::{
    Color, Format, Modify, Remove, Style, Width,
    location::ByColumnName,
    object::{Columns, Rows},
};
use tabled::{Table, Tabled};

/// List the secrets defined for the active profile
///
/// Prints a table of the secrets in the merged config: each key, where its value
/// comes from (a provider, a stored value, a default, or the environment), the
/// provider key, and the description. Nothing is resolved unless you pass
/// `--values`. The list covers secrets declared in fnox config, not every item
/// in a remote vault.
#[derive(Debug, usage_rs::Args)]
#[usage(alias("ls", "secrets"))]
#[usage(
    example("fnox list", header = "List secrets"),
    example("fnox list --sources", header = "Show which file defines each secret"),
    example("fnox -P production list", header = "List another profile's secrets"),
    example("fnox list --values", header = "Resolve and show values"),
    example("fnox list --due", header = "Show the secrets to renew, soonest first"),
    after_long_help = "See also:\n- Config files: https://fnox.jdx.dev/guide/config-files"
)]
pub struct ListCommand {
    /// Show provider keys in full instead of truncating them at 40 characters
    #[usage(short, long)]
    pub full: bool,

    /// Add a column with the config file that defines each secret
    #[usage(short, long)]
    pub sources: bool,

    /// Resolve and show each secret's value
    #[usage(short = 'V', long)]
    pub values: bool,

    /// Output secret keys for shell completion (one per line)
    #[usage(long, hide)]
    pub complete: bool,

    /// Show only secrets whose `expires` date is due, soonest first
    ///
    /// A secret is due from `expires_warn_days` before its date, 14 unless the
    /// secret or the config sets it, and stays due once the date has passed.
    /// Secrets whose old value still has to be revoked are shown as well.
    #[usage(long)]
    pub due: bool,
}

/// What `expires` dates are compared against
#[derive(Clone, Copy)]
struct Due<'a> {
    today: NaiveDate,
    config: &'a Config,
    /// The `--config` value, for the commands that are suggested
    config_path: &'a std::path::Path,
}

impl Due<'_> {
    /// Where the secret stands relative to its `expires` date, if it has one
    fn status(self, secret: &SecretConfig) -> Option<ExpiryStatus> {
        secret
            .expires
            .map(|expires| expires.status(self.today, self.config.expires_warn_days(secret)))
    }
}

/// The secret's `expires` date, with how far away it is once it is due
fn expires_cell(secret_config: &SecretConfig, due: Due<'_>) -> String {
    let (Some(expires), Some(status)) = (secret_config.expires, due.status(secret_config)) else {
        return String::new();
    };
    match status {
        ExpiryStatus::Later { .. } => expires.to_string(),
        ExpiryStatus::Expired { .. } => format!("{expires} (expired)"),
        ExpiryStatus::Today => format!("{expires} (today)"),
        ExpiryStatus::Soon { days_left: 1 } => format!("{expires} (tomorrow)"),
        ExpiryStatus::Soon { days_left } => format!("{expires} (in {days_left} days)"),
    }
}

#[derive(Debug, Tabled)]
struct SecretRow {
    #[tabled(rename = "Key")]
    key: String,
    #[tabled(rename = "Type")]
    source_type: String,
    #[tabled(rename = "Provider Key")]
    provider_key: String,
    #[tabled(rename = "URL")]
    url: String,
    #[tabled(rename = "Expires")]
    expires: String,
    #[tabled(rename = "Description")]
    description: String,
}

#[derive(Debug, Tabled)]
struct SecretRowWithSources {
    #[tabled(rename = "Key")]
    key: String,
    #[tabled(rename = "Type")]
    source_type: String,
    #[tabled(rename = "Source File")]
    source_file: String,
    #[tabled(rename = "Provider Key")]
    provider_key: String,
    #[tabled(rename = "URL")]
    url: String,
    #[tabled(rename = "Expires")]
    expires: String,
    #[tabled(rename = "Description")]
    description: String,
}

#[derive(Debug, Tabled)]
struct SecretRowWithValues {
    #[tabled(rename = "Key")]
    key: String,
    #[tabled(rename = "Type")]
    source_type: String,
    #[tabled(rename = "Provider Key")]
    provider_key: String,
    #[tabled(rename = "URL")]
    url: String,
    #[tabled(rename = "Expires")]
    expires: String,
    #[tabled(rename = "Description")]
    description: String,
    #[tabled(rename = "Value")]
    value: String,
}

#[derive(Debug, Tabled)]
struct SecretRowWithValuesAndSources {
    #[tabled(rename = "Key")]
    key: String,
    #[tabled(rename = "Type")]
    source_type: String,
    #[tabled(rename = "Source File")]
    source_file: String,
    #[tabled(rename = "Provider Key")]
    provider_key: String,
    #[tabled(rename = "URL")]
    url: String,
    #[tabled(rename = "Expires")]
    expires: String,
    #[tabled(rename = "Description")]
    description: String,
    #[tabled(rename = "Value")]
    value: String,
}

impl ListCommand {
    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        let profile = Config::get_profiles(cli.profile.as_slice());
        tracing::debug!(
            "Listing secrets in profiles '{}'",
            Config::display_profiles(&profile)
        );

        // Get the profile secrets
        let profile_secrets = config.get_secrets(&profile)?;

        if profile_secrets.is_empty() {
            if !self.complete {
                println!(
                    "No secrets defined in profiles '{}'",
                    Config::display_profiles(&profile)
                );
            }
            return Ok(());
        }

        let due = Due {
            today: fnox_core::expiry::today(),
            config: &config,
            config_path: &cli.config,
        };

        // Preserve insertion order from IndexMap
        let mut keys: Vec<_> = profile_secrets.keys().collect();
        if self.due {
            keys.retain(|key| {
                let secret = &profile_secrets[*key];
                secret.revoke_old || due.status(secret).is_some_and(ExpiryStatus::is_due)
            });
            keys.sort_by_key(|key| profile_secrets[*key].expires);
        }

        // Handle completion mode
        if self.complete {
            for key in keys {
                println!("{}", key);
            }
            return Ok(());
        }

        if keys.is_empty() {
            println!(
                "No secrets are due in profiles '{}'",
                Config::display_profiles(&profile)
            );
            return Ok(());
        }

        // Resolve secrets if values are requested, and with `--due` only the
        // ones shown and what they depend on
        let resolved_values = if self.values {
            let to_resolve = if self.due {
                let roots: Vec<String> = keys.iter().map(|key| (*key).clone()).collect();
                crate::secret_resolver::dependency_closure(
                    &config,
                    &profile,
                    &profile_secrets,
                    &roots,
                )?
            } else {
                profile_secrets.clone()
            };
            Some(
                crate::daemon::resolve_batch(
                    cli,
                    &config,
                    &profile,
                    &to_resolve,
                    crate::daemon::Purpose::ListValues,
                    true,
                )
                .await?,
            )
        } else {
            None
        };

        if self.values && self.sources {
            self.display_with_values_and_sources(
                &keys,
                &profile_secrets,
                due,
                resolved_values.as_ref().unwrap(),
            )?;
        } else if self.values {
            self.display_with_values(
                &keys,
                &profile_secrets,
                due,
                resolved_values.as_ref().unwrap(),
            )?;
        } else if self.sources {
            self.display_with_sources(&keys, &profile_secrets, due)?;
        } else {
            self.display_basic(&keys, &profile_secrets, due)?;
        }

        Ok(())
    }

    fn get_source_type_and_provider_key(&self, secret_config: &SecretConfig) -> (String, String) {
        let (base_type, provider_key) = if let Some(provider) = secret_config.provider() {
            let pk = secret_config.value().unwrap_or("");
            let pk_display = if secret_config.provider_without_value() {
                "(missing value)".to_string()
            } else if !self.full && pk.len() > 40 {
                format!("{}...", &pk[..37])
            } else {
                pk.to_string()
            };
            (format!("provider ({})", provider), pk_display)
        } else if secret_config.value().is_some() {
            ("stored value".to_string(), String::new())
        } else if secret_config.default.is_some() {
            ("default value".to_string(), String::new())
        } else {
            ("env var".to_string(), String::new())
        };

        let source_type = if secret_config.as_file {
            format!("{} [file]", base_type)
        } else {
            base_type
        };

        (source_type, provider_key)
    }

    fn display_basic(
        &self,
        keys: &[&String],
        profile_secrets: &IndexMap<String, SecretConfig>,
        due: Due<'_>,
    ) -> Result<()> {
        let mut rows = Vec::new();
        for key in keys {
            let secret_config = &profile_secrets[*key];
            let (source_type, provider_key_str) =
                self.get_source_type_and_provider_key(secret_config);
            let description_str = secret_config
                .description
                .as_deref()
                .unwrap_or("")
                .to_string();

            rows.push(SecretRow {
                key: (*key).clone(),
                source_type,
                provider_key: provider_key_str,
                url: secret_config.url.clone().unwrap_or_default(),
                expires: expires_cell(secret_config, due),
                description: description_str,
            });
        }

        self.display_table(rows, keys, profile_secrets, due)
    }

    fn display_with_sources(
        &self,
        keys: &[&String],
        profile_secrets: &IndexMap<String, SecretConfig>,
        due: Due<'_>,
    ) -> Result<()> {
        let mut rows = Vec::new();
        for key in keys {
            let secret_config = &profile_secrets[*key];
            let (source_type, provider_key_str) =
                self.get_source_type_and_provider_key(secret_config);
            let description_str = secret_config
                .description
                .as_deref()
                .unwrap_or("")
                .to_string();
            let source_file = secret_config
                .source_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".to_string());

            rows.push(SecretRowWithSources {
                key: (*key).clone(),
                source_type,
                source_file,
                provider_key: provider_key_str,
                url: secret_config.url.clone().unwrap_or_default(),
                expires: expires_cell(secret_config, due),
                description: description_str,
            });
        }

        self.display_table(rows, keys, profile_secrets, due)
    }

    fn display_with_values(
        &self,
        keys: &[&String],
        profile_secrets: &IndexMap<String, SecretConfig>,
        due: Due<'_>,
        resolved_values: &IndexMap<String, Option<String>>,
    ) -> Result<()> {
        let mut rows = Vec::new();
        for key in keys {
            let secret_config = &profile_secrets[*key];
            let (source_type, provider_key_str) =
                self.get_source_type_and_provider_key(secret_config);
            let description_str = secret_config
                .description
                .as_deref()
                .unwrap_or("")
                .to_string();

            // Use the resolved value if available, otherwise show placeholder
            let value_str = resolved_values
                .get(*key)
                .and_then(|v| v.as_ref())
                .cloned()
                .unwrap_or_else(|| "<not available>".to_string());

            rows.push(SecretRowWithValues {
                key: (*key).clone(),
                source_type,
                provider_key: provider_key_str,
                url: secret_config.url.clone().unwrap_or_default(),
                expires: expires_cell(secret_config, due),
                description: description_str,
                value: value_str,
            });
        }

        self.display_table(rows, keys, profile_secrets, due)
    }

    fn display_with_values_and_sources(
        &self,
        keys: &[&String],
        profile_secrets: &IndexMap<String, SecretConfig>,
        due: Due<'_>,
        resolved_values: &IndexMap<String, Option<String>>,
    ) -> Result<()> {
        let mut rows = Vec::new();
        for key in keys {
            let secret_config = &profile_secrets[*key];
            let (source_type, provider_key_str) =
                self.get_source_type_and_provider_key(secret_config);
            let description_str = secret_config
                .description
                .as_deref()
                .unwrap_or("")
                .to_string();
            let source_file = secret_config
                .source_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "unknown".to_string());

            // Use the resolved value if available, otherwise show placeholder
            let value_str = resolved_values
                .get(*key)
                .and_then(|v| v.as_ref())
                .cloned()
                .unwrap_or_else(|| "<not available>".to_string());

            rows.push(SecretRowWithValuesAndSources {
                key: (*key).clone(),
                source_type,
                source_file,
                provider_key: provider_key_str,
                url: secret_config.url.clone().unwrap_or_default(),
                expires: expires_cell(secret_config, due),
                description: description_str,
                value: value_str,
            });
        }

        self.display_table(rows, keys, profile_secrets, due)
    }

    fn display_table<T: tabled::Tabled>(
        &self,
        rows: Vec<T>,
        keys: &[&String],
        profile_secrets: &IndexMap<String, SecretConfig>,
        due: Due<'_>,
    ) -> Result<()> {
        let mut table = Table::new(rows);
        table.with(Style::empty());
        // Only show the URL and Expires columns when some secret records one
        if !keys.iter().any(|k| profile_secrets[*k].url.is_some()) {
            table.with(Remove::column(ByColumnName::new("URL")));
        }
        if !keys.iter().any(|k| profile_secrets[*k].expires.is_some()) {
            table.with(Remove::column(ByColumnName::new("Expires")));
        }

        // Apply colors only if enabled
        if console::colors_enabled() {
            table.with(
                Modify::new(Rows::first())
                    .with(Color::FG_BRIGHT_BLUE)
                    .with(Format::content(|s| format!("\x1b[1m{}\x1b[0m", s))),
            );
        }

        if !self.full {
            // Apply width constraints for description and provider key columns
            table.with(Modify::new(Columns::last()).with(Width::wrap(40)));
        }

        println!("{}", table);

        // The table shows the date; say what to do about the ones that are due
        for key in keys {
            let entry = &profile_secrets[*key];
            let flags =
                fnox_core::expiry::entry_flags(due.config_path, entry.source_profile.as_deref());
            if let Some((_, message)) = fnox_core::expiry::warning(
                key,
                entry.expires,
                entry.renewal_url().as_deref(),
                &flags,
                entry.has_value() && entry.renew.is_none(),
                due.today,
                due.config.expires_warn_days(entry),
            ) {
                eprintln!("{} {}", console::style("warning:").yellow().bold(), message);
            }
            if entry.revoke_old {
                eprintln!(
                    "{} {}",
                    console::style("warning:").yellow().bold(),
                    fnox_core::expiry::revoke_reminder(
                        key,
                        entry.revocation_url().as_deref(),
                        &flags,
                    )
                );
            }
        }
        Ok(())
    }
}
