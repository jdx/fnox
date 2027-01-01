use crate::commands::Cli;
use crate::commands::edit::EditCommand;
use crate::commands::load_read_config;
use crate::commands::push::{Plan, Write, add_entry, print_plan, push_values, validate_plan};
use crate::commands::set::{SetCommand, set_command};
use crate::config::{Config, SecretConfig};
use crate::error::{FnoxError, Result};
use crate::push_targets::{PushEntry, PushTargetConfig};
use chrono::{Months, NaiveDate};
use demand::{Confirm, Input};
use fnox_core::expiry::{Expires, command_flags, entry_flags};
use fnox_core::secret_resolver::with_read_dependencies;
use indexmap::IndexMap;
use std::collections::{BTreeMap, HashSet};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};

use crate::pending_input::uninterrupted;

/// Replace secrets that expire soon, one after the other
///
/// Without KEYS, goes through the secrets that `fnox list --due` shows. For each
/// one, fnox opens its `url` or the form configured by `renew`, asks for the new
/// value with hidden input, writes it to every target in the secret's `push`
/// field and records the new `expires` date.
/// Secrets with the same creation URL and token settings share one browser opening.
///
/// fnox stores the new value only when the secret already has a `provider` or a
/// `value`. Otherwise it goes to the push targets and no copy is kept. A secret
/// with neither is renewed by hand: fnox opens the page and asks for the new date.
///
/// Once the new value is in place, fnox asks whether the old one is revoked. Until
/// you confirm that, it sets `revoke_old = true` on the secret, and `fnox check`,
/// `fnox list` and the next `fnox renew` remind you.
///
/// With one key, the value can be piped in, which also works for values that span
/// several lines, such as private keys. `--expires` is required then.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example("fnox renew", header = "Go through every secret that is due"),
    example("fnox renew STRIPE_KEY", header = "Renew one secret, due or not"),
    example("fnox renew --dry-run", header = "Show what is due and where it goes"),
    example(
        "fnox renew STRIPE_KEY --revoked",
        header = "Confirm that the old value no longer works"
    ),
    example(
        "gpg --armor --export-secret-keys KEYID | fnox renew GPG_KEY --expires 2028-01-02",
        header = "Pipe in a value that spans several lines"
    ),
    after_long_help = "See also:\n- Renewing secrets: https://fnox.jdx.dev/guide/renew\n- Push targets: https://fnox.jdx.dev/guide/push"
)]
pub struct RenewCommand {
    /// Renew only these secrets, whether or not they are due
    keys: Vec<String>,

    /// List what would be renewed without asking for or changing anything
    #[usage(short = 'n', long)]
    dry_run: bool,

    /// Day the new values stop working, such as `2027-03-01`, instead of asking
    #[usage(long, value_name = "DATE")]
    expires: Option<String>,

    /// Record that the old values of KEYS are revoked, and change nothing else
    #[usage(long)]
    revoked: bool,
}

/// One secret to go through
struct Item {
    key: String,
    /// The effective entry, for what to show and where it is stored
    secret: SecretConfig,
    targets: Vec<PushEntry>,
    /// Whether to ask for a new value or date, not only about the old value
    renew: bool,
    file: PathBuf,
    profile: String,
    /// What decides where the value goes, as it was before the first question
    before: serde_json::Value,
}

impl Item {
    /// Whether fnox keeps the value, so a new one has to be stored too
    fn stored(&self) -> bool {
        self.secret.needs_provider()
    }
}

/// What happened to one secret
enum Outcome {
    Done,
    Skipped,
    /// Something did not work; fnox already said what
    Failed,
}

impl RenewCommand {
    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        let expires = self
            .expires
            .as_deref()
            .map(|date| date.parse::<Expires>().map_err(FnoxError::Config))
            .transpose()?;
        let profiles = Config::get_profiles(cli.profile.as_slice());
        let secrets = config.get_secrets(&profiles)?;
        let targets = config.get_targets(&profiles)?;

        if self.revoked {
            return self.confirm_revoked(cli, &secrets);
        }

        let items = self.items(cli, &config, &profiles, &secrets, &targets)?;
        if items.is_empty() {
            println!("Nothing to renew");
            return Ok(());
        }
        let plan: Plan = items
            .iter()
            .filter(|item| item.renew)
            .map(|item| (item.key.clone(), item.targets.clone()))
            .collect();
        validate_plan(&plan, &targets, &secrets)?;

        if self.dry_run {
            for item in &items {
                println!("{}: {}", console::style(&item.key).cyan(), describe(item));
                if item.renew {
                    if let Some(url) = item.secret.renewal_url() {
                        println!("  Open: {url}");
                    }
                    if let Some(instructions) = item
                        .secret
                        .renew
                        .as_ref()
                        .and_then(|renew| renew.instructions())
                    {
                        println!("{instructions}");
                    }
                }
            }
            print_plan(&plan, &targets);
            return Ok(());
        }

        if !std::io::stdin().is_terminal() {
            return self.renew_from_stdin(cli, &targets, &items, expires).await;
        }
        if fnox_core::env::is_non_interactive() {
            return Err(FnoxError::Config(
                "fnox renew asks for each value, which non-interactive mode does not allow; name one secret and pipe its value in".into(),
            ));
        }

        let mut renewed = 0;
        let mut failed = Vec::new();
        let mut opened_pages = HashSet::new();
        for (i, item) in items.iter().enumerate() {
            eprintln!(
                "\n{} {} {}",
                console::style(format!("[{}/{}]", i + 1, items.len())).dim(),
                console::style(&item.key).cyan().bold(),
                describe(item)
            );
            if let Some(description) = &item.secret.description {
                eprintln!("{description}");
            }
            if item.secret.revoke_old && !ask_revoked(cli, item)? && item.renew {
                // Renewing again would lose track of the value that is still valid
                eprintln!("Skipped; revoke the old value before renewing it again");
                continue;
            }
            if !item.renew {
                continue;
            }
            if let Some(instructions) = item
                .secret
                .renew
                .as_ref()
                .and_then(|renew| renew.instructions())
            {
                eprintln!("{instructions}");
            }
            if let Some(url) = item.secret.renewal_url() {
                // R2 cannot encode token settings in its URL. Different tokens
                // still need a new form, while the two halves of one share it.
                let page = (url, item.secret.renew.as_ref());
                if !opened_pages.contains(&page) {
                    eprintln!("Opening {}", console::style(&page.0).underlined());
                    match fnox_core::browser::open_browser(&page.0) {
                        Ok(()) => {
                            opened_pages.insert(page);
                        }
                        Err(err) => tracing::debug!("Failed to open browser: {err}"),
                    }
                }
            }
            match self
                .renew_interactively(cli, &targets, item, expires)
                .await?
            {
                Outcome::Done => renewed += 1,
                Outcome::Skipped => eprintln!("Skipped"),
                Outcome::Failed => failed.push(item.key.clone()),
            }
        }
        if !plan.is_empty() {
            println!("\nRenewed {renewed} secrets");
        }
        report_failures(&failed)
    }

    /// The secrets to go through, checked before the first question is asked
    fn items(
        &self,
        cli: &Cli,
        config: &Config,
        profiles: &[String],
        secrets: &IndexMap<String, SecretConfig>,
        targets: &IndexMap<String, PushTargetConfig>,
    ) -> Result<Vec<Item>> {
        let today = fnox_core::expiry::today();
        let is_due = |secret: &SecretConfig| {
            secret.expires.is_some_and(|expires| {
                expires
                    .status(today, config.expires_warn_days(secret))
                    .is_due()
            })
        };
        let unsupported = |key: &str, secret: &SecretConfig| match unsupported(secret) {
            Some(reason) => Ok(Some(reason.to_string())),
            None => stored_elsewhere(cli, config, profiles, key, secret),
        };
        let mut selected: Vec<(&String, &SecretConfig, bool)> = Vec::new();
        if self.keys.is_empty() {
            for (key, secret) in secrets {
                let mut due = is_due(secret);
                if due && let Some(reason) = unsupported(key, secret)? {
                    eprintln!(
                        "{} skipping '{key}': {reason}",
                        console::style("warning:").yellow().bold()
                    );
                    due = false;
                }
                if due || secret.revoke_old {
                    selected.push((key, secret, due));
                }
            }
            selected.sort_by_key(|(_, secret, _)| secret.expires);
        } else {
            for key in &self.keys {
                let (key, secret) = secrets.get_key_value(key).ok_or_else(|| undefined(key))?;
                if let Some(reason) = unsupported(key, secret)? {
                    return Err(FnoxError::Config(format!("cannot renew '{key}': {reason}")));
                }
                if !selected.iter().any(|(selected, ..)| *selected == key) {
                    selected.push((key, secret, true));
                }
            }
        }

        selected
            .into_iter()
            .map(|(key, secret, renew)| {
                let mut entries = Vec::new();
                // An old value to revoke involves no target
                for entry in secret.push.iter().filter(|_| renew) {
                    add_entry(&mut entries, key, entry, targets)?;
                }
                let (file, profile) = location(key, secret)?;
                let before = snapshot(cli, config, profiles, targets, key, secret, &entries)?;
                Ok(Item {
                    key: key.clone(),
                    secret: secret.clone(),
                    targets: entries,
                    renew,
                    file,
                    profile,
                    before,
                })
            })
            .collect()
    }

    async fn renew_interactively(
        &self,
        cli: &Cli,
        targets: &IndexMap<String, PushTargetConfig>,
        item: &Item,
        expires: Option<Expires>,
    ) -> Result<Outcome> {
        // Nothing here receives a value, so it is renewed wherever it lives
        if item.targets.is_empty() && !item.stored() {
            let question = format!("Have you renewed {}?", item.key);
            if !confirm(&question)? {
                return Ok(Outcome::Skipped);
            }
            let expires = ask_expires(expires)?;
            record(item, |secret| secret.expires = expires)?;
            return Ok(Outcome::Done);
        }

        let Some(value) = ask_value(cli, item)? else {
            return Ok(Outcome::Skipped);
        };
        // Asked before anything is written, so cancelling here changes nothing
        let expires = ask_expires(expires)?;

        if !self.put(cli, targets, item, &value, expires, true).await? {
            return Ok(Outcome::Failed);
        }
        ask_revoked(cli, item)?;
        Ok(Outcome::Done)
    }

    async fn renew_from_stdin(
        &self,
        cli: &Cli,
        targets: &IndexMap<String, PushTargetConfig>,
        items: &[Item],
        expires: Option<Expires>,
    ) -> Result<()> {
        let ([item], [_]) = (items, self.keys.as_slice()) else {
            return Err(FnoxError::Config(
                "fnox renew asks for each value, which needs an interactive terminal; to pipe a value in, name one secret".into(),
            ));
        };
        let Some(expires) = expires else {
            return Err(FnoxError::Config(
                "--expires is required when the value is piped in".into(),
            ));
        };
        if item.secret.revoke_old {
            return Err(FnoxError::Config(fnox_core::expiry::revoke_reminder(
                &item.key,
                item.secret.revocation_url().as_deref(),
                &entry_flags(&cli.config, Some(&item.profile)),
            )));
        }
        if item.targets.is_empty() && !item.stored() {
            return Err(FnoxError::Config(format!(
                "'{}' has no provider and no push targets, so there is nowhere to put a value; record its new date with `{}`",
                item.key,
                set_command(&item.key, &item.profile, &item.file, &expires.to_string())
            )));
        }
        let mut value = String::new();
        std::io::stdin()
            .read_to_string(&mut value)
            .map_err(|source| FnoxError::StdinReadFailed { source })?;
        let value = value.trim();
        if value.is_empty() {
            return Err(FnoxError::Config("the piped value is empty".into()));
        }
        if !self
            .put(cli, targets, item, value, Some(expires), false)
            .await?
        {
            return report_failures(std::slice::from_ref(&item.key));
        }
        eprintln!(
            "{}",
            fnox_core::expiry::revoke_reminder(
                &item.key,
                item.secret.revocation_url().as_deref(),
                &entry_flags(&cli.config, Some(&item.profile)),
            )
        );
        Ok(())
    }

    /// Store the new value if fnox keeps this secret, push it to its targets and
    /// record the date. Returns whether every write worked.
    #[allow(clippy::too_many_arguments)]
    async fn put(
        &self,
        cli: &Cli,
        targets: &IndexMap<String, PushTargetConfig>,
        item: &Item,
        value: &str,
        expires: Option<Expires>,
        can_retry: bool,
    ) -> Result<bool> {
        let profiles = Config::get_profiles(cli.profile.as_slice());
        let current = || -> Result<(Config, serde_json::Value, Option<String>)> {
            let config = load_read_config(cli)?;
            let secrets = config.get_secrets(&profiles)?;
            let Some(secret) = secrets.get(&item.key) else {
                return Ok((config, serde_json::Value::Null, None));
            };
            let targets = config.get_targets(&profiles)?;
            let now = snapshot(
                cli,
                &config,
                &profiles,
                &targets,
                &item.key,
                secret,
                &item.targets,
            )?;
            // The snapshot leaves out the secrets that the provider uses, since
            // renewing can change those too. A changed one matters only if reads
            // now use another place than this write.
            let elsewhere = stored_elsewhere(cli, &config, &profiles, &item.key, secret)?;
            Ok((config, now, elsewhere))
        };
        // Another secret may go to the same place by now
        let check_conflicts = |config: &Config| {
            validate_plan(
                &Plan::from([(item.key.clone(), item.targets.clone())]),
                &config.get_targets(&profiles)?,
                &config.get_secrets(&profiles)?,
            )
        };
        // Prompts can stay open for long, so before each write, read the config
        // again and stop if this secret or where it goes has changed
        let read_again = || -> Result<Config> {
            let (config, now, elsewhere) = current()?;
            if now != item.before || elsewhere.is_some() {
                return Err(FnoxError::Config(format!(
                    "the config of '{}' changed while fnox was asking, so nothing more was written; run `{}` again with the value",
                    item.key,
                    command(cli, "renew", &item.key)
                )));
            }
            check_conflicts(&config)?;
            Ok(config)
        };

        if item.stored() {
            loop {
                let config = match read_again() {
                    Ok(config) => config,
                    Err(err) => return give_up(err, can_retry),
                };
                let Err(err) = store(cli, config, item, value).await else {
                    break;
                };
                if !can_retry {
                    return Err(err);
                }
                eprintln!("{} {err}", console::style("error:").red().bold());
                // Only this process has the value, as below
                if !confirm("Try to store it again?")? {
                    eprintln!(
                        "The date is unchanged; run `{}` again with the value",
                        command(cli, "renew", &item.key)
                    );
                    return Ok(false);
                }
            }
            println!(
                "{} {} stored",
                console::style("✓").green(),
                console::style(&item.key).cyan()
            );
            // Storing takes a moment, in which the config can change as well
            let (config, now, elsewhere) = match current() {
                Ok(current) => current,
                Err(err) => return give_up(err, can_retry),
            };
            if place(&now) != place(&item.before) || elsewhere.is_some() {
                let err = FnoxError::Config(format!(
                    "where '{}' is stored changed while fnox was storing it; run `{}` again with the value",
                    item.key,
                    command(cli, "renew", &item.key)
                ));
                return give_up(err, can_retry);
            }
            // The new value is safe now, whatever happens to the pushes
            record_renewed(item, expires)?;
            if routes(&now) != routes(&item.before) {
                let err = FnoxError::Config(format!(
                    "the push targets of '{}' changed while fnox was storing it; push the stored value with `{}`",
                    item.key,
                    command(cli, "push", &item.key)
                ));
                return give_up(err, can_retry);
            }
            if let Err(err) = check_conflicts(&config) {
                let err = FnoxError::Config(format!(
                    "{err}\n'{}' is stored but not pushed; after fixing this, push it with `{}`",
                    item.key,
                    command(cli, "push", &item.key)
                ));
                return give_up(err, can_retry);
            }
        }

        let mut writes: Vec<_> = item
            .targets
            .iter()
            .map(|entry| Write {
                key: &item.key,
                entry,
                value,
            })
            .collect();
        loop {
            if !item.stored()
                && let Err(err) = read_again()
            {
                return give_up(err, can_retry);
            }
            let failed = push_values(targets, &writes).await;
            if failed.is_empty() {
                break;
            }
            // Only this process has a value that fnox doesn't store, so offer to fix
            // the cause (such as an expired login) before it is gone. A stored one
            // could be replaced during the prompt, and `fnox push` reads it anew.
            if can_retry && !item.stored() && confirm("Try the failed writes again?")? {
                writes = failed;
                continue;
            }
            let hint = if item.stored() {
                format!(
                    "push the stored value with `{}`",
                    command(cli, "push", &item.key)
                )
            } else {
                format!(
                    "the date is unchanged; run `{}` again with the value",
                    command(cli, "renew", &item.key)
                )
            };
            eprintln!("Not every target has the new value; {hint}");
            return Ok(false);
        }
        if !item.stored() {
            record_renewed(item, expires)?;
        }
        Ok(true)
    }

    /// `--revoked`
    fn confirm_revoked(&self, cli: &Cli, secrets: &IndexMap<String, SecretConfig>) -> Result<()> {
        if self.keys.is_empty() {
            return Err(FnoxError::Config(
                "name the secrets whose old values are revoked".into(),
            ));
        }
        if self.dry_run || self.expires.is_some() {
            return Err(FnoxError::Config(
                "--revoked cannot be combined with --dry-run or --expires".into(),
            ));
        }
        for key in &self.keys {
            if !secrets.contains_key(key) {
                return Err(undefined(key));
            }
        }
        for key in &self.keys {
            let secret = &secrets[key];
            if !secret.revoke_old {
                println!("{key} has no old value to revoke");
                continue;
            }
            record_revoked(cli, key, secret)?;
            println!("Recorded that the old value of {key} is revoked");
        }
        Ok(())
    }
}

/// Write the new value with the provider that the secret already uses
async fn store(cli: &Cli, config: Config, item: &Item, value: &str) -> Result<()> {
    let config = EditCommand::config_for_file(cli, config, &item.file)?;
    SetCommand::with_value(&item.key, value.to_string())
        .store_at(
            config,
            std::slice::from_ref(&item.profile),
            Some(&item.profile),
            &item.file,
            true,
        )
        .await?;
    Ok(())
}

/// An error that ends this secret's renewal, but not that of the others when
/// going through several
fn give_up(err: FnoxError, interactive: bool) -> Result<bool> {
    if !interactive {
        return Err(err);
    }
    eprintln!("{} {err}", console::style("error:").red().bold());
    Ok(false)
}

/// What decides where a new value goes: the entry, its provider's settings and
/// its push targets. Leaves out `revoke_old`, which renewing itself changes.
fn snapshot(
    cli: &Cli,
    config: &Config,
    profiles: &[String],
    targets: &IndexMap<String, PushTargetConfig>,
    key: &str,
    secret: &SecretConfig,
    entries: &[PushEntry],
) -> Result<serde_json::Value> {
    let (file, profile) = location(key, secret)?;
    let write_config = EditCommand::config_for_file(cli, config.clone(), &file)?;
    let mut entry = Config::target_secret(&file, &profile, key)?;
    if let Some(entry) = &mut entry {
        entry.revoke_old = false;
    }
    let providers = if secret.needs_provider() {
        (
            provider_settings(config, profiles, secret)?,
            provider_settings(&write_config, std::slice::from_ref(&profile), secret)?,
        )
    } else {
        (None, None)
    };
    let targets: Vec<_> = entries.iter().map(|e| targets.get(e.target())).collect();
    serde_json::to_value((&file, &profile, entry, providers, targets))
        .map_err(|err| FnoxError::Config(format!("Failed to read secret '{key}': {err}")))
}

/// The parts of a `snapshot` that decide where the value is stored: the file and
/// profile of the entry, and the provider with its settings
fn place(snapshot: &serde_json::Value) -> [&serde_json::Value; 3] {
    [&snapshot[0], &snapshot[1], &snapshot[3]]
}

/// The part of a `snapshot` that decides where the value is pushed
fn routes(snapshot: &serde_json::Value) -> (&serde_json::Value, &serde_json::Value) {
    (&snapshot[2]["push"], &snapshot[4])
}

/// The provider and its settings that `profiles` use for the secret's value
fn provider_settings(
    config: &Config,
    profiles: &[String],
    secret: &SecretConfig,
) -> Result<Option<(String, serde_json::Value)>> {
    let name = match secret.provider() {
        Some(name) => name.to_string(),
        None => match config.get_default_provider(profiles)? {
            Some(name) => name,
            None => return Ok(None),
        },
    };
    Ok(config
        .provider_settings(profiles, &name)?
        .map(|settings| (name, settings)))
}

/// Everything that decides which place the secret's provider reads: its
/// settings, the secrets that they refer to or that supply its environment, and
/// whatever reading those needs in turn
fn provider_chain(
    config: &Config,
    profiles: &[String],
    key: &str,
    secret: &SecretConfig,
) -> Result<BTreeMap<String, serde_json::Value>> {
    let secrets = config.get_secrets(profiles)?;
    let mut chain = BTreeMap::new();
    let mut needed = IndexMap::from([(key.to_string(), secret.clone())]);
    loop {
        needed = with_read_dependencies(config, profiles, &needed, &|_| false);
        let mut names = Vec::new();
        for (name, secret) in &needed {
            if chain.contains_key(name) {
                continue;
            }
            let provider = if secret.needs_provider() {
                provider_settings(config, profiles, secret)?
            } else {
                None
            };
            if let Some((_, settings)) = &provider {
                referenced_secrets(settings, &mut names);
            }
            // Only what decides the value, not settings such as `env`
            let entry = serde_json::json!([
                provider,
                secret.value(),
                secret.default,
                secret.json_path,
                secret.line,
                secret.sync,
            ]);
            chain.insert(name.clone(), entry);
        }
        if names.is_empty() {
            return Ok(chain);
        }
        for name in names {
            match secrets.get(&name) {
                Some(secret) => {
                    needed.entry(name).or_insert_with(|| secret.clone());
                }
                // Comes from the environment, or is missing
                None => {
                    chain.insert(name, serde_json::Value::Null);
                }
            }
        }
    }
}

/// The names in every `{ secret = "NAME" }` of a provider's settings
fn referenced_secrets(settings: &serde_json::Value, names: &mut Vec<String>) {
    match settings {
        serde_json::Value::Object(table) => {
            if let (1, Some(name)) = (table.len(), table.get("secret").and_then(|n| n.as_str())) {
                names.push(name.to_string());
            } else {
                table.values().for_each(|v| referenced_secrets(v, names));
            }
        }
        serde_json::Value::Array(values) => {
            values.iter().for_each(|v| referenced_secrets(v, names));
        }
        _ => {}
    }
}

/// A new value is stored with the settings of the file and profile that define
/// the secret. Refuse when another profile is active or the directory overrides
/// the provider: a read could then use another place and still return the old
/// value. Comparing settings is not enough for profiles, since templates and
/// secrets in them can differ.
fn stored_elsewhere(
    cli: &Cli,
    config: &Config,
    profiles: &[String],
    key: &str,
    secret: &SecretConfig,
) -> Result<Option<String>> {
    if !secret.needs_provider() {
        return Ok(None);
    }
    let (file, profile) = location(key, secret)?;
    if profiles != std::slice::from_ref(&profile) {
        return Ok(Some(format!(
            "it is stored by profile '{profile}'; run `fnox{} renew {}`",
            entry_flags(&cli.config, Some(&profile)),
            crate::shell::posix_quote(key)
        )));
    }
    let write_config = EditCommand::config_for_file(cli, config.clone(), &file)?;
    let read = provider_chain(config, profiles, key, secret)?;
    let write = provider_chain(&write_config, profiles, key, secret)?;
    Ok((read != write).then(|| {
        format!(
            "this directory overrides the provider that it is stored with; run fnox renew where {} is",
            file.display()
        )
    }))
}

/// Why `fnox renew` cannot replace this secret, if it can't
fn unsupported(secret: &SecretConfig) -> Option<&'static str> {
    if secret.is_read_only() {
        Some("it is read-only, so renew it where it is managed")
    } else if secret.json_path.is_some() || secret.line.is_some() {
        Some("its value is one part of a stored item; change that part with `fnox edit`")
    } else if secret.default.is_some() && !secret.needs_provider() {
        Some("its value is a plain `default` in the config; change it there")
    } else if secret.sync.is_some() {
        Some("it is cached by `fnox sync`; store the new value with `fnox set`, then sync again")
    } else {
        None
    }
}

fn undefined(key: &str) -> FnoxError {
    FnoxError::Config(format!(
        "secret '{key}' is not defined in the active profile"
    ))
}

/// The file and profile that define the secret, which is where changes go
fn location(key: &str, secret: &SecretConfig) -> Result<(PathBuf, String)> {
    let file = secret.source_path.clone().ok_or_else(|| {
        FnoxError::Config(format!("cannot tell which file defines secret '{key}'"))
    })?;
    let profile = secret
        .source_profile
        .clone()
        .unwrap_or_else(|| "default".to_string());
    Ok((file, profile))
}

fn describe(item: &Item) -> String {
    let status = item.secret.expires.map(|expires| {
        // The window only tells Soon from Later, which read the same
        let status = expires.status(fnox_core::expiry::today(), 0);
        format!("{} ({expires})", status.describe())
    });
    match (item.renew, status) {
        (true, Some(status)) => status,
        (true, None) => "has no expiry date".to_string(),
        (false, _) => "the old value still has to be revoked".to_string(),
    }
}

/// Record the new date, or that there is none, and that the old value is still
/// out there, which holds until the user says otherwise
fn record_renewed(item: &Item, expires: Option<Expires>) -> Result<()> {
    record(item, |secret| {
        secret.expires = expires;
        secret.revoke_old = true;
    })
}

fn record(item: &Item, change: impl FnOnce(&mut SecretConfig)) -> Result<()> {
    record_at(&item.key, &item.file, &item.profile, change)
}

/// Record that the old value is revoked. A copy made by `fnox sync --local-file`
/// gets its fields from the original on the next sync, so change that one too.
fn record_revoked(cli: &Cli, key: &str, secret: &SecretConfig) -> Result<()> {
    let mut places = vec![location(key, secret)?];
    if secret.sync.as_ref().is_some_and(|sync| !sync.local_source) {
        let config = Config::load_smart_without_local_sync(&cli.config)?;
        let profiles = Config::get_profiles(cli.profile.as_slice());
        // Without the copy, the key can also name an unrelated secret. The copy
        // has the reference of its original.
        if let Some(original) = config.get_secrets(&profiles)?.get(key)
            && original.provider() == secret.provider()
            && original.value() == secret.value()
        {
            let original = location(key, original)?;
            if !places.contains(&original) {
                places.insert(0, original);
            }
        }
    }
    for (file, profile) in places {
        record_at(key, &file, &profile, |secret| secret.revoke_old = false)?;
    }
    Ok(())
}

/// Change the entry as its own file has it, not as the merged config does
fn record_at(
    key: &str,
    file: &Path,
    profile: &str,
    change: impl FnOnce(&mut SecretConfig),
) -> Result<()> {
    let mut secret = Config::target_secret(file, profile, key)?.ok_or_else(|| {
        FnoxError::Config(format!(
            "secret '{key}' is no longer defined in {}",
            file.display()
        ))
    })?;
    change(&mut secret);
    Config::new().save_secret_to_source(key, &secret, profile, file)
}

/// `fnox <name> <key>` with the flags that select the same secrets and push
/// targets as this run
fn command(cli: &Cli, name: &str, key: &str) -> String {
    let profiles = Config::get_profiles(cli.profile.as_slice());
    let mut flags = command_flags(&cli.config, profiles.iter().map(String::as_str));
    if cli.no_defaults {
        flags.push_str(" --no-defaults");
    }
    format!("fnox{flags} {name} {}", crate::shell::posix_quote(key))
}

/// Ask for the new value; `None` skips the secret
fn ask_value(cli: &Cli, item: &Item) -> Result<Option<String>> {
    loop {
        let input = Input::new(format!("New value for {}", item.key))
            .description("Leave empty to skip")
            .prompt("Value: ")
            .password(true);
        let value = uninterrupted(|| input.run()).map_err(input_error)?;
        let value = value.trim();
        // The prompt ends at the first line break, even if that line is blank.
        // The second check is for a paste that arrives too slowly for the first
        // one. Someone may also just have typed ahead, so ask again.
        if crate::pending_input::discard() || value.starts_with("-----BEGIN ") {
            eprintln!(
                "{} the prompt takes one line, and there was more input, so nothing was used. Try again, or skip this secret and pipe the value in with `{} --expires <date>`",
                console::style("warning:").yellow().bold(),
                command(cli, "renew", &item.key)
            );
            continue;
        }
        return Ok((!value.is_empty()).then(|| value.to_string()));
    }
}

/// Ask whether the old value is revoked, and record it if so
fn ask_revoked(cli: &Cli, item: &Item) -> Result<bool> {
    let place = match item.secret.revocation_url() {
        Some(url) => format!(" at {url}"),
        None => String::new(),
    };
    eprintln!("Check that the new value works, then revoke the old one{place}");
    let revoked = confirm(&format!("Is the old value of {} revoked?", item.key))?;
    if revoked {
        record_revoked(cli, &item.key, &item.secret)?;
    } else {
        eprintln!("fnox will remind you until you confirm it");
    }
    Ok(revoked)
}

/// Ask for the new date; `None` means that the value never expires
fn ask_expires(given: Option<Expires>) -> Result<Option<Expires>> {
    if given.is_some() {
        return Ok(given);
    }
    let suggestion = one_year_after(fnox_core::expiry::today()).to_string();
    let input = Input::new("When does it expire?")
        .description("The date the page shows, or one year from today. Clear it if there is none")
        .prompt("Date: ")
        .default_value(suggestion)
        .validation(|date| {
            if date.trim().is_empty() {
                return Ok(());
            }
            date.parse::<Expires>()
                .map(|_| ())
                .map_err(|_| "Enter a date such as 2027-03-01")
        });
    let answer = uninterrupted(|| input.run()).map_err(input_error)?;
    parse_answer(&answer)
}

fn parse_answer(answer: &str) -> Result<Option<Expires>> {
    let answer = answer.trim();
    if answer.is_empty() {
        return Ok(None);
    }
    answer.parse().map(Some).map_err(FnoxError::Config)
}

fn one_year_after(today: NaiveDate) -> NaiveDate {
    today.checked_add_months(Months::new(12)).unwrap_or(today)
}

fn confirm(question: &str) -> Result<bool> {
    let prompt = Confirm::new(question)
        .affirmative("Yes")
        .negative("No")
        .selected(false);
    uninterrupted(|| prompt.run()).map_err(input_error)
}

fn input_error(err: std::io::Error) -> FnoxError {
    FnoxError::Config(format!("Failed to read input: {err}"))
}

fn report_failures(failed: &[String]) -> Result<()> {
    if failed.is_empty() {
        return Ok(());
    }
    Err(FnoxError::Config(format!(
        "not fully renewed: {}",
        failed.join(", ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cleared_date_means_that_there_is_none() {
        assert_eq!(parse_answer(" ").unwrap(), None);
        assert_eq!(
            parse_answer("2027-03-01 ").unwrap(),
            Some("2027-03-01".parse().unwrap())
        );
        assert!(parse_answer("never").is_err());
    }

    #[test]
    fn one_year_after_a_leap_day_is_a_real_date() {
        let leap_day = NaiveDate::from_ymd_opt(2028, 2, 29).unwrap();
        assert_eq!(
            one_year_after(leap_day),
            NaiveDate::from_ymd_opt(2029, 2, 28).unwrap()
        );
    }
}
