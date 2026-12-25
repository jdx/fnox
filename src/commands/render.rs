use std::fs::File;
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use indexmap::IndexMap;

use crate::commands::Cli;
use crate::config::{Config, IfMissing};
use crate::error::{FnoxError, Result};
use crate::files::{self, WriteOutcome};
use crate::secret_resolver;
use crate::suggest::{find_similar, format_suggestions};
use crate::template::SecretTemplate;

/// Fill the secrets into a config file template
///
/// Reads TEMPLATE, replaces each `{{ NAME }}` with the value of the secret NAME,
/// and prints the result, or writes it to `--output`. The template holds no
/// secret values, so you can commit it.
///
/// Templates use Tera, as config values do: `{{ fnox.profile }}` is the active
/// profile, `{{ NAME | json_encode }}` quotes a value for JSON or YAML, and
/// `{% raw %}` keeps literal braces. Only the secrets the template names are
/// resolved, whatever their `env` setting. An `as_file` secret is filled in as its
/// value.
///
/// Every secret the template names must have a value. If one is unknown or
/// missing, even with `if_missing = "warn"` or `"ignore"`, the command fails and
/// writes nothing.
///
/// `--output` replaces an existing file. The new file has mode `0600`, or the
/// folder's permissions on Windows, and is renamed into place, so a symlink at the
/// path is replaced, not followed.
#[derive(Debug, usage_rs::Args)]
#[usage(
    example("fnox render config.yaml.tmpl", header = "Print the rendered template"),
    example(
        "fnox render config.yaml.tmpl -o config.yaml",
        header = "Write it to a file"
    ),
    example(
        "fnox render config.yaml.tmpl --dry-run",
        header = "List the secrets a template needs"
    ),
    after_long_help = "See also:\n- Config templates: https://fnox.jdx.dev/guide/render"
)]
pub struct RenderCommand {
    /// Template file to read, or `-` for stdin
    #[usage(value_hint = usage_rs::ValueHint::FilePath)]
    pub template: PathBuf,

    /// List the secrets the template names without resolving them or writing anything
    #[usage(short = 'n', long)]
    pub dry_run: bool,

    /// Write to this file, with mode `0600` on Unix, instead of stdout
    #[usage(short = 'o', long)]
    pub output: Option<PathBuf>,

    /// Stop waiting on providers after DURATION, such as `5s` or `1m`
    ///
    /// One deadline for the whole command, not for each read. If a provider read
    /// is still running when it passes and the secret has no `default`, `render`
    /// fails. Units: `s`, `m`, `h`, `d`; a bare number is seconds; `0` means no timeout.
    #[usage(long, env = "FNOX_TIMEOUT", value_name = "DURATION")]
    pub timeout: Option<String>,
}

impl RenderCommand {
    pub async fn run(&self, cli: &Cli, config: Config) -> Result<()> {
        crate::commands::start_read_timeout(self.timeout.as_deref())?;
        let profiles = Config::get_profiles(cli.profile.as_slice());
        let output = self
            .output
            .as_ref()
            .map(|path| files::cli_path(path))
            .transpose()?;
        let mut source = self.open_template()?;
        if let Some(output) = &output {
            check_output(output, &source)?;
        }

        let text = source.read().map_err(|e| self.read_error(e))?;
        let template = SecretTemplate::parse(&text, &self.template_name())?;
        let profile_secrets = config.get_secrets(&profiles)?;
        let names = template.secret_names(|name| profile_secrets.contains_key(name))?;
        for name in &names {
            if !profile_secrets.contains_key(name) {
                let similar = find_similar(name, profile_secrets.keys().map(String::as_str));
                return Err(FnoxError::SecretNotFound {
                    key: name.clone(),
                    profile: Config::display_profiles(&profiles),
                    config_path: config.secret_sources.get(name).cloned(),
                    suggestion: format_suggestions(&similar),
                });
            }
        }

        if self.dry_run {
            self.print_dry_run(&names);
            return Ok(());
        }

        let secrets = resolve(cli, &config, &profiles, &profile_secrets, &names).await?;
        let rendered = template.render(&profiles, &secrets)?;

        let (Some(path), Some(shown)) = (output, &self.output) else {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(rendered.as_bytes())
                .and_then(|()| stdout.flush())?;
            return Ok(());
        };
        // Resolving can take a while, and the path may lead elsewhere by now
        check_output(&path, &source)?;
        let check = console::style("✓").green();
        let shown = console::style(shown.display()).cyan();
        match files::write_file(&path, &rendered)? {
            WriteOutcome::Created => println!("{check} Wrote {shown}"),
            WriteOutcome::Updated => println!("{check} Updated {shown}"),
            WriteOutcome::Unchanged => println!("{check} {shown} is up to date"),
        }
        Ok(())
    }

    fn reads_stdin(&self) -> bool {
        self.template == Path::new("-")
    }

    fn template_name(&self) -> String {
        if self.reads_stdin() {
            "from stdin".to_string()
        } else {
            self.template.display().to_string()
        }
    }

    fn open_template(&self) -> Result<Source> {
        let source = if self.reads_stdin() {
            Source::stdin()
        } else {
            Source::open(&files::cli_path(&self.template)?)
        };
        source.map_err(|e| self.read_error(e))
    }

    fn read_error(&self, e: std::io::Error) -> FnoxError {
        FnoxError::Config(format!(
            "Failed to read template {}: {e}",
            self.template_name()
        ))
    }

    fn print_dry_run(&self, names: &[String]) {
        let label = console::style("[dry-run]").yellow().bold();
        let target = match &self.output {
            Some(path) => format!(" to {}", console::style(path.display()).cyan()),
            None => String::new(),
        };
        let count = names.len();
        let noun = if count == 1 { "secret" } else { "secrets" };
        println!(
            "{label} Would render {}{target} with {count} {noun}",
            console::style(self.template_name()).cyan()
        );
        for name in names {
            println!("  {name}");
        }
    }
}

/// The template being rendered. It stays open for the whole command, so the output
/// is compared with the file that was read, wherever its path leads by then.
#[cfg(unix)]
struct Source(File);

#[cfg(unix)]
impl Source {
    fn open(path: &Path) -> std::io::Result<Self> {
        File::open(path).map(Self)
    }

    fn stdin() -> std::io::Result<Self> {
        use std::os::fd::AsFd as _;

        let stdin = std::io::stdin().as_fd().try_clone_to_owned()?;
        Ok(Self(stdin.into()))
    }

    fn read(&mut self) -> std::io::Result<String> {
        let mut text = String::new();
        self.0.read_to_string(&mut text)?;
        Ok(text)
    }

    fn is(&self, output: &Path) -> std::io::Result<bool> {
        use std::os::unix::fs::MetadataExt as _;

        let (source, output) = (self.0.metadata()?, output.metadata()?);
        Ok((source.dev(), source.ino()) == (output.dev(), output.ino()))
    }
}

/// The template being rendered. The standard library has no stable way to identify the
/// file behind a Windows handle, so `same-file` does.
#[cfg(windows)]
struct Source {
    handle: same_file::Handle,
    is_stdin: bool,
}

#[cfg(windows)]
impl Source {
    fn open(path: &Path) -> std::io::Result<Self> {
        Ok(Self {
            handle: same_file::Handle::from_file(File::open(path)?)?,
            is_stdin: false,
        })
    }

    fn stdin() -> std::io::Result<Self> {
        Ok(Self {
            handle: same_file::Handle::stdin()?,
            is_stdin: true,
        })
    }

    fn read(&mut self) -> std::io::Result<String> {
        let mut text = String::new();
        if self.is_stdin {
            // Reading the handle itself would not decode what is typed in a console
            std::io::stdin().read_to_string(&mut text)?;
        } else {
            self.handle.as_file_mut().read_to_string(&mut text)?;
        }
        Ok(text)
    }

    fn is(&self, output: &Path) -> std::io::Result<bool> {
        Ok(same_file::Handle::from_path(output)? == self.handle)
    }
}

/// Refuse to replace the template with its own output, or a directory, pipe or
/// device with a file.
fn check_output(output: &Path, source: &Source) -> Result<()> {
    let refuse = |why: &str| {
        Err(FnoxError::Config(format!(
            "--output {} {why}",
            output.display()
        )))
    };
    let checked = output.metadata().and_then(|meta| {
        // Opening a pipe or device to compare it could block
        let same = meta.is_file() && source.is(output)?;
        Ok((meta, same))
    });
    match checked {
        Ok((meta, _)) if meta.is_dir() => refuse("is a directory; name a file"),
        Ok((meta, _)) if !meta.is_file() => {
            refuse("is not a regular file; leave out --output to print the result")
        }
        Ok((_, true)) => {
            refuse("is the template itself; it would be replaced by a file with secret values")
        }
        Ok((_, false)) => Ok(()),
        // Nothing is there to replace
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        // Not knowing is no reason to risk the template
        Err(e) => Err(FnoxError::Config(format!(
            "Failed to check that --output {} is not the template: {e}",
            output.display()
        ))),
    }
}

/// Resolve the named secrets. One without a value is an error that says why,
/// whatever its `if_missing` says, because a blank in a config file is easy to
/// miss.
async fn resolve(
    cli: &Cli,
    config: &Config,
    profiles: &[String],
    profile_secrets: &IndexMap<String, crate::config::SecretConfig>,
    names: &[String],
) -> Result<IndexMap<String, String>> {
    use crate::daemon::Purpose::Render;

    // The named secrets plus whatever they interpolate or need for provider auth
    let closure = secret_resolver::dependency_closure(config, profiles, profile_secrets, names)?;
    let (resolved, problems) = secret_resolver::collect_problems(
        false,
        crate::daemon::resolve_batch(cli, config, profiles, &closure, Render, true),
    )
    .await;
    let has_value = |name: &String| {
        let resolved = resolved.as_ref().ok();
        resolved.is_some_and(|values| values.get(name).is_some_and(Option::is_some))
    };
    // A cause that ends up in the error below isn't also printed as a warning
    let (causes, others): (Vec<_>, Vec<_>) = problems.into_iter().partition(|problem| {
        resolved.is_ok() && names.contains(&problem.key) && !has_value(&problem.key)
    });
    for problem in others {
        secret_resolver::relay_problem(problem);
    }

    let mut resolved = resolved?;
    let mut secrets = IndexMap::new();
    let mut missing = Vec::new();
    let mut details = String::new();
    for name in names {
        if let Some(value) = resolved.shift_remove(name).flatten() {
            secrets.insert(name.clone(), value);
            continue;
        }
        missing.push(name.as_str());
        let cause = match causes.iter().find(|problem| problem.key == *name) {
            Some(problem) => Some(problem.detail.clone()),
            None => closure
                .get(name)
                .filter(|secret| {
                    secret_resolver::resolve_if_missing_behavior(secret, config)
                        == IfMissing::Ignore
                })
                .map(|_| {
                    "`if_missing = \"ignore\"` hides the reason; \
                     add `--if-missing warn` to see it"
                        .to_string()
                }),
        };
        if let Some(cause) = cause {
            details.push_str(&format!("\n{name}: {cause}"));
        }
    }
    if !missing.is_empty() {
        return Err(FnoxError::Config(format!(
            "No value for {}, which the template needs; nothing was rendered{details}",
            missing.join(", ")
        )));
    }
    Ok(secrets)
}
