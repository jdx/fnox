//! OS sandbox for `fnox proxy run`.
//!
//! The credential proxy only controls where credentials are sent; a child
//! running as the same user could still skip the proxy, read fnox's
//! configuration, or ask another credential store. The sandbox closes those
//! routes:
//!
//! - **Network**: the child can reach nothing but the proxy, plus any
//!   local ports the `[proxy]` settings open.
//! - **Files**: the filesystem is read-only except for the working directory
//!   and temporary files, and fnox's configuration, keys, state and common
//!   credential directories are hidden.
//! - **Sockets**: on Linux the whole `/run` tree is hidden, which takes the
//!   fnox daemon, D-Bus, gpg-agent and the Docker socket with it.
//! - **Devices**: only standard ones such as `/dev/null`, plus any that
//!   `sandbox_allow_devices` lists.
//! - **Keychain**: on macOS the services that serve keychain items are
//!   blocked, unless `sandbox_allow_keychain` is set.
//!
//! Linux uses `bwrap` (bubblewrap) by default. The proxy listens on a Unix
//! socket that is bind-mounted into the sandbox, and `fnox sandbox-bridge` runs
//! inside it to offer that socket to the child as an ordinary `127.0.0.1`
//! proxy. Where user namespaces are unavailable, the `landlock` backend
//! confines the child with Landlock and a seccomp filter instead, and keeps the
//! working directory read-only (see [`landlock`]). macOS uses `sandbox-exec`
//! and lets the child reach the proxy's loopback port. Other platforms are not
//! supported, and an unavailable sandbox is an error: the command is never run
//! unsandboxed.

use crate::commands::Cli;
use crate::config::{
    Config, ProviderConfig, ProxyConfig, SecretConfig, all_config_filenames, uses_config_discovery,
};
use crate::env;
use crate::error::{FnoxError, Result};
use crate::lease_backends::LeaseBackendConfig;
use crate::proxy::{ProxyEndpoint, ProxyListener};
use indexmap::IndexMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

pub use crate::config::SandboxBackend;

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod landlock;
#[cfg(target_os = "linux")]
mod mount_point;
mod named_files;
#[cfg(target_os = "linux")]
mod processes;
#[cfg(target_os = "linux")]
mod watch;
#[cfg(target_os = "linux")]
use mount_point::MountPoint;
pub use watch::Protections;
#[cfg(not(target_os = "linux"))]
pub struct MountPoint;
#[cfg(not(target_os = "linux"))]
#[path = "unwatched.rs"]
mod watch;

/// Port of the bridge inside the sandbox. The sandbox has its own network
/// namespace, so nothing else can be using it.
pub const BRIDGE_PORT: u16 = 18099;

/// Where the sandbox sees the files fnox hands it.
const SANDBOX_DIR: &str = "/tmp/.fnox-sandbox";

/// Directories under the home directory that hold credentials other than
/// fnox's own.
const CREDENTIAL_PATHS: &[&str] = &[
    ".ssh",
    ".aws",
    ".azure",
    ".keeper",
    ".kube",
    ".gnupg",
    ".password-store",
    ".passage",
    ".config/gcloud",
    ".config/gh",
    ".config/op",
    ".config/doppler",
    ".config/rclone",
    ".docker/config.json",
    ".local/share/keyrings",
    ".local/share/gopass",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    ".vault-token",
    ".terraform.d/credentials.tfrc.json",
];

/// The user's keychain files, under the home directory. Item names and
/// accounts in them are not encrypted.
const MACOS_KEYCHAIN_PATH: &str = "Library/Keychains";

/// The Mach services that serve keychain items: `SecurityServer` for the
/// file keychains, and `securityd.xpc` for the data protection keychain.
/// TLS certificate verification goes through `trustd` and keeps working.
const KEYCHAIN_SERVICES: &[&str] = &["com.apple.SecurityServer", "com.apple.securityd.xpc"];

/// The Mach services that read and write the user's settings. They run
/// outside the sandbox, so a write through them ignores its file rules and can
/// change, for example, the shell that a terminal starts. Without them, macOS
/// uses the files in `~/Library/Preferences` directly, where the rules apply.
/// A `user-preference-write` rule doesn't stop these writes.
const PREFERENCES_SERVICES: &[&str] = &["com.apple.cfprefsd.agent", "com.apple.cfprefsd.daemon"];

/// Directories that programs need to run, which stay readable when
/// `sandbox_readable` limits what the command may read. Temporary files,
/// `/dev` and `/proc` are provided by each backend on Linux. On macOS the
/// user's own temporary directory is added, but not the rest of
/// `/private/var/folders`, which holds the user's caches.
#[cfg(not(target_os = "macos"))]
const SYSTEM_PATHS: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt", "/nix", "/sys",
];
#[cfg(target_os = "macos")]
const SYSTEM_PATHS: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/Library",
    "/Applications",
    "/opt",
    "/etc",
    "/dev",
    "/private/var/select",
    "/private/var/db/timezone",
    "/private/var/db/dyld",
    "/private/var/db/xcode_select_link",
    "/private/tmp",
];

/// Variables that point a child at a credential store outside the sandbox.
pub const UNSET_ENV: &[&str] = &[
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "SSH_AUTH_SOCK",
    "GPG_AGENT_INFO",
    "DOCKER_HOST",
];

/// What the command may touch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPolicy {
    pub cwd: PathBuf,
    /// Paths the command may not read, whether or not they exist yet. A
    /// missing one inside a writable path is also kept from being created.
    /// One that is reached through a symlink is here by its resolved path and
    /// by each name that leads there, in case something replaces the link.
    pub hide: Vec<HiddenPath>,
    /// Paths the command may write.
    pub writable: Vec<PathBuf>,
    /// Paths inside a writable one that the command may not write, whether
    /// or not they exist yet.
    pub read_only: Vec<PathBuf>,
    /// The ones in `read_only` that only the look at the disk added, not the
    /// config.
    found_git: Vec<PathBuf>,
    /// With `sandbox_readable`, the only paths the command may read, apart
    /// from what each backend provides itself (`/dev`, `/proc`, temporary
    /// files). `None` lets it read everything that is not hidden. Hidden
    /// paths inside these stay hidden.
    pub readable: Option<Vec<PathBuf>>,
    /// Readable paths that are symlinks, such as `/bin` on a merged-`/usr`
    /// system, and their targets. `readable` holds the resolved paths; a
    /// sandbox that only mounts those recreates these links.
    pub links: Vec<(PathBuf, PathBuf)>,
    /// Whether the command may listen on a port and connect to it.
    pub loopback: bool,
    /// Ports on this machine's `127.0.0.1` that the command may connect to.
    pub loopback_ports: Vec<u16>,
    /// Whether the command may use the macOS Keychain.
    pub keychain: bool,
    /// Devices, or directories of them, that the command may use. Hidden
    /// paths inside these stay hidden.
    pub devices: Vec<PathBuf>,
    /// Symlinks in `/dev` that lead to `devices` and their targets, such as
    /// a `/dev/serial/by-id` name.
    pub device_links: Vec<(PathBuf, PathBuf)>,
}

impl SandboxPolicy {
    /// Whether the command may read `path`, unless it is hidden.
    pub fn reads(&self, path: &Path) -> bool {
        self.readable
            .as_ref()
            .is_none_or(|roots| roots.iter().any(|root| path.starts_with(root)))
    }

    /// Whether `path` is only a name for another path in `hide`, for now.
    fn links_to_hidden(&self, path: &Path) -> bool {
        links_to_hidden(path, self.hide.iter().map(|hidden| hidden.path.as_path()))
    }

    /// Whether `path`, or something inside it, is visible to the command
    /// unless hidden: it is or lies inside a readable or writable path, or
    /// holds a writable one. A writable path is mounted even when it lies
    /// in a hidden one, which then has to be masked over it.
    fn exposes(&self, path: &Path) -> bool {
        self.reads(path)
            || self
                .writable
                .iter()
                .any(|bound| path.starts_with(bound) || bound.starts_with(path))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HiddenPath {
    pub path: PathBuf,
    /// Also true for a missing path, which may become a directory.
    pub is_dir: bool,
}

/// The command-line options that decide which config files apply.
#[derive(Debug, Clone)]
pub struct ConfigSource {
    config: PathBuf,
    /// The requested profiles
    profiles: Vec<String>,
    age_key_file: Option<PathBuf>,
}

impl From<&Cli> for ConfigSource {
    fn from(cli: &Cli) -> Self {
        Self {
            config: cli.config.clone(),
            profiles: Config::get_profiles(&cli.profile),
            age_key_file: cli.age_key_file.clone(),
        }
    }
}

impl ConfigSource {
    /// As the command line says, but with this `--config`
    pub fn with_config(cli: &Cli, config: PathBuf) -> Self {
        Self {
            config,
            ..Self::from(cli)
        }
    }

    /// The requested profiles and the ones they inherit in `config`, which
    /// have files of their own.
    fn profiles_of(&self, config: &Config) -> Vec<String> {
        config
            .resolve_profiles(&self.profiles)
            .unwrap_or_else(|_| self.profiles.clone())
    }

    /// The files `config` is read from, including ones that don't exist yet.
    pub fn files(&self, config: &Config) -> Result<Vec<PathBuf>> {
        let profiles = self.profiles_of(config);
        Ok(SandboxPolicy::config_files(
            self,
            &profiles,
            &working_dir()?,
        ))
    }
}

/// Everything the policy is derived from, so tests can supply their own.
pub struct PolicyInputs<'a> {
    pub cwd: PathBuf,
    /// Whether the command may write the working directory. The `landlock`
    /// backend cannot keep parts of it read-only, so it keeps all of it so.
    pub cwd_writable: bool,
    pub home: PathBuf,
    /// The home in the user database, where macOS keeps keychains.
    pub account_home: Option<PathBuf>,
    /// fnox's own configuration, state and data directories.
    pub fnox_dirs: Vec<PathBuf>,
    /// Configuration files and key files that live outside those directories.
    pub fnox_files: Vec<PathBuf>,
    /// Sockets and directories named by the environment.
    pub environment: Vec<PathBuf>,
    /// Directories that stay readable under `sandbox_readable`.
    pub system_paths: Vec<PathBuf>,
    pub config: &'a ProxyConfig,
}

impl SandboxPolicy {
    pub fn build(inputs: PolicyInputs<'_>) -> Self {
        let PolicyInputs {
            cwd,
            cwd_writable,
            home,
            account_home,
            fnox_dirs,
            fnox_files,
            environment,
            system_paths,
            config,
        } = inputs;
        let resolve = |entry: &String| expand(entry, &home, &cwd);

        let mut writable = if cwd_writable {
            vec![cwd.clone()]
        } else {
            Vec::new()
        };
        for path in config.sandbox_allow_write.iter().map(resolve) {
            // A worktree or submodule has a file here that names the directory
            // its commits go to. One that isn't in a `.git` directory, as
            // after `git init --separate-git-dir`, stays read-only: what runs
            // code in it is only looked for below that name.
            if path.ends_with(".git") && path.is_file() {
                writable.extend(
                    git_dirs_of(&path)
                        .iter()
                        .filter_map(|dir| std::fs::canonicalize(dir).ok())
                        .filter(|dir| in_git(dir) && holds_git_metadata(dir)),
                );
            }
            writable.push(path);
        }
        writable.retain(|path| path.exists());
        let writable_path = |path: &Path| writable.iter().any(|bound| path.starts_with(bound));

        let mut candidates: Vec<PathBuf> = Vec::new();
        candidates.extend(fnox_dirs);
        candidates.extend(fnox_files);
        candidates.extend(environment);
        candidates.extend(CREDENTIAL_PATHS.iter().map(|path| home.join(path)));
        // The system keeps keychains in the account's home, wherever `HOME`
        // points.
        let real = |path: &Path| canonicalize_lossy(&follow_links(&cwd.join(path)));
        if cfg!(target_os = "macos") && !config.sandbox_allow_keychain {
            candidates.extend(
                account_home
                    .into_iter()
                    .chain([home.clone()])
                    .map(|home| home.join(MACOS_KEYCHAIN_PATH))
                    .flat_map(|path| [real(&path), path]),
            );
        }
        // By the names they were given, as links among them matter below.
        let literal = |entry: &String| expand_literal(entry, &home, &cwd);
        candidates.extend(config.sandbox_deny_read.iter().map(literal));

        let allowed: Vec<PathBuf> = config.sandbox_allow_read.iter().map(resolve).collect();
        let mut hide: Vec<HiddenPath> = Vec::new();
        let mut read_only: Vec<PathBuf> = Vec::new();
        for path in candidates {
            // Something can replace a link on the way with a file or directory
            // of its own, so what the links lead to is not all there is to hide.
            let names = names_through_links(&cwd.join(&path));
            let mut path = canonicalize_lossy(&path);
            let metadata = std::fs::metadata(&path).ok();
            // A link to a missing target reveals what is created there. One
            // the command can replace has to be protected itself.
            if metadata.is_none() && !writable_path(&path) {
                path = real(&path);
            }
            // The entries that name such a path may lead through links too.
            if allowed
                .iter()
                .any(|allow| path.starts_with(allow) || path.starts_with(real(allow)))
            {
                // Readable, but a mask also stopped writes, and the command
                // must not be able to rewrite its own configuration.
                // A path that does not exist yet is kept from being created.
                if writable_path(&path) {
                    read_only.push(path);
                }
                continue;
            }
            hide.extend(
                names
                    .into_iter()
                    .filter(|name| !allowed.iter().any(|allow| name.starts_with(allow)))
                    .map(|path| HiddenPath { path, is_dir: true }),
            );
            // Hidden even when missing: something outside the sandbox could
            // create it while the command runs. In a writable path the command
            // could too, and fnox or git would read it later.
            hide.push(HiddenPath {
                path,
                is_dir: metadata.is_none_or(|metadata| metadata.is_dir()),
            });
        }
        hide.sort_by(|a, b| a.path.cmp(&b.path));
        hide.dedup_by(|b, a| a.path == b.path);
        // Hiding a directory already hides what is inside it, and bwrap cannot
        // mount over a path that the first mount removed.
        let all: Vec<PathBuf> = hide.iter().map(|hidden| hidden.path.clone()).collect();
        hide.retain(|hidden| {
            !all.iter()
                .any(|other| other != &hidden.path && hidden.path.starts_with(other))
        });

        // A command that can edit these runs code outside the sandbox the
        // next time git does. They are protected even when missing, so the
        // command cannot create them.
        let mut found_git = writable_git(&cwd, &writable);
        if cwd.join(".git").is_dir() {
            found_git.extend([".git/hooks", ".git/config"].map(|path| cwd.join(path)));
        }
        let found_git: Vec<PathBuf> = found_git
            .into_iter()
            .filter(|path| !read_only.contains(path))
            .collect();
        read_only.extend(found_git.iter().cloned());
        read_only.sort();
        read_only.dedup();

        let mut links = Vec::new();
        let readable = config.sandbox_readable.as_ref().map(|entries| {
            let mut literal: Vec<PathBuf> = system_paths;
            literal.extend(
                entries
                    .iter()
                    .map(|entry| expand_literal(entry, &home, &cwd)),
            );
            literal.extend(allowed.iter().cloned());
            literal.push(cwd.clone());
            literal.extend(writable.iter().cloned());
            let mut roots: Vec<PathBuf> = Vec::new();
            for path in literal {
                let Ok(real) = std::fs::canonicalize(&path) else {
                    continue;
                };
                links.extend(symlinks_along(&path));
                roots.push(real);
            }
            // These were resolved above; the names they were given by may
            // run through links that the command uses too.
            for entry in config
                .sandbox_allow_read
                .iter()
                .chain(&config.sandbox_allow_write)
            {
                links.extend(symlinks_along(&expand_literal(entry, &home, &cwd)));
            }
            // A hidden path wins over a readable one inside it.
            roots.retain(|root| !hide.iter().any(|hidden| root.starts_with(&hidden.path)));
            roots.sort();
            roots.dedup();
            let all = roots.clone();
            roots.retain(|root| {
                !all.iter()
                    .any(|other| other != root && root.starts_with(other))
            });
            roots
        });
        // Listing `/` leaves everything readable, as without the setting. As
        // a mount, it would also cover the sandbox's own /dev, /tmp and /run.
        let readable = readable.filter(|roots| !roots.iter().any(|root| root == Path::new("/")));
        if readable.is_none() {
            links.clear();
        }
        // A link that already shows up inside a readable directory needs no
        // copy, and one that is the same as another is made once.
        if let Some(roots) = &readable {
            links.retain(|(path, _)| !roots.iter().any(|root| path.starts_with(root)));
        }
        links.sort();
        links.dedup_by(|b, a| a.0 == b.0);

        let mut devices = Vec::new();
        let mut device_links = Vec::new();
        for entry in &config.sandbox_allow_devices {
            // `check_devices` warns about a missing one.
            let device = resolve(entry);
            if device.exists() {
                devices.push(device);
                device_links.extend(symlinks_along(&expand_literal(entry, &home, &cwd)));
            }
        }
        devices.sort();
        devices.dedup();
        device_links.retain(|(path, _)| {
            path.starts_with("/dev") && !devices.iter().any(|device| path.starts_with(device))
        });
        device_links.sort();
        device_links.dedup_by(|b, a| a.0 == b.0);

        let mut loopback_ports = config.sandbox_allow_loopback_ports.clone();
        loopback_ports.sort_unstable();
        loopback_ports.dedup();

        Self {
            cwd,
            hide,
            writable,
            read_only,
            found_git,
            readable,
            links,
            loopback: config.sandbox_allow_loopback,
            loopback_ports,
            keychain: config.sandbox_allow_keychain,
            devices,
            device_links,
        }
    }

    /// Gathers the inputs from the running process and the loaded configs: the
    /// one in use, and any other whose files the command must not read either.
    pub fn from_environment(
        configs: &[(&ConfigSource, &Config)],
        proxy: &ProxyConfig,
        backend: SandboxBackend,
    ) -> Result<Self> {
        let cwd = working_dir()?;
        let mut files = Vec::new();
        for (source, config) in configs {
            let profile = source.profiles_of(config);
            files.extend(Self::fnox_files(source, config, &profile, &cwd)?);
        }
        Self::hiding(files, proxy, backend, cwd)
    }

    /// Whether `config`, read while a command runs in this sandbox, can be
    /// trusted and used. The command must not be able to change its files, or
    /// it could send a credential elsewhere, and this sandbox must hide what
    /// it names, because it can't hide more paths once the command runs.
    /// `proxy` and `backend` are what this sandbox was made with.
    pub fn check_reload(
        &self,
        source: &ConfigSource,
        config: &Config,
        proxy: &ProxyConfig,
        backend: SandboxBackend,
    ) -> Result<()> {
        let mut writable = self.writable.clone();
        if cfg!(target_os = "macos") {
            // Where the profile lets the command write too
            writable.extend(["/private/tmp", "/private/var/folders"].map(PathBuf::from));
        }
        for file in source.files(config)? {
            // A link the command can replace is as good as the file
            let named = match (file.parent(), file.file_name()) {
                (Some(parent), Some(name)) => canonicalize_lossy(parent).join(name),
                _ => file.clone(),
            };
            let links = symlinks_along(&file).into_iter().map(|(link, _)| link);
            let changeable = links
                .chain([named, canonicalize_lossy(&file)])
                .any(|path| writable.iter().any(|root| path.starts_with(root)));
            if changeable {
                return Err(FnoxError::Config(format!(
                    "--reload can't trust {}, because the sandboxed command can write to a \
                     directory on its path; keep the config outside the directories the command \
                     can write, such as in {}, and name it with `--config`",
                    file.display(),
                    env::FNOX_CONFIG_DIR.display()
                )));
            }
        }
        let new = Self::from_environment(&[(source, config)], proxy, backend)?;
        let covered = |path: &Path, by: &[PathBuf]| by.iter().any(|root| path.starts_with(root));
        let hidden: Vec<PathBuf> = self.hide.iter().map(|hidden| hidden.path.clone()).collect();
        let exposed = new
            .hide
            .iter()
            .map(|hidden| &hidden.path)
            .find(|path| self.exposes(path) && !covered(path, &hidden))
            .or_else(|| {
                // A worktree added since the start is not the config's doing.
                new.read_only.iter().find(|path| {
                    !new.found_git.contains(path)
                        && !covered(path, &self.read_only)
                        && !covered(path, &hidden)
                })
            });
        match exposed {
            Some(path) => Err(FnoxError::Config(format!(
                "the config now names {}, which the running sandbox does not protect; restart the \
                 command to use it",
                path.display()
            ))),
            None => Ok(()),
        }
    }

    /// For a command whose rules come from another machine, where `own` is
    /// what this machine's config holds.
    #[cfg(unix)]
    pub fn for_remote_rules(
        own: &OwnConfig,
        proxy: &ProxyConfig,
        backend: SandboxBackend,
    ) -> Result<Self> {
        Self::hiding(own.files.clone(), proxy, backend, working_dir()?)
    }

    /// The config files of `profile`, which includes the inherited ones, and
    /// the files with credentials or secrets that they name.
    fn fnox_files(
        source: &ConfigSource,
        config: &Config,
        profile: &[String],
        cwd: &Path,
    ) -> Result<Vec<PathBuf>> {
        let mut fnox_files = Self::config_files(source, profile, cwd);
        fnox_files.extend(source.age_key_file.clone());
        fnox_files.extend(named_files::of_profile(config, profile, cwd)?);
        fnox_files.extend(env::var_os("FNOX_AGE_KEY_FILE").map(PathBuf::from));
        Ok(fnox_files)
    }

    fn config_files(source: &ConfigSource, profile: &[String], cwd: &Path) -> Vec<PathBuf> {
        let mut fnox_files = Vec::new();
        if uses_config_discovery(&source.config) {
            let names = all_config_filenames(profile);
            for dir in cwd.ancestors() {
                fnox_files.extend(names.iter().map(|name| dir.join(name)));
            }
        } else {
            fnox_files.push(if source.config.is_relative() {
                cwd.join(&source.config)
            } else {
                source.config.clone()
            });
        }
        fnox_files.push(Config::global_config_path());
        let imports = fnox_files
            .iter()
            .flat_map(|file| imported_files(file))
            .collect::<Vec<_>>();
        fnox_files.extend(imports);
        fnox_files
    }

    fn hiding(
        fnox_files: Vec<PathBuf>,
        proxy: &ProxyConfig,
        backend: SandboxBackend,
        cwd: PathBuf,
    ) -> Result<Self> {
        let environment = ["XDG_RUNTIME_DIR", "SSH_AUTH_SOCK"]
            .iter()
            .filter_map(env::var_os)
            .map(PathBuf::from)
            .collect();

        let mut system_paths: Vec<PathBuf> = SYSTEM_PATHS.iter().map(PathBuf::from).collect();
        if cfg!(target_os = "macos") {
            // Where the proxy's CA file and the command's temporary files go.
            system_paths.push(std::env::temp_dir());
        }

        let account_home = require_account_home(
            account_home(),
            cfg!(target_os = "macos") && !proxy.sandbox_allow_keychain,
        )?;

        let dirs: Vec<PathBuf> = fnox_files
            .iter()
            .map(|path| canonicalize_lossy(path))
            .filter(|path| cwd.starts_with(path))
            .collect();
        let policy = Self::build(PolicyInputs {
            cwd: cwd.clone(),
            cwd_writable: !(cfg!(target_os = "linux") && backend == SandboxBackend::Landlock),
            home: env::HOME_DIR.clone(),
            account_home,
            fnox_dirs: vec![
                env::FNOX_CONFIG_DIR.clone(),
                env::FNOX_STATE_DIR.clone(),
                env::FNOX_DATA_DIR.clone(),
            ],
            fnox_files,
            environment,
            system_paths,
            config: proxy,
        });
        if let Some(dir) = dirs
            .iter()
            .find(|dir| policy.hide.iter().any(|hidden| hidden.path == **dir))
        {
            return Err(FnoxError::Config(format!(
                "the sandbox would hide {}, which a fnox config names as holding secrets, but the \
                 command's directory is in it; run the command elsewhere, or let it read all of \
                 that directory with sandbox_allow_read",
                dir.display()
            )));
        }
        if cfg!(target_os = "linux") {
            check_readable_outside_tmp(&policy, proxy, &env::HOME_DIR, &cwd)?;
        }
        check_devices(proxy, &policy.devices, &env::HOME_DIR, &cwd)?;
        Ok(policy)
    }
}

/// What this machine's own fnox config holds that a command run for another
/// machine must not get.
#[cfg(unix)]
pub struct OwnConfig {
    /// Config files, and the files with credentials or secrets they name
    files: Vec<PathBuf>,
    /// Variables that can hold a secret or a provider's credentials
    pub env: Vec<String>,
}

#[cfg(unix)]
impl OwnConfig {
    /// Covers every profile this machine has a config for, as nothing says
    /// which of them matter, and `profiles`. An error if any config can't be
    /// read, since what it names could then reach the command.
    pub fn of_every_profile(cli: &Cli, profiles: &[String]) -> Result<Self> {
        let cwd = working_dir()?;
        let source = ConfigSource::from(cli);
        let mut files = Vec::new();
        let mut env = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut layers = std::collections::HashSet::new();
        let mut names = vec!["default".to_string()];
        names.extend(profiles.iter().cloned());
        // Known by name even if its file is in a directory that can't be listed
        names.extend(Config::get_profiles(&cli.profile));
        names.extend(profiles_with_files(&cwd)?);
        while let Some(name) = names.pop() {
            if !seen.insert(name.clone()) {
                continue;
            }
            let given = name == "default" || profiles.contains(&name);
            let profile = [name];
            let unreadable = |error: FnoxError| {
                FnoxError::Config(format!(
                    "fnox cannot tell which credentials of this machine to hide, because profile '{}' of this machine's own fnox config can't be read: {error}",
                    profile[0]
                ))
            };
            let config = match Config::load_smart_for_profiles(&cli.config, &profile) {
                Ok(config) => config,
                Err(FnoxError::ConfigNotFound { .. }) => Config::new(),
                Err(error) => return Err(unreadable(error)),
            };
            env.extend(credential_env(&config, &profile).map_err(unreadable)?);
            let found =
                SandboxPolicy::fnox_files(&source, &config, &profile, &cwd).map_err(unreadable)?;
            let configs = SandboxPolicy::config_files(&source, &profile, &cwd);
            // A missing file is hidden by making an empty one for the session,
            // which is not worth it for the config files of every profile.
            files.extend(
                found
                    .into_iter()
                    .filter(|file| given || !configs.contains(file) || file.exists()),
            );
            names.extend(config.profiles.keys().cloned());
            for path in configs {
                if !layers.insert(path.clone()) || is_absent(&path).map_err(unreadable)? {
                    continue;
                }
                // Includes files that fnox doesn't use here, such as those
                // above one with `root = true`
                let layer = load_as_written(&path).map_err(unreadable)?;
                env.extend(layer_env(&layer));
                files.extend(named_files::of_layer(&layer, &path, &cwd).map_err(unreadable)?);
            }
        }
        let mut unique = std::collections::HashSet::new();
        files.retain(|file| unique.insert(file.clone()));
        Ok(Self { files, env })
    }
}

/// The variables that can hold a secret of `profile`, or the credentials of
/// its providers and leases.
#[cfg(unix)]
fn credential_env(config: &Config, profile: &[String]) -> Result<Vec<String>> {
    Ok(section_env(
        &config.get_secrets(profile)?,
        &config.get_providers(profile)?,
        &config.get_leases(profile)?,
    ))
}

#[cfg(unix)]
fn section_env(
    secrets: &IndexMap<String, SecretConfig>,
    providers: &IndexMap<String, ProviderConfig>,
    leases: &IndexMap<String, LeaseBackendConfig>,
) -> Vec<String> {
    let mut names: Vec<String> = secrets.keys().cloned().collect();
    for provider in providers.values() {
        names.extend(
            provider
                .env_dependencies()
                .iter()
                .map(|key| key.to_string()),
        );
    }
    for lease in leases.values() {
        names.extend(lease.consumed_env_vars().iter().map(|key| key.to_string()));
        names.extend(lease.produced_env_vars().iter().map(|key| key.to_string()));
    }
    names
}

/// Whether there is no file at `path`. An error if that can't be told, such as
/// for a symlink into a directory this user can't enter.
#[cfg(unix)]
fn is_absent(path: &Path) -> Result<bool> {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    match std::fs::metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if matches!(error.kind(), NotFound | NotADirectory) => Ok(true),
        Err(source) => Err(FnoxError::ConfigReadFailed {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// One config file with every entry it declares. `Config::load` checks it, but
/// moves the top-level entries of a profile's own file into the profile, where
/// they replace ones of the same name.
#[cfg(unix)]
fn load_as_written(path: &Path) -> Result<Config> {
    let checked = Config::load(path)?;
    let content = std::fs::read_to_string(path).map_err(|source| FnoxError::ConfigReadFailed {
        path: path.to_path_buf(),
        source,
    })?;
    let mut written: Config = toml_edit::de::from_str(&content)
        .map_err(|source| FnoxError::ConfigParseError { source })?;
    written.age_key_file = checked.age_key_file;
    Ok(written)
}

/// The variables that one config file names, in any profile. A file that takes
/// precedence over it can replace what it says, but the credentials are still
/// there.
#[cfg(unix)]
fn layer_env(layer: &Config) -> Vec<String> {
    let mut names = section_env(&layer.secrets, &layer.providers, &layer.leases);
    for profile in layer.profiles.values() {
        names.extend(section_env(
            &profile.secrets,
            &profile.providers,
            &profile.leases,
        ));
    }
    names
}

fn working_dir() -> Result<PathBuf> {
    env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(|error| {
            FnoxError::Config(format!("failed to read the working directory: {error}"))
        })
}

/// The profiles that have a config file of their own, such as
/// `fnox.staging.toml`, in `cwd` or above it. A directory of this user that
/// can't be listed is an error, since a file in it can still be read by name.
/// One that belongs to someone else, as `/home` does, is skipped: many systems
/// don't let users list those, and users don't keep their config there.
#[cfg(unix)]
fn profiles_with_files(cwd: &Path) -> Result<Vec<String>> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid takes no arguments and always succeeds.
    let user = unsafe { libc::geteuid() };
    let unsearchable = |dir: &Path, error: std::io::Error| {
        FnoxError::Config(format!(
            "fnox cannot tell which credentials of this machine to hide, because {} can't be searched for fnox configs: {error}",
            dir.display()
        ))
    };
    let mut names = Vec::new();
    for dir in cwd
        .ancestors()
        .flat_map(|dir| [dir.to_path_buf(), dir.join(".config")])
    {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error)
                if std::fs::metadata(&dir)
                    .is_ok_and(|metadata| metadata.is_dir() && metadata.uid() == user) =>
            {
                return Err(unsearchable(&dir, error));
            }
            Err(_) => continue,
        };
        for entry in entries {
            let entry = entry.map_err(|error| unsearchable(&dir, error))?;
            names.extend(crate::config::profile_name_from_file(&entry.path()));
        }
    }
    Ok(names)
}

/// On Linux the sandbox hides `/tmp` and `/run`, apart from the working
/// directory and writable paths, whatever may be read: they hold other
/// processes' temporary files and sockets, such as D-Bus and Docker, that a
/// read-only mount would still let the command connect to. A
/// `sandbox_readable` path there would silently be missing, so it is an
/// error instead.
fn check_readable_outside_tmp(
    policy: &SandboxPolicy,
    proxy: &ProxyConfig,
    home: &Path,
    cwd: &Path,
) -> Result<()> {
    for entry in proxy.sandbox_readable.iter().flatten() {
        let path = expand(entry, home, cwd);
        let shown = path.starts_with(&policy.cwd)
            || policy.writable.iter().any(|bound| path.starts_with(bound));
        if !shown && (path.starts_with("/tmp") || path.starts_with("/run")) {
            return Err(FnoxError::Config(format!(
                "sandbox_readable cannot include {}: the sandbox always hides /tmp and /run on \
                 Linux, apart from the working directory and sandbox_allow_write paths",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Parts of `/dev` that `sandbox_allow_devices` cannot open. Through another
/// terminal the command could read what is typed there or, on some systems,
/// type into it, and shared memory holds other processes' data.
const REFUSED_DEVICES: &[&str] = &[
    "/dev/pts",
    "/dev/ptmx",
    "/dev/console",
    "/dev/shm",
    "/dev/mqueue",
];

/// Whether `path` is a Linux virtual console, such as `/dev/tty1`, or its
/// screen contents, such as `/dev/vcs1`. Serial ports, such as `/dev/ttyS0`
/// and `/dev/ttyUSB0`, are not, and neither is the Raspberry Pi's GPU memory,
/// `/dev/vcsm-cma`.
fn is_virtual_console(path: &Path) -> bool {
    let Some(name) = path
        .strip_prefix("/dev")
        .ok()
        .and_then(|name| name.to_str())
    else {
        return false;
    };
    let digits = |text: &str| text.bytes().all(|byte| byte.is_ascii_digit());
    // `/dev/tty` is the command's own terminal, not a console.
    name.strip_prefix("tty")
        .is_some_and(|number| !number.is_empty() && digits(number))
        || ["vcs", "vcsa", "vcsu"]
            .iter()
            .any(|screen| name.strip_prefix(screen).is_some_and(digits))
}

/// Fails if a `sandbox_allow_devices` entry is anything but a device, or a
/// directory of them, that may be opened to the command. One that is missing
/// is only warned about, so machines with different hardware can share a
/// config.
///
/// `devices` holds the resolved paths the sandbox will use. They are checked as
/// well, in case a symlink among the entries has changed since.
fn check_devices(proxy: &ProxyConfig, devices: &[PathBuf], home: &Path, cwd: &Path) -> Result<()> {
    let entries = proxy
        .sandbox_allow_devices
        .iter()
        .map(|entry| (entry.clone(), expand(entry, home, cwd)));
    let resolved = devices
        .iter()
        .map(|path| (path.display().to_string(), path.clone()));
    for (entry, path) in entries.chain(resolved) {
        let refuse = |reason: &str| {
            Err(FnoxError::Config(format!(
                "sandbox_allow_devices cannot include {entry}: {reason}"
            )))
        };
        // Without this, `/dev/..` would pass as a path in /dev if missing.
        if !path.starts_with("/dev")
            || path
                .components()
                .any(|part| part == std::path::Component::ParentDir)
        {
            return refuse("it is not in /dev");
        }
        if path == Path::new("/dev") {
            return refuse("it holds every device and terminal; list the ones the command needs");
        }
        if REFUSED_DEVICES
            .iter()
            .any(|refused| path.starts_with(refused))
            || is_virtual_console(&path)
        {
            return refuse("terminals and shared memory outside the sandbox stay out of reach");
        }
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_dir() => {
                if let Err(reason) = check_device_dir(&path) {
                    return refuse(&reason);
                }
            }
            Ok(metadata) if is_device(&metadata) => {}
            Ok(_) => return refuse("it is not a device"),
            Err(error) => {
                tracing::warn!("the sandbox skips the sandbox_allow_devices entry {entry}: {error}")
            }
        }
    }
    Ok(())
}

/// Fails with the reason if `dir` holds anything, at any depth, that is neither
/// a device nor a symlink, such as a file or a socket: listing `dir` would open
/// that as well. A symlink opens nothing by itself. What cannot be inspected is
/// refused too, as a file in a directory that cannot be listed can still be
/// opened by name.
fn check_device_dir(dir: &Path) -> std::result::Result<(), String> {
    use std::io::ErrorKind::NotFound;
    let failed = |path: &Path, error| Err(format!("{} cannot be checked: {error}", path.display()));
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        // Unplugged since it was found.
        Err(error) if error.kind() == NotFound => return Ok(()),
        Err(error) => return failed(dir, error),
    };
    for entry in entries {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(error) => return failed(dir, error),
        };
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_dir() => check_device_dir(&path)?,
            Ok(metadata) if metadata.is_symlink() || is_device(&metadata) => {}
            Ok(_) => return Err(format!("{} in it is not a device", path.display())),
            Err(error) if error.kind() == NotFound => {}
            Err(error) => return failed(&path, error),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn is_device(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    let kind = metadata.file_type();
    kind.is_char_device() || kind.is_block_device()
}

#[cfg(not(unix))]
fn is_device(_metadata: &std::fs::Metadata) -> bool {
    false
}

/// The files `path` imports, if it can be read as a fnox config.
fn imported_files(path: &Path) -> Vec<PathBuf> {
    #[derive(serde::Deserialize)]
    struct Imports {
        #[serde(default)]
        import: Vec<String>,
    }
    let Ok(content) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(parsed) = toml_edit::de::from_str::<Imports>(&content) else {
        return Vec::new();
    };
    let dir = path.parent();
    parsed
        .import
        .iter()
        .map(|import| crate::config_path::resolve_relative_to_dir(import, dir))
        .collect()
}

/// Resolves symlinks in the part of `path` that exists.
/// The symlinks met while resolving `path`, each where it really lives and
/// with its target, such as `/bin` -> `usr/bin`, or `/home` -> `var/home`
/// on a system whose home directories live in `/var/home`. A sandbox that
/// mounts only resolved paths recreates them, so the unresolved names, such as
/// `$HOME` or a `PATH` entry, still lead there. Links inside a link's target
/// are included. A path that cannot be resolved, such as one in a symlink
/// loop, stops the search.
fn symlinks_along(path: &Path) -> Vec<(PathBuf, PathBuf)> {
    use std::path::Component;
    let mut links = Vec::new();
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::Prefix(_) | Component::CurDir => {}
            Component::ParentDir => {
                current.pop();
            }
            Component::Normal(name) => {
                let next = current.join(name);
                let is_link = std::fs::symlink_metadata(&next)
                    .is_ok_and(|metadata| metadata.file_type().is_symlink());
                if !is_link {
                    current = next;
                    continue;
                }
                let (Ok(target), Ok(real)) =
                    (std::fs::read_link(&next), std::fs::canonicalize(&next))
                else {
                    break;
                };
                // The target may itself pass through links, such as
                // `tools` -> `current` -> `/opt/tools`; they are needed too.
                let through = if target.is_absolute() {
                    target.clone()
                } else {
                    current.join(&target)
                };
                links.push((next, target));
                links.extend(symlinks_along(&through));
                current = real;
            }
        }
    }
    links
}

/// The home directory in the user database, which `HOME` can differ from.
#[cfg(unix)]
fn account_home() -> std::io::Result<Option<PathBuf>> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::current())?;
    Ok(user.map(|user| user.dir))
}

#[cfg(not(unix))]
fn account_home() -> std::io::Result<Option<PathBuf>> {
    Ok(None)
}

/// Fails when `required` and the lookup found nothing: the account's keychain
/// files would stay readable.
fn require_account_home(
    lookup: std::io::Result<Option<PathBuf>>,
    required: bool,
) -> Result<Option<PathBuf>> {
    let reason = match lookup {
        Ok(Some(home)) => return Ok(Some(home)),
        Ok(None) => "you are not in the user database".to_string(),
        Err(error) => error.to_string(),
    };
    if required {
        return Err(FnoxError::Config(format!(
            "cannot look up your home directory, so the sandbox cannot hide your keychains: \
             {reason}"
        )));
    }
    Ok(None)
}

fn canonicalize_lossy(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => canonicalize_lossy(parent).join(name),
        _ => path.to_path_buf(),
    }
}

/// Like [`canonicalize_lossy`], but also follows links whose target does not
/// exist yet. Seatbelt matches rules against the target's path.
fn follow_links(path: &Path) -> PathBuf {
    use std::path::Component;
    // The components still to walk, with the next one last.
    let split = |path: &Path| -> Vec<PathBuf> {
        let parts = path.components().rev();
        parts.map(|part| PathBuf::from(part.as_os_str())).collect()
    };
    let mut pending = split(path);
    let mut followed = PathBuf::new();
    // Bounded, as links can form a loop.
    let mut links = 0;
    while let Some(part) = pending.pop() {
        match part.components().next() {
            Some(Component::CurDir) => {}
            // Every link before this has been followed already.
            Some(Component::ParentDir) => {
                followed.pop();
            }
            _ => {
                followed.push(&part);
                if links < 40
                    && let Ok(target) = std::fs::read_link(&followed)
                {
                    links += 1;
                    followed.pop();
                    pending.extend(split(&target));
                }
            }
        }
    }
    followed
}

/// A symlink on the way to a path.
struct Link {
    path: PathBuf,
    target: PathBuf,
    /// What the path names below the link.
    rest: PathBuf,
}

/// The first symlink on the way to `path`.
fn first_link(path: &Path) -> Option<Link> {
    use std::path::Component;
    let mut parts = path.components();
    let mut walked = PathBuf::new();
    while let Some(part) = parts.next() {
        match part {
            Component::CurDir => {}
            // Everything before this is a directory, not a link.
            Component::ParentDir => {
                walked.pop();
            }
            part => {
                walked.push(part);
                if let Ok(target) = std::fs::read_link(&walked) {
                    return Some(Link {
                        path: walked,
                        target,
                        rest: parts.as_path().to_path_buf(),
                    });
                }
            }
        }
    }
    None
}

/// Every symlink between `path` and its target, in order.
fn links_on_the_way(path: &Path) -> Vec<Link> {
    let mut links: Vec<Link> = Vec::new();
    let mut path = path.to_path_buf();
    // Bounded, as links can form a loop.
    while links.len() < 40
        && let Some(link) = first_link(&path)
    {
        path.clone_from(&link.path);
        path.pop();
        path.extend(link.target.iter().chain(link.rest.iter()));
        links.push(link);
    }
    links
}

/// The names that lead to `path`'s target through symlinks, starting with
/// `path` itself, without the target's own. Empty if there are none.
fn names_through_links(path: &Path) -> Vec<PathBuf> {
    use std::path::Component;
    links_on_the_way(path)
        .iter()
        // Collected, as joining an empty path would add a slash
        .map(|link| link.path.iter().chain(link.rest.iter()).collect())
        .filter(|name: &PathBuf| !name.components().any(|part| part == Component::ParentDir))
        .collect()
}

/// Whether `path` leads through a symlink to something that one of `hidden`
/// covers. There is nothing to hide at `path` itself then, until something
/// replaces the link.
fn links_to_hidden<'a>(path: &Path, mut hidden: impl Iterator<Item = &'a Path>) -> bool {
    let target = follow_links(path);
    target != path && hidden.any(|hidden| target.starts_with(hidden))
}

/// What to mount over so that `path` cannot be created: the first ancestor
/// (or `path` itself) below a directory. A missing parent may already
/// be a placeholder file from another sandbox.
fn mask_target(path: &Path) -> PathBuf {
    let mut target = path;
    while let Some(parent) = target.parent() {
        if parent.is_dir() {
            break;
        }
        target = parent;
    }
    target.to_path_buf()
}

// Resolve a symlinked parent such as .git before deciding whether bwrap
// needs a mount. Missing files on a read-only bind already cannot be created.
fn writable_mount_target(path: &Path, policy: &SandboxPolicy) -> Option<PathBuf> {
    let target = mask_target(path);
    let resolved = canonicalize_lossy(target.parent()?).join(target.file_name()?);
    policy
        .writable
        .iter()
        .any(|root| resolved.starts_with(root))
        .then_some(resolved)
}

#[cfg(target_os = "linux")]
fn binds_registry_parent(policy: &SandboxPolicy) -> bool {
    let tmp = canonicalize_lossy(Path::new("/tmp"));
    let prefix = format!("fnox-bwrap-{}-", nix::unistd::geteuid());
    policy.writable.iter().chain(&policy.read_only).any(|path| {
        let path = follow_links(path);
        tmp.starts_with(&path)
            || path.strip_prefix(&tmp).is_ok_and(|rest| {
                rest.iter()
                    .next()
                    .is_some_and(|name| name.as_encoded_bytes().starts_with(prefix.as_bytes()))
            })
    })
}

/// What makes git run code or read its configuration from elsewhere, in a
/// repository's Git directory or that of a worktree or submodule.
const GIT_CODE_PATHS: [&str; 4] = ["hooks", "config", "config.worktree", "commondir"];

// When a `.git` directory stops being a valid repository, Git goes on to check
// whether the directory it is in is one itself, and then the parents. The command
// can always break a `.git` it may commit to: by its `HEAD`, which Git has to be
// able to replace, or with `chmod`. So it must not be able to turn these
// directories into repositories, whose config and hooks would be its own.

/// The directories in `writable` that Git looks at after the `.git` directory in
/// `top`, nearest first.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn fallback_git_dirs<'a>(top: &'a Path, writable: &[PathBuf]) -> impl Iterator<Item = &'a Path> {
    top.ancestors()
        .take_while(move |dir| writable.iter().any(|root| dir.starts_with(root)))
}

/// What to keep as it is, so that `dir` can't become a repository under `bwrap`.
/// That needs a file `HEAD`, but a placeholder of that name would make Git
/// refuse commands such as `git diff HEAD` as ambiguous. It also needs the
/// directories `objects` and `refs`, there or where `commondir` says.
#[cfg(any(target_os = "linux", test))]
fn bwrap_fallback_blocks(dir: &Path) -> Result<[PathBuf; 2]> {
    let missing = |path: &Path| path.symlink_metadata().is_err();
    // Git only checks whether it could enter them.
    let no_dir = |path: &Path| {
        path.symlink_metadata().is_ok_and(|metadata| {
            #[cfg(unix)]
            let executable =
                std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o111;
            #[cfg(not(unix))]
            let executable = 0;
            metadata.is_file() && executable == 0
        })
    };
    let commondir = dir.join("commondir");
    let own = no_dir(&commondir) && std::fs::read(&commondir).is_ok_and(|text| text == b".\n");
    let needed = ["refs", "objects"]
        .map(|name| dir.join(name))
        .into_iter()
        .find(|path| missing(path) || no_dir(path));
    match needed {
        Some(needed) if own || missing(&commondir) => Ok([needed, commondir]),
        _ => Err(FnoxError::Config(format!(
            "bwrap cannot let the command commit in {}: with what is at commondir, or at both refs \
             and objects, the command could turn that directory into a repository with its own \
             hooks; leave its .git out of sandbox_allow_write",
            dir.display()
        ))),
    }
}

/// Whether `dir` is the Git directory of a repository, worktree or submodule.
/// One of these files is enough: the command can delete `HEAD` in one run and
/// put it back in the next. Directories don't count, as `.git/modules` holds
/// one named `config` for a submodule of that name.
fn holds_git_metadata(dir: &Path) -> bool {
    ["HEAD", "config", "commondir"]
        .iter()
        .any(|name| is_file_or_link(&dir.join(name)))
}

/// The Git directory that `path` is in, if it protects code or the submodule store.
#[cfg(target_os = "linux")]
fn git_dir_of(path: &Path) -> Option<&Path> {
    let name = path.file_name()?;
    (in_git(path) && (name == "modules" || GIT_CODE_PATHS.iter().any(|code| name == *code)))
        .then(|| path.parent())?
}

fn is_file_or_link(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|metadata| !metadata.is_dir())
}

/// Each repository adds several rules, and the time `sandbox-exec` takes grows
/// with their square. It refuses a profile with a few times more than this.
#[cfg(any(target_os = "macos", test))]
const MAX_SEATBELT_GIT_DIRS: usize = 500;

/// The temporary directories, which the command can write on macOS.
const MACOS_TEMP_DIRS: [&str; 2] = ["/private/tmp", "/private/var/folders"];

/// Each Git directory that the command may commit to adds several mounts, and
/// `bwrap` takes at most 9000 arguments.
#[cfg(any(target_os = "linux", test))]
const MAX_BWRAP_GIT_DIRS: usize = 300;

/// What could run code in a repository that is writable as a whole, or whose
/// Git metadata is, such as the one that `cwd` is below. Landlock refuses such
/// a path, as it cannot leave these out of it.
fn writable_git(cwd: &Path, writable: &[PathBuf]) -> std::collections::BTreeSet<PathBuf> {
    let mut metadata: Vec<PathBuf> = writable
        .iter()
        .filter(|root| in_git(root))
        .cloned()
        .collect();
    metadata.extend(
        cwd.ancestors()
            .chain(writable.iter().map(PathBuf::as_path))
            .map(|dir| dir.join(".git"))
            .filter(|git| {
                writable.iter().any(|root| git.starts_with(root)) && git.symlink_metadata().is_ok()
            }),
    );
    let mut protect = scan_git(metadata).protect;
    // A path elsewhere can be granted that a hook or the config links to.
    protect.extend(
        cwd.ancestors()
            .map(|dir| dir.join(".git"))
            .flat_map(|git| git_dirs_of(&git))
            .flat_map(|dir| git_code(&dir))
            // Where a path with `..` leads is there too.
            .filter(|path| !path.iter().any(|part| part == ".."))
            .filter(|path| {
                writable
                    .iter()
                    .any(|root| root.starts_with(path) || path.starts_with(root))
            }),
    );
    protect
}

/// The Git directories and `.git` files that `sandbox_allow_write` lists by
/// name, so that the command can commit.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn granted_git(writable: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let granted: Vec<PathBuf> = writable
        .iter()
        .filter(|root| in_git(root))
        .cloned()
        .collect();
    for root in &granted {
        if !root.ends_with(".git") && !(root.is_dir() && holds_git_metadata(root)) {
            return Err(FnoxError::Config(format!(
                "the sandbox cannot grant write access to a part of Git metadata at {}; list the \
                 whole Git directory in sandbox_allow_write to let the command commit",
                root.display()
            )));
        }
    }
    Ok(granted)
}

/// Fails if one of `granted` is inside `git`, which stays read-only.
#[cfg(any(target_os = "linux", target_os = "macos", test))]
fn check_granted_inside(git: &Path, granted: &[PathBuf]) -> Result<()> {
    match granted
        .iter()
        .find(|root| *root != git && root.starts_with(git))
    {
        None => Ok(()),
        Some(inner) => Err(FnoxError::Config(format!(
            "the sandbox cannot grant write access to {} inside the read-only {}; list that in \
             sandbox_allow_write instead",
            inner.display(),
            git.display()
        ))),
    }
}

/// Finds the repositories, worktrees and submodules in the writable trees and
/// makes their Git directories read-only, except for the ones that
/// `sandbox_allow_write` lists by name. In those, only what could run code is.
/// Unlike `bwrap`, `sandbox-exec` can protect files that don't exist.
#[cfg(any(target_os = "macos", test))]
fn protect_seatbelt_git(policy: &mut SandboxPolicy) -> Result<()> {
    let granted = granted_git(&policy.writable)?;
    let GitScan {
        protect: mut read_only,
        git_dirs,
        pointers,
        tops,
    } = scan_git(policy.writable.clone());
    let found = git_dirs.len() + pointers;
    if found > MAX_SEATBELT_GIT_DIRS {
        return Err(FnoxError::Config(format!(
            "the sandbox cannot protect the {found} Git directories and .git files in the working \
             directory and sandbox_allow_write, only {MAX_SEATBELT_GIT_DIRS}; allow narrower \
             directories"
        )));
    }
    // Git runs a hook it knows the name of, even if the directory can't be
    // listed to see whether that is a link to a file the command can write.
    for hooks in git_dirs.iter().map(|dir| dir.join("hooks")) {
        if hooks.is_dir()
            && let Err(error) = std::fs::read_dir(&hooks)
        {
            return Err(FnoxError::Config(format!(
                "the sandbox cannot check the Git hooks in {}: {error}",
                hooks.display()
            )));
        }
    }
    let can_commit = |dir: &Path| {
        granted
            .iter()
            .any(|root| root.is_dir() && dir.starts_with(root))
    };
    for dir in git_dirs.iter().filter(|dir| can_commit(dir)) {
        read_only.extend(with_links(&dir.join("modules")));
    }
    let mut writable = policy.writable.clone();
    writable.extend(MACOS_TEMP_DIRS.map(PathBuf::from));
    // The command can write a repository in a temporary directory that it
    // works below, although only the working directory was scanned.
    let around = policy
        .cwd
        .ancestors()
        .filter(|dir| MACOS_TEMP_DIRS.iter().any(|temp| dir.starts_with(temp)))
        .filter(|dir| dir.join(".git").symlink_metadata().is_ok())
        .map(Path::to_path_buf);
    // Every Git directory is read-only, also one outside the writable trees'
    // `.git` directories that a link or a `.git` file leads to.
    let mut closed = git_dirs;
    let mut fallbacks = std::collections::BTreeSet::new();
    let must_stay_writable =
        |path: &Path| policy.writable.iter().any(|root| root.starts_with(path));
    for top in tops.into_iter().chain(around) {
        let git = top.join(".git");
        let target = canonicalize_lossy(&follow_links(&git));
        if can_commit(&target) {
            fallbacks.extend(fallback_git_dirs(&top, &writable).map(Path::to_path_buf));
        } else {
            check_granted_inside(&git, &granted)?;
            if target.is_dir() && must_stay_writable(&target) {
                return Err(FnoxError::Config(format!(
                    "the sandbox cannot protect {} because it is a symlink to {}, which the \
                     command may write",
                    git.display(),
                    target.display()
                )));
            }
        }
        for dir in git_dirs_of(&git) {
            if holds_git_metadata(&dir) {
                read_only.extend(git_code(&dir));
                closed.extend(with_links(&dir));
            }
        }
        closed.extend(with_links(&git));
    }
    // What a `.git` file names can be a parent of a listed one.
    closed.retain(|path| !can_commit(path) && !must_stay_writable(path));
    // A gitfile can be listed too, but never changed.
    closed.extend(granted.iter().filter(|root| !root.is_dir()).cloned());
    for dir in fallbacks {
        let head = dir.join("HEAD");
        // One that is there already may be valid, and then the directory needs
        // the same protection as a repository.
        if head.symlink_metadata().is_ok() {
            // Its config and hooks are where a `commondir` says.
            read_only.extend(git_dirs_of(&dir).iter().flat_map(|dir| git_code(dir)));
        }
        read_only.extend(with_links(&head));
    }
    read_only.extend(policy.read_only.drain(..));
    read_only.retain(|path| !path.ancestors().any(|dir| closed.contains(dir)));
    read_only.extend(closed);
    policy.read_only = read_only.into_iter().collect();
    Ok(())
}

fn in_git(path: &Path) -> bool {
    path.ancestors().any(|path| path.ends_with(".git"))
}

/// `path`, every link on the way with the name it gives `path`, and where it
/// leads. The command could replace any of the links, and a write through one
/// is checked by where it leads.
fn with_links(path: &Path) -> impl Iterator<Item = PathBuf> {
    links_on_the_way(path)
        .into_iter()
        .map(|link| link.path)
        .chain(names_through_links(path))
        .chain([path.to_path_buf(), canonicalize_lossy(&follow_links(path))])
}

/// The Git directory that `git`, the `.git` of a repository, is or names, and
/// the one it shares with the main worktree if it is a linked one's. Links on
/// the way are left in, as the command could replace them.
fn git_dirs_of(git: &Path) -> Vec<PathBuf> {
    let read = |path: &Path| {
        use std::io::Read;
        // Reading a pipe would never end.
        if !path.is_file() {
            return None;
        }
        let mut text = Vec::new();
        let file = std::fs::File::open(path).ok()?;
        file.take(64 * 1024).read_to_end(&mut text).ok()?;
        let end = text.iter().rposition(|byte| !b"\r\n".contains(byte))? + 1;
        text.truncate(end);
        if path == git {
            text = text.strip_prefix(b"gitdir: ")?.to_vec();
        }
        #[cfg(unix)]
        let text = <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(text);
        #[cfg(not(unix))]
        let text = String::from_utf8(text).ok()?;
        Some(path.parent()?.join(text))
    };
    let dir = if git.is_dir() {
        Some(git.to_path_buf())
    } else {
        read(git)
    };
    let shared = dir.as_ref().and_then(|dir| read(&dir.join("commondir")));
    dir.into_iter().chain(shared).collect()
}

/// What could run code in the Git directory `dir`, and where links there lead.
fn git_code(dir: &Path) -> Vec<PathBuf> {
    let mut code: Vec<PathBuf> = GIT_CODE_PATHS
        .iter()
        .flat_map(|name| with_links(&dir.join(name)).collect::<Vec<_>>())
        .collect();
    // A hook can be a link to a file of the project.
    for hook in std::fs::read_dir(dir.join("hooks"))
        .into_iter()
        .flatten()
        .flatten()
    {
        if hook.path().is_symlink() {
            code.extend(with_links(&hook.path()));
        }
    }
    code
}

/// The Git metadata at or below some paths.
struct GitScan {
    /// What could run code outside the sandbox.
    protect: std::collections::BTreeSet<PathBuf>,
    git_dirs: std::collections::BTreeSet<PathBuf>,
    /// How many `.git` files and links there are.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pointers: usize,
    /// The directories that hold a `.git`.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    tops: std::collections::BTreeSet<PathBuf>,
}

fn scan_git(mut roots: Vec<PathBuf>) -> GitScan {
    let mut protect = std::collections::BTreeSet::new();
    // Below a Git directory, what the root is part of matters too.
    let mut git_dirs: std::collections::BTreeSet<PathBuf> = roots
        .iter()
        .filter(|root| in_git(root))
        .flat_map(|root| root.ancestors().take_while(|dir| in_git(dir)))
        .filter(|dir| dir.is_dir() && (dir.ends_with(".git") || holds_git_metadata(dir)))
        .map(Path::to_path_buf)
        .collect();
    roots.sort();
    roots.dedup();
    let all = roots.clone();
    roots.retain(|root| {
        !all.iter()
            .any(|other| other != root && root.starts_with(other))
    });
    let mut pointers = 0;
    let mut tops = std::collections::BTreeSet::new();
    let mut dirs = Vec::new();
    for root in &roots {
        if root.ends_with(".git") {
            tops.extend(root.parent().map(Path::to_path_buf));
        }
        if root.ends_with(".git") && !root.is_dir() {
            pointers += 1;
            protect.extend(with_links(root));
        } else {
            dirs.push((root.clone(), in_git(root)));
        }
    }
    let mut linked = std::collections::BTreeSet::new();
    while let Some((dir, inside)) = dirs.pop() {
        let git_dir = inside
            && (dir.ends_with(".git") || git_dirs.contains(&dir) || holds_git_metadata(&dir));
        if git_dir {
            git_dirs.insert(dir.clone());
        }
        let entries =
            std::fs::read_dir(&dir).and_then(Iterator::collect::<std::io::Result<Vec<_>>>);
        let entries = match entries {
            Ok(entries) => entries,
            // Something removed it meanwhile, or a writable root is a file.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            // The command could make it readable and find a repository.
            Err(_) => {
                protect.insert(dir);
                continue;
            }
        };
        for entry in entries {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                protect.insert(path);
                continue;
            };
            let git_entry = !inside && entry.file_name() == ".git";
            if git_entry {
                tops.insert(dir.clone());
            }
            if kind.is_symlink() && (git_entry || (inside && path.is_dir())) {
                protect.extend(links_on_the_way(&path).into_iter().map(|link| link.path));
                let target = canonicalize_lossy(&follow_links(&path));
                if !target.is_dir() {
                    pointers += 1;
                    protect.insert(target);
                } else {
                    // A link inside may lead to `modules` or `worktrees`,
                    // which hold Git directories but are none. Another link
                    // may have led here before and not have told.
                    if git_entry || holds_git_metadata(&target) {
                        git_dirs.insert(target.clone());
                    }
                    // The command can't add anything to other directories.
                    if roots.iter().any(|root| target.starts_with(root))
                        && linked.insert(target.clone())
                    {
                        dirs.push((target, true));
                    }
                }
            } else if git_entry && !kind.is_dir() {
                // A worktree's or submodule's pointer to its Git directory.
                pointers += 1;
                protect.insert(path);
            } else if kind.is_dir()
                // Large, and git runs nothing from them.
                && !(git_dir
                    && ["objects", "refs", "logs"]
                        .iter()
                        .any(|name| entry.file_name() == *name)
                    // A submodule can have such a name too.
                    && !["config", "commondir"]
                        .iter()
                        .any(|name| is_file_or_link(&path.join(name))))
            {
                dirs.push((path, inside || git_entry));
            }
        }
    }
    for dir in &git_dirs {
        protect.extend(git_code(dir));
    }
    GitScan {
        protect,
        git_dirs,
        pointers,
        tops,
    }
}

/// A linked worktree's .git is a file, and its shared metadata can be
/// anywhere under another writable root. Protect whole entries so Git's
/// internal pointers and missing files need no individual mount points.
///
/// A Git directory that `sandbox_allow_write` lists by name stays writable, so
/// the command can commit, and only what could run code in it is read-only.
/// That takes placeholders for missing files, and a mount on `config` is lost
/// for a moment when something outside the sandbox replaces it, so it is not
/// the default.
#[cfg(any(target_os = "linux", test))]
fn protect_bwrap_git(policy: &mut SandboxPolicy) -> Result<()> {
    let mut dirs = Vec::new();
    let mut git = std::collections::BTreeSet::new();
    let granted = granted_git(&policy.writable)?;
    for root in &policy.writable {
        dirs.push((root.clone(), in_git(root)));
    }
    let granted_dir = |path: &Path| granted.iter().any(|root| root == path && root.is_dir());

    // Include ignored and hidden directories. Never follow directory links:
    // writable targets are themselves covered by a writable root.
    while let Some((dir, in_git)) = dirs.pop() {
        let inspect = |error| {
            FnoxError::Config(format!(
                "bwrap cannot check {} for Git metadata: {error}",
                dir.display()
            ))
        };
        let metadata = std::fs::symlink_metadata(&dir).map_err(inspect)?;
        if metadata.is_symlink() {
            return Err(FnoxError::Config(format!(
                "bwrap cannot inspect a symlink at {}",
                dir.display()
            )));
        }
        if !metadata.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&dir).map_err(inspect)? {
            let entry = entry.map_err(inspect)?;
            let kind = entry.file_type().map_err(inspect)?;
            let git_entry = !in_git && entry.file_name() == ".git";
            if (in_git && kind.is_symlink()) || (git_entry && !kind.is_file() && !kind.is_dir()) {
                return Err(FnoxError::Config(format!(
                    "bwrap cannot protect {} because it is not a regular file or directory",
                    entry.path().display()
                )));
            }
            if git_entry && !granted_dir(&entry.path()) {
                check_granted_inside(&entry.path(), &granted)?;
                git.insert(entry.path());
            }
            if kind.is_dir() {
                dirs.push((entry.path(), in_git || git_entry));
            }
        }
    }
    let mut fallbacks = std::collections::BTreeSet::new();
    for top in commit_tops(&granted) {
        // Also past a read-only `.git`, which may not be a valid one.
        fallbacks.extend(fallback_git_dirs(top, &policy.writable));
    }
    let mut blocks = Vec::new();
    for dir in fallbacks {
        blocks.extend(bwrap_fallback_blocks(dir)?);
    }
    let GitScan {
        mut protect,
        git_dirs,
        ..
    } = scan_git(granted.clone());
    // A commit grant does not extend to repositories stored under modules.
    // Protect the directory even before any submodule has been initialized.
    // Ancestors of a separately granted submodule are outside that grant.
    for dir in &git_dirs {
        if granted.iter().any(|root| dir.starts_with(root))
            && !dir.ancestors().any(|ancestor| git.contains(ancestor))
        {
            git.insert(dir.join("modules"));
        }
    }
    // A read-only parent covers its children. Mounting them separately
    // would also require creating placeholders inside the protected tree.
    protect.retain(|path| !path.ancestors().any(|ancestor| git.contains(ancestor)));
    protect.extend(blocks);
    if git_dirs.len() > MAX_BWRAP_GIT_DIRS {
        return Err(FnoxError::Config(format!(
            "bwrap cannot protect the {} Git directories of the repositories, worktrees and \
             submodules that sandbox_allow_write lets the command commit to, only \
             {MAX_BWRAP_GIT_DIRS}",
            git_dirs.len()
        )));
    }
    // Replace the shared policy's individual hooks/config mounts. In
    // particular, don't create placeholders inside a read-only Git tree.
    policy
        .read_only
        .retain(|path| !path.ancestors().any(|ancestor| git.contains(ancestor)));
    // Pin each ancestor with a writable bind. Otherwise the command
    // could move an entire nested checkout aside and replace it. Bind
    // parents first so a later parent mount never obscures a child.
    let mut binds: std::collections::BTreeSet<_> = policy.writable.iter().cloned().collect();
    for path in git.iter().chain(&protect).chain(&policy.read_only) {
        for parent in path.ancestors().skip(1) {
            if !policy.writable.iter().any(|root| parent.starts_with(root)) {
                break;
            }
            binds.insert(parent.to_path_buf());
        }
    }
    policy.writable = binds.into_iter().collect();

    policy.read_only.extend(git);
    policy.read_only.extend(protect);
    policy.read_only.sort();
    policy.read_only.dedup();
    Ok(())
}

/// The directories of the repositories whose `.git` directory is in `writable`.
#[cfg(any(target_os = "linux", test))]
fn commit_tops(writable: &[PathBuf]) -> impl Iterator<Item = &Path> {
    writable
        .iter()
        .filter(|root| root.ends_with(".git") && root.is_dir())
        .filter_map(|root| root.parent())
}

/// The `info/exclude` of each repository that the command can commit to, and
/// what it has to hold in the sandbox so that `git add --all` leaves out what
/// fnox mounts in the worktree: `git` fails on a file that isn't a regular one,
/// and would add an empty placeholder.
#[cfg(target_os = "linux")]
fn git_excludes(policy: &SandboxPolicy) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    // The one that the command works in can be a worktree or submodule, whose
    // `.git` is a file.
    let own = policy
        .cwd
        .ancestors()
        .find(|dir| dir.join(".git").symlink_metadata().is_ok());
    let tops: std::collections::BTreeSet<&Path> = own
        .into_iter()
        .chain(commit_tops(&policy.writable))
        .collect();
    let mut excludes = std::collections::BTreeMap::<PathBuf, Vec<u8>>::new();
    for top in tops {
        if let Some((path, contents, patterns)) = git_exclude(policy, top) {
            // Worktrees share one. A `!` pattern in it must not come after ours.
            excludes.entry(path).or_insert(contents).extend(patterns);
        }
    }
    excludes
}

/// The file for the repository in `top`, what it holds, and what to add.
#[cfg(target_os = "linux")]
fn git_exclude(policy: &SandboxPolicy, top: &Path) -> Option<(PathBuf, Vec<u8>, Vec<u8>)> {
    use std::os::unix::ffi::OsStrExt;
    let dir = git_dirs_of(&top.join(".git")).pop()?;
    let exclude = std::fs::canonicalize(dir).ok()?.join("info/exclude");
    // `bwrap` makes a missing one, and leaves it as an empty file, which means
    // the same to git.
    let missing = exclude.symlink_metadata().is_err();
    if !(missing || exclude.symlink_metadata().ok()?.is_file())
        || !policy
            .writable
            .iter()
            .any(|root| in_git(root) && exclude.starts_with(root))
        || policy
            .read_only
            .iter()
            .any(|path| exclude.starts_with(path))
    {
        return None;
    }
    let contents = if missing {
        Vec::new()
    } else {
        std::fs::read(&exclude).ok()?
    };
    let mut patterns = Vec::from(b"\n# Files that the fnox sandbox hides or protects\n");
    let masks = hidden_masks(policy)
        .into_iter()
        .filter_map(|mask| match mask {
            Mask::Mount(path, _) => Some(path),
            Mask::WhenCreated(_) => None,
        });
    let placeholders = policy
        .read_only
        .iter()
        .filter(|path| !in_git(path) && mount_point::like_placeholder(path))
        .cloned();
    for path in masks.chain(placeholders) {
        let Ok(name) = path.strip_prefix(top) else {
            continue;
        };
        let name = name.as_os_str().as_bytes();
        // A pattern can't hold a line break.
        if name.is_empty() || name.contains(&b'\n') {
            continue;
        }
        patterns.push(b'/');
        for &byte in name {
            if b"\\*?[ ".contains(&byte) {
                patterns.push(b'\\');
            }
            patterns.push(byte);
        }
        patterns.push(b'\n');
    }
    Some((exclude, contents, patterns))
}

#[cfg(target_os = "linux")]
fn prepare_mount_points(policy: &SandboxPolicy) -> Result<Vec<MountPoint>> {
    // A bind mount follows a symlink, leaving the directory entry
    // replaceable even if the target itself is read-only.
    for name in [".git", ".git/hooks", ".git/config"] {
        if policy.cwd.join(name).is_symlink() {
            return Err(FnoxError::Config(format!(
                "bwrap cannot protect {name} because it is a symlink"
            )));
        }
    }
    // Rebinding the host temporary directory through a symlink exposes
    // private state. Skipping the bind could leave Git hooks writable.
    let tmp = canonicalize_lossy(Path::new("/tmp"));
    for path in &policy.read_only {
        let target = follow_links(path);
        if target != *path && tmp.starts_with(&target) {
            return Err(FnoxError::Config(format!(
                "bwrap cannot protect {} through a symlink to {}",
                path.display(),
                target.display()
            )));
        }
    }
    let paths = policy
        .hide
        .iter()
        .map(|hidden| &hidden.path)
        .filter(|path| !hidden_by_tmpfs(path, policy) && !policy.links_to_hidden(path))
        .chain(&policy.read_only)
        .filter_map(|path| writable_mount_target(path, policy))
        .filter(|path| path.symlink_metadata().is_err() || mount_point::like_placeholder(path))
        .collect::<std::collections::BTreeSet<_>>();
    // A fresh /tmp already hides the registry. Only initialize it if a
    // placeholder might be shared, or a bind can expose its host path.
    if paths.is_empty() && !binds_registry_parent(policy) {
        return Ok(Vec::new());
    }
    drop(mount_point::lock_registry()?);
    let mut points = Vec::new();
    for path in paths
        .into_iter()
        .filter(|path| !mount_point::reserved(path))
    {
        if let Some(point) = MountPoint::acquire(path)? {
            points.push(point);
        }
    }
    Ok(points)
}

/// Expands `~` and resolves a relative path against `cwd`, then resolves
/// symlinks.
fn expand(entry: &str, home: &Path, cwd: &Path) -> PathBuf {
    let path = expand_literal(entry, home, cwd);
    std::fs::canonicalize(&path).unwrap_or(path)
}

/// Expands `~` and resolves a relative path against `cwd`, keeping symlinks.
fn expand_literal(entry: &str, home: &Path, cwd: &Path) -> PathBuf {
    let path = if entry == "~" {
        home.to_path_buf()
    } else if let Some(rest) = entry.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(entry)
    };
    if path.is_relative() {
        cwd.join(path)
    } else {
        path
    }
}

/// Whether `path` is in the fresh `/dev` or `/proc` that `bwrap` mounts
/// whatever the command may read, so a mask there is still needed and a
/// readable path or link there must not be mounted.
fn provided_by_backend(path: &Path) -> bool {
    path.starts_with("/dev") || path.starts_with("/proc")
}

/// Whether the sandbox's own `/tmp` or `/run` already hides `path`, so that it
/// is not worth (or possible) mounting over.
fn hidden_by_tmpfs(path: &Path, policy: &SandboxPolicy) -> bool {
    (path.starts_with("/tmp") || path.starts_with("/run"))
        && !policy
            .writable
            .iter()
            .chain(&policy.read_only)
            .any(|bound| path.starts_with(bound))
}

/// The paths that `bwrap` keeps read-only, and whether each exists. A missing
/// one is kept from being created.
fn read_only_mounts(policy: &SandboxPolicy) -> Vec<(&Path, bool)> {
    let mut mounts = Vec::new();
    for path in &policy.read_only {
        // Don't rebind a host ancestor of the registry through an alias
        // such as .git/hooks -> /tmp after installing the fresh /tmp.
        #[cfg(target_os = "linux")]
        if mount_point::reserved(path)
            || mount_point::registry().is_some_and(|dir| {
                let target = follow_links(path);
                target != *path && dir.starts_with(target)
            })
        {
            continue;
        }
        let exists = path.exists();
        if exists || writable_mount_target(path, policy).is_some() {
            mounts.push((path.as_path(), exists));
        }
    }
    mounts
}

/// How `bwrap` hides one of `policy.hide`.
#[derive(Debug, PartialEq, Eq)]
enum Mask {
    /// A mount over this path, which is a directory or not.
    Mount(PathBuf, bool),
    /// Nothing yet: the path is missing, and the command can't create it, or
    /// it leads through a symlink to another hidden path. A mount would need a
    /// placeholder in, for example, the home directory, or go over what the
    /// link leads to. `watch` mounts over what appears at the path itself.
    WhenCreated(PathBuf),
}

/// How `bwrap` hides `policy.hide`.
fn hidden_masks(policy: &SandboxPolicy) -> Vec<Mask> {
    let mut masks = Vec::new();
    for hidden in &policy.hide {
        #[cfg(target_os = "linux")]
        if mount_point::reserved(&hidden.path) {
            continue;
        }
        // Nothing to hide where nothing is mounted.
        if hidden_by_tmpfs(&hidden.path, policy)
            || !(policy.exposes(&hidden.path) || provided_by_backend(&hidden.path))
        {
            continue;
        }
        masks.push(if policy.links_to_hidden(&hidden.path) {
            Mask::WhenCreated(hidden.path.clone())
        } else if let Ok(metadata) = hidden.path.metadata() {
            // It may have been created since the policy was made.
            Mask::Mount(hidden.path.clone(), metadata.is_dir())
        } else if writable_mount_target(&hidden.path, policy).is_some() {
            Mask::Mount(mask_target(&hidden.path), false)
        } else {
            Mask::WhenCreated(hidden.path.clone())
        });
    }
    masks
}

/// The `bwrap` flags that every sandbox starts with. The startup check uses
/// them too, so a machine that would reject one fails before secrets are
/// resolved.
const BASE_FLAGS: &[&str] = &[
    "--die-with-parent",
    // Without a session of its own the command could push keystrokes into the
    // terminal that started it.
    "--new-session",
    "--unshare-net",
    "--unshare-pid",
    "--unshare-ipc",
    "--unshare-uts",
    "--cap-drop",
    "ALL",
];

/// Fresh `/dev`, `/proc`, `/tmp` and `/run`, mounted after the root.
const SYSTEM_MOUNTS: &[&str] = &[
    "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp", "--tmpfs", "/run",
];

/// The `bwrap` arguments up to and including the command to run inside.
/// `socket` is the proxy's, and the ones for `loopback_ports` are in `dir`.
/// `excludes` are files to show in place of others, from [`git_excludes`].
pub fn bwrap_args(
    policy: &SandboxPolicy,
    exe: &Path,
    socket: &Path,
    dir: &Path,
    ca: &Path,
    excludes: &[(PathBuf, PathBuf)],
    command: &[String],
) -> Vec<OsString> {
    let mut args: Vec<OsString> = BASE_FLAGS.iter().map(OsString::from).collect();
    let mut push = |parts: &[&std::ffi::OsStr]| args.extend(parts.iter().map(|p| p.to_os_string()));
    let s = |text: &'static str| std::ffi::OsStr::new(text);

    if policy.readable.is_none() {
        push(&[s("--ro-bind"), s("/"), s("/")]);
    }
    push(
        &SYSTEM_MOUNTS
            .iter()
            .map(std::ffi::OsStr::new)
            .collect::<Vec<_>>(),
    );
    match &policy.readable {
        None => {}
        // Without a root mount, the command starts from an empty root.
        // Mounting over the fresh /dev, /proc, /tmp or /run, or over a path
        // the empty /tmp hides, would expose the host's.
        Some(roots) => {
            for root in roots
                .iter()
                .filter(|root| !provided_by_backend(root) && !hidden_by_tmpfs(root, policy))
            {
                push(&[s("--ro-bind"), root.as_os_str(), root.as_os_str()]);
            }
            // The fresh /dev and /proc have their own entries, which a link
            // would collide with.
            for (path, target) in policy
                .links
                .iter()
                .filter(|(path, _)| !provided_by_backend(path))
            {
                push(&[s("--symlink"), target.as_os_str(), path.as_os_str()]);
            }
        }
    }
    for path in &policy.writable {
        push(&[s("--bind"), path.as_os_str(), path.as_os_str()]);
    }
    // A plain `--bind` mounts without device access. A device unplugged since
    // the policy was built is skipped, like any other missing one.
    for path in &policy.devices {
        push(&[s("--dev-bind-try"), path.as_os_str(), path.as_os_str()]);
    }
    for (path, target) in &policy.device_links {
        push(&[s("--symlink"), target.as_os_str(), path.as_os_str()]);
    }
    for (path, exists) in read_only_mounts(policy) {
        // A missing one that has its placeholder by now exists here.
        let source = if exists { path } else { Path::new("/dev/null") };
        let target = if exists {
            path.to_path_buf()
        } else {
            mask_target(path)
        };
        push(&[s("--ro-bind"), source.as_os_str(), target.as_os_str()]);
    }
    for (source, target) in excludes {
        push(&[s("--ro-bind"), source.as_os_str(), target.as_os_str()]);
    }
    let [bridge_exe, bridge_socket, bridge_ca] =
        ["fnox", "proxy.sock", "ca.pem"].map(|name| Path::new(SANDBOX_DIR).join(name));
    push(&[s("--ro-bind"), exe.as_os_str(), bridge_exe.as_os_str()]);
    push(&[s("--bind"), socket.as_os_str(), bridge_socket.as_os_str()]);
    push(&[s("--ro-bind"), ca.as_os_str(), bridge_ca.as_os_str()]);
    for &port in &policy.loopback_ports {
        push(&[
            s("--bind"),
            port_socket(dir, port).as_os_str(),
            port_socket(Path::new(SANDBOX_DIR), port).as_os_str(),
        ]);
    }
    // Mask after binds that could expose the registry, before hide rules.
    #[cfg(target_os = "linux")]
    if let Some(registry) = mount_point::registry()
        && policy.exposes(registry)
        && !hidden_by_tmpfs(registry, policy)
    {
        push(&[s("--tmpfs"), registry.as_os_str()]);
    }
    for mask in hidden_masks(policy) {
        let Mask::Mount(target, is_dir) = mask else {
            continue;
        };
        if is_dir {
            push(&[s("--tmpfs"), target.as_os_str()]);
        } else {
            push(&[s("--ro-bind"), s("/dev/null"), target.as_os_str()]);
        }
    }
    push(&[s("--chdir"), policy.cwd.as_os_str(), s("--")]);

    args.push(bridge_exe.into_os_string());
    args.extend(
        [
            "sandbox-bridge",
            "--port",
            &BRIDGE_PORT.to_string(),
            "--socket",
        ]
        .map(OsString::from),
    );
    args.push(bridge_socket.into_os_string());
    for port in &policy.loopback_ports {
        args.push("--forward".into());
        args.push(port.to_string().into());
    }
    args.push("--".into());
    args.extend(command.iter().map(OsString::from));
    args
}

/// The Unix socket in `dir` that carries connections to the host's `port`.
pub(crate) fn port_socket(dir: &Path, port: u16) -> PathBuf {
    dir.join(format!("port-{port}.sock"))
}

/// Connections to forwarded ports that may be open at once.
#[cfg(target_os = "linux")]
const MAX_FORWARDED: usize = 128;

/// One of the [`MAX_FORWARDED`] connections, given back when dropped.
#[cfg(target_os = "linux")]
struct Slot(std::sync::Arc<std::sync::atomic::AtomicUsize>);

#[cfg(target_os = "linux")]
impl Slot {
    /// Takes a slot if one is free. The listeners of several ports share the
    /// count, so checking and counting are one step.
    fn take(open: &std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Option<Self> {
        use std::sync::atomic::Ordering;
        if open.fetch_add(1, Ordering::AcqRel) >= MAX_FORWARDED {
            open.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self(open.clone()))
    }
}

#[cfg(target_os = "linux")]
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// Carries each allowed port of the host into the sandbox's own network
/// namespace through a socket in `dir`, which `fnox sandbox-bridge` offers on
/// the same port inside.
#[cfg(target_os = "linux")]
fn forward_ports(ports: &[u16], dir: &Path) -> Result<()> {
    // Each connection costs fnox two threads, outside the sandbox, so the
    // command only gets so many at once, over all the ports together.
    let open = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    for &port in ports {
        // The sandbox's network namespace gives an unprivileged command no
        // ports below 1024.
        if port < 1024 || port == BRIDGE_PORT {
            return Err(FnoxError::Config(format!(
                "the bwrap sandbox cannot forward port {port}; sandbox_allow_loopback_ports \
                 takes ports from 1024, except {BRIDGE_PORT}"
            )));
        }
        let listener =
            std::os::unix::net::UnixListener::bind(port_socket(dir, port)).map_err(|error| {
                FnoxError::Config(format!(
                    "failed to forward port {port} to the sandbox: {error}"
                ))
            })?;
        let open = open.clone();
        crate::commands::sandbox_bridge::accept_each(
            port,
            move || listener.accept(),
            move |(client, _)| {
                let slot = Slot::take(&open)?;
                Some(move || {
                    let _slot = slot;
                    if let Ok(service) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                        crate::commands::sandbox_bridge::relay(client, service);
                    }
                })
            },
        )?;
    }
    Ok(())
}

/// The seatbelt profile for `sandbox-exec`: everything is allowed except
/// network access (other than to `proxy_port` and what `policy` allows on this machine), writes
/// outside `policy.writable` and temporary directories, reads of hidden
/// paths (and, with `policy.readable`, of anything outside it), launching
/// apps through Launch Services (`open`), which would start them outside the
/// sandbox, Apple Events, which could tell a running app such as Terminal to
/// do so, the service that changes the user's settings on the command's
/// behalf, and, unless `policy.keychain`, the services that hand out keychain
/// items.
pub fn seatbelt_profile(policy: &SandboxPolicy, proxy_port: u16) -> String {
    let quote = |path: &Path| {
        let text = path.to_string_lossy();
        format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
    };
    let mut profile = String::from(
        "(version 1)\n(allow default)\n(deny network*)\n(deny lsopen)\n(deny appleevent-send)\n",
    );
    // Keep normal terminal I/O but never let the child queue input.
    // Darwin TIOCSTI = _IOW('t', 114, char). Avoid relying on the
    // sandbox compiler exposing a symbolic name for it.
    profile.push_str("(deny file-ioctl (ioctl-command #x80017472))\n");
    for service in PREFERENCES_SERVICES {
        profile.push_str(&format!("(deny mach-lookup (global-name \"{service}\"))\n"));
    }
    if !policy.keychain {
        for service in KEYCHAIN_SERVICES {
            profile.push_str(&format!("(deny mach-lookup (global-name \"{service}\"))\n"));
        }
    }
    profile.push_str(&format!(
        "(allow network-outbound (remote ip \"localhost:{proxy_port}\"))\n"
    ));
    if policy.loopback {
        // `sandbox-exec` cannot tell the command's own servers from others,
        // and checks who may connect only when it starts listening, against
        // its own address, where "localhost" covers every address of this
        // machine.
        profile.push_str(
            "(allow network-bind network-inbound (local ip \"localhost:*\"))\n\
             (allow network-outbound (remote ip \"localhost:*\"))\n",
        );
    } else {
        for port in &policy.loopback_ports {
            profile.push_str(&format!(
                "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
            ));
        }
    }
    profile.push_str("(deny file-write*)\n(allow file-write*\n");
    profile.push_str(
        "  (regex #\"^/dev/(null|zero|tty|ttys[0-9]+|dtracehelper|random|urandom|fd/[0-9]+)$\")\n",
    );
    for temp in MACOS_TEMP_DIRS {
        profile.push_str(&format!("  (subpath \"{temp}\")\n"));
    }
    for path in &policy.writable {
        profile.push_str(&format!("  (subpath {})\n", quote(path)));
    }
    // Reading them is allowed already, with the rest of /dev.
    for path in &policy.devices {
        profile.push_str(&format!("  (subpath {})\n", quote(path)));
    }
    profile.push_str(")\n");
    // xcrun shares its cache with tools outside the sandbox. Match the
    // name even when the file is absent or TMPDIR was overridden.
    let temp = canonicalize_lossy(&std::env::temp_dir());
    profile.push_str(&format!(
        "(deny file-write* (require-all (require-any (subpath \"/private/var/folders\") (subpath \"/private/tmp\") (subpath {})) (regex #\"/[xX][cC][rR][uU][nN]_[dD][bB]($|/|-)\")))\n",
        quote(&temp)
    ));
    if let Some(roots) = &policy.readable {
        // Looking up a path's attributes reveals that it exists, not what it
        // holds, and resolving any path needs it.
        profile.push_str("(deny file-read*)\n(allow file-read-metadata)\n(allow file-read*\n");
        profile.push_str("  (literal \"/\")\n");
        for root in roots {
            profile.push_str(&format!("  (subpath {})\n", quote(root)));
        }
        profile.push_str(")\n");
    }
    for path in &policy.read_only {
        profile.push_str(&format!("(deny file-write* (subpath {}))\n", quote(path)));
    }
    for hidden in &policy.hide {
        let kind = if hidden.is_dir { "subpath" } else { "literal" };
        profile.push_str(&format!(
            "(deny file-read* file-write* ({kind} {}))\n",
            quote(&hidden.path)
        ));
        // The readable paths allow `file-read-metadata` by name, which a
        // `file-read*` deny does not override.
        if policy.readable.is_some() {
            profile.push_str(&format!(
                "(deny file-read-metadata ({kind} {}))\n",
                quote(&hidden.path)
            ));
        }
    }
    // The rules above go by path. Moving a directory on the way to one would
    // take the files in it out of reach of its rule, and moving another
    // directory there would put files in place that the rule keeps from being
    // written.
    let mut pinned = std::collections::BTreeSet::new();
    let mut missing = std::collections::BTreeSet::new();
    for path in policy
        .read_only
        .iter()
        .chain(policy.hide.iter().map(|hidden| &hidden.path))
    {
        let mut absent = None;
        for parent in path.ancestors().skip(1) {
            if parent.parent().is_none() {
                break;
            }
            if parent.symlink_metadata().is_ok() {
                pinned.insert(parent);
            } else {
                absent = Some(parent);
            }
        }
        missing.extend(absent);
    }
    for path in pinned {
        profile.push_str(&format!(
            "(deny file-write-unlink (literal {}))\n",
            quote(path)
        ));
    }
    for path in missing {
        profile.push_str(&format!("(deny file-write* (literal {}))\n", quote(path)));
    }
    profile
}

/// A command ready to start, and what the child needs to know about it.
pub struct Launch {
    pub program: OsString,
    pub args: Vec<OsString>,
    /// The `HTTPS_PROXY` URL as the child sees it.
    pub proxy_url: String,
    /// The proxy's CA bundle as the child sees it.
    pub ca_path: PathBuf,
    /// Keep these alive until the sandbox has stopped.
    pub mount_points: Vec<MountPoint>,
    /// What to watch while the command runs, where replacing a hidden file
    /// would reveal it.
    pub protections: Protections,
    /// Variables the sandbox sets for the child.
    pub env: Vec<(String, OsString)>,
}

/// A sandbox that has been checked to work on this machine.
pub struct Sandbox {
    policy: SandboxPolicy,
    #[cfg(target_os = "linux")]
    backend: Backend,
}

#[cfg(target_os = "linux")]
enum Backend {
    Bwrap {
        socket_dir: tempfile::TempDir,
    },
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    Landlock(landlock::Confinement),
}

impl Sandbox {
    /// Fails unless the platform's sandbox tool is present and works.
    /// `backend` only matters on Linux.
    pub fn prepare(policy: SandboxPolicy, backend: SandboxBackend) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let backend = match backend {
                SandboxBackend::Bwrap => {
                    check_bwrap()?;
                    let socket_dir = tempfile::Builder::new()
                        .prefix("fnox-sandbox-")
                        .tempdir()
                        .map_err(|error| {
                            FnoxError::Config(format!(
                                "failed to create the sandbox directory: {error}"
                            ))
                        })?;
                    forward_ports(&policy.loopback_ports, socket_dir.path())?;
                    Backend::Bwrap { socket_dir }
                }
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                SandboxBackend::Landlock => {
                    Backend::Landlock(landlock::Confinement::prepare(&policy)?)
                }
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                SandboxBackend::Landlock => {
                    return Err(FnoxError::Config(
                        "the landlock sandbox is only supported on x86_64 and aarch64".to_string(),
                    ));
                }
            };
            Ok(Self { policy, backend })
        }
        #[cfg(target_os = "macos")]
        {
            let _ = backend;
            if !Path::new(SANDBOX_EXEC).exists() {
                return Err(FnoxError::Config(format!(
                    "the sandbox needs {SANDBOX_EXEC}, which was not found"
                )));
            }
            Ok(Self { policy })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (policy, backend);
            Err(FnoxError::Config(
                "the proxy sandbox is only supported on Linux and macOS".to_string(),
            ))
        }
    }

    /// How the proxy should accept the sandboxed command's connections.
    pub fn listener(&self) -> ProxyListener {
        #[cfg(target_os = "linux")]
        {
            match &self.backend {
                Backend::Bwrap { socket_dir } => {
                    ProxyListener::Unix(socket_dir.path().join("proxy.sock"))
                }
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                Backend::Landlock(_) => ProxyListener::Loopback,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            ProxyListener::Loopback
        }
    }

    /// Wraps `command` so it runs inside the sandbox.
    pub fn launch(&self, proxy: &ProxyEndpoint, command: &[String]) -> Result<Launch> {
        #[cfg(target_os = "linux")]
        {
            match &self.backend {
                Backend::Bwrap { socket_dir } => {
                    let exe = env::current_exe().map_err(|error| {
                        FnoxError::Config(format!("failed to locate the fnox executable: {error}"))
                    })?;
                    let socket = proxy.socket.as_ref().expect("bwrap needs a socket");
                    let mut policy = self.policy.clone();
                    protect_bwrap_git(&mut policy)?;
                    let mount_points = prepare_mount_points(&policy)?;
                    let mut excludes = Vec::new();
                    for (index, (target, contents)) in git_excludes(&policy).into_iter().enumerate()
                    {
                        let source = socket_dir.path().join(format!("exclude-{index}"));
                        std::fs::write(&source, contents)?;
                        excludes.push((source, target));
                    }
                    let args = bwrap_args(
                        &policy,
                        &exe,
                        socket,
                        socket_dir.path(),
                        &proxy.ca,
                        &excludes,
                        command,
                    );
                    let bridge: std::net::SocketAddr = ([127, 0, 0, 1], BRIDGE_PORT).into();
                    Ok(Launch {
                        program: "bwrap".into(),
                        args,
                        proxy_url: proxy.session_url(bridge),
                        ca_path: Path::new(SANDBOX_DIR).join("ca.pem"),
                        mount_points,
                        protections: Protections::new(&policy),
                        env: Vec::new(),
                    })
                }
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                Backend::Landlock(confinement) => Ok(Launch {
                    program: command[0].clone().into(),
                    args: command[1..].iter().map(OsString::from).collect(),
                    proxy_url: proxy.proxy_url().expect("a loopback proxy has a proxy URL"),
                    // The CA's own directory is hidden with the rest of /tmp.
                    ca_path: confinement.place_ca(&proxy.ca)?,
                    mount_points: Vec::new(),
                    protections: Protections::default(),
                    env: confinement.env(),
                }),
            }
        }
        #[cfg(target_os = "macos")]
        {
            let address = proxy.address.expect("a loopback proxy has an address");
            let mut policy = self.policy.clone();
            protect_seatbelt_git(&mut policy)?;
            // Pin the cache's ancestors too. The system temp directory
            // from confstr can differ from the one selected by TMPDIR.
            for temp in [
                fnox_client::RuntimeEnv::from_process().tmpdir,
                std::env::temp_dir(),
            ] {
                let cache = canonicalize_lossy(&temp).join("xcrun_db");
                // Seatbelt prevents making new links but cannot find an
                // existing hard link by the name of the cache.
                use std::os::unix::fs::MetadataExt;
                match cache.metadata() {
                    Ok(meta) if meta.is_file() && meta.nlink() > 1 => {
                        return Err(FnoxError::Config(format!(
                            "the sandbox cannot protect {} because it has multiple hard links",
                            cache.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(FnoxError::Config(format!(
                            "the sandbox cannot check {}: {error}",
                            cache.display()
                        )));
                    }
                }
                policy.read_only.extend(with_links(&cache));
            }
            let mut args = vec![
                OsString::from("-p"),
                OsString::from(seatbelt_profile(&policy, address.port())),
            ];
            args.extend(command.iter().map(OsString::from));
            Ok(Launch {
                program: SANDBOX_EXEC.into(),
                args,
                proxy_url: proxy.proxy_url().expect("a loopback proxy has a proxy URL"),
                ca_path: proxy.ca.clone(),
                mount_points: Vec::new(),
                protections: Protections::default(),
                env: Vec::new(),
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (proxy, command);
            unreachable!("prepare fails on this platform")
        }
    }

    /// Whether every process of the command ends with the sandbox, as they do
    /// in a PID namespace.
    pub fn contains_processes(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            matches!(self.backend, Backend::Bwrap { .. })
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Applies what the sandbox does to the command as it starts, after
    /// [`Sandbox::launch`] has built it.
    pub fn confine(
        &self,
        command: &mut tokio::process::Command,
        proxy: &ProxyEndpoint,
    ) -> Result<()> {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Backend::Landlock(confinement) = &self.backend {
            let Some(std::net::SocketAddr::V4(proxy)) = proxy.address else {
                return Err(FnoxError::Config(
                    "the landlock sandbox needs the proxy on 127.0.0.1".to_string(),
                ));
            };
            return confinement.apply(command, proxy);
        }
        let _ = (command, proxy);
        Ok(())
    }

    /// Stops the command's processes that outlived it. Under `bwrap` and
    /// `sandbox-exec` they end with the sandbox. An error if some could not
    /// be stopped.
    pub fn stop_remaining(&self) -> Result<()> {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        if let Backend::Landlock(_) = &self.backend {
            let remaining = landlock::stop_remaining().map_err(|error| {
                FnoxError::Config(format!(
                    "the landlock sandbox could not look for processes the command left behind: {error}"
                ))
            })?;
            if remaining > 0 {
                return Err(FnoxError::Config(format!(
                    "the landlock sandbox could not stop {remaining} processes the command left behind; they are still running"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// Runs a throwaway command in a sandbox with the flags the real one uses, so
/// a machine that forbids user namespaces is reported before secrets are
/// resolved.
#[cfg(target_os = "linux")]
fn check_bwrap() -> Result<()> {
    let exe = env::current_exe().map_err(|error| {
        FnoxError::Config(format!("failed to locate the fnox executable: {error}"))
    })?;
    let bridge_exe = Path::new(SANDBOX_DIR).join("fnox");
    let output = std::process::Command::new("bwrap")
        .args(BASE_FLAGS)
        .args(["--ro-bind", "/", "/"])
        .args(SYSTEM_MOUNTS)
        // Bound in as the real launch does, since the tmpfs on /tmp and /run
        // would hide a binary that lives there.
        .arg("--ro-bind")
        .arg(&exe)
        .arg(&bridge_exe)
        .arg("--")
        .arg(&bridge_exe)
        .arg("--version")
        .output();
    match output {
        Ok(output) if output.status.success() => Ok(()),
        Ok(output) => Err(FnoxError::Config(format!(
            "the sandbox could not start: {}. bwrap needs unprivileged user namespaces; \
             where they are unavailable, try `sandbox_backend = \"landlock\"`. \
             See https://fnox.jdx.dev/guide/proxy#sandbox",
            String::from_utf8_lossy(&output.stderr).trim()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(FnoxError::Config(
            "the sandbox needs `bwrap` (bubblewrap) on PATH; install the bubblewrap package"
                .to_string(),
        )),
        Err(error) => Err(FnoxError::Config(format!("failed to run bwrap: {error}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy_in(root: &Path, config: &ProxyConfig) -> SandboxPolicy {
        // The temporary directory is behind a link on macOS, which would add
        // the names that lead through it.
        let root = &std::fs::canonicalize(root).unwrap();
        let home = root.join("home");
        let cwd = root.join("project");
        for dir in [".ssh", ".config/fnox", ".aws"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        std::fs::create_dir_all(cwd.join(".git/hooks")).unwrap();
        std::fs::write(cwd.join("fnox.toml"), "").unwrap();
        std::fs::write(cwd.join(".git/config"), "").unwrap();
        std::fs::write(home.join(".config/fnox/age.txt"), "").unwrap();
        // A system directory, and one that is a link to it, as `/bin` is to
        // `/usr/bin` on a merged-`/usr` system.
        std::fs::create_dir_all(root.join("usr/bin")).unwrap();
        if !root.join("bin").exists() {
            std::os::unix::fs::symlink("usr/bin", root.join("bin")).unwrap();
        }
        SandboxPolicy::build(PolicyInputs {
            cwd: std::fs::canonicalize(&cwd).unwrap(),
            cwd_writable: true,
            home: std::fs::canonicalize(&home).unwrap(),
            account_home: None,
            fnox_dirs: vec![home.join(".config/fnox"), home.join("missing")],
            fnox_files: vec![cwd.join("fnox.toml"), home.join(".config/fnox/age.txt")],
            environment: Vec::new(),
            system_paths: ["usr", "bin", "lib"]
                .iter()
                .map(|path| std::fs::canonicalize(root).unwrap().join(path))
                .collect(),
            config,
        })
    }

    /// The names of the hidden paths, without the macOS Keychain directory,
    /// which has its own test, and the missing ones every home has in common.
    fn hidden(policy: &SandboxPolicy) -> Vec<String> {
        policy
            .hide
            .iter()
            .filter(|hidden| !hidden.path.ends_with(MACOS_KEYCHAIN_PATH))
            .filter(|hidden| {
                hidden.path.exists()
                    || !CREDENTIAL_PATHS
                        .iter()
                        .any(|path| hidden.path.ends_with(path))
            })
            .map(|hidden| {
                hidden
                    .path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_string()
            })
            .collect()
    }

    #[test]
    fn hides_fnox_state_and_credentials() {
        let root = tempfile::tempdir().unwrap();
        let policy = policy_in(root.path(), &ProxyConfig::default());
        // `age.txt` is inside the hidden `fnox` directory.
        assert_eq!(
            hidden(&policy),
            [".aws", "fnox", ".ssh", "missing", "fnox.toml"]
        );
        let fnox = policy
            .hide
            .iter()
            .find(|h| h.path.ends_with("fnox"))
            .unwrap();
        assert!(fnox.is_dir);
    }

    #[test]
    fn allow_read_unhides_a_path_and_what_it_contains() {
        let root = tempfile::tempdir().unwrap();
        let config = ProxyConfig {
            sandbox_allow_read: vec!["fnox.toml".to_string(), "~/.aws".to_string()],
            ..ProxyConfig::default()
        };
        let policy = policy_in(root.path(), &config);
        assert_eq!(hidden(&policy), ["fnox", ".ssh", "missing"]);
    }

    #[test]
    fn everything_is_readable_unless_readable_paths_are_listed() {
        let root = tempfile::tempdir().unwrap();
        let policy = policy_in(root.path(), &ProxyConfig::default());
        assert_eq!(policy.readable, None);
        assert!(policy.reads(Path::new("/anything")));
    }

    #[test]
    fn readable_paths_limit_reads_to_them_and_the_defaults() {
        let root = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        let home = base.join("home");
        std::fs::create_dir_all(home.join(".cargo/bin")).unwrap();
        std::fs::create_dir_all(home.join("notes")).unwrap();
        std::fs::create_dir_all(home.join("cache")).unwrap();
        let config = ProxyConfig {
            sandbox_readable: Some(vec![
                "~/.cargo".to_string(),
                "~/.cargo/bin".to_string(),
                "~/.ssh".to_string(),
                "~/does-not-exist".to_string(),
            ]),
            sandbox_allow_write: vec!["~/cache".to_string()],
            sandbox_allow_read: vec!["~/.aws".to_string()],
            ..ProxyConfig::default()
        };
        let policy = policy_in(root.path(), &config);
        // Nested and missing paths are dropped, and a hidden path stays
        // hidden even when listed.
        assert_eq!(
            policy.readable.as_deref().unwrap(),
            [
                home.join(".aws"),
                home.join(".cargo"),
                home.join("cache"),
                base.join("project"),
                base.join("usr"),
            ]
        );
        assert_eq!(policy.links, [(base.join("bin"), PathBuf::from("usr/bin"))]);
        assert!(policy.reads(&base.join("project/src/main.rs")));
        assert!(!policy.reads(&home.join("notes")));
        assert!(hidden(&policy).contains(&".ssh".to_string()));
    }

    // On macOS `/tmp` resolves to `/private/tmp`, which stays readable.
    #[cfg(target_os = "linux")]
    #[test]
    fn readable_paths_in_tmp_or_run_are_an_error_unless_mounted_anyway() {
        let root = tempfile::tempdir().unwrap();
        let config = |entry: &str| ProxyConfig {
            sandbox_readable: Some(vec![entry.to_string()]),
            ..ProxyConfig::default()
        };
        let policy = policy_in(root.path(), &ProxyConfig::default());
        let (home, cwd) = (root.path().join("home"), policy.cwd.clone());
        for entry in ["/run/user/1000/bus", "/tmp", "/tmp/elsewhere/file"] {
            let error = check_readable_outside_tmp(&policy, &config(entry), &home, &cwd)
                .unwrap_err()
                .to_string();
            assert!(error.contains("always hides /tmp and /run"), "{error}");
        }
        // The working directory, here in /tmp, is mounted anyway.
        let inside = cwd.join("src").to_string_lossy().to_string();
        check_readable_outside_tmp(&policy, &config(&inside), &home, &cwd).unwrap();
        check_readable_outside_tmp(&policy, &config("/usr"), &home, &cwd).unwrap();
    }

    #[test]
    fn listing_the_root_leaves_everything_readable() {
        let root = tempfile::tempdir().unwrap();
        let config = ProxyConfig {
            sandbox_readable: Some(vec!["/".to_string()]),
            ..ProxyConfig::default()
        };
        let policy = policy_in(root.path(), &config);
        assert_eq!(policy.readable, None);
        assert!(policy.links.is_empty());
    }

    #[test]
    fn symlinks_along_a_path_are_found_where_they_live() {
        let root = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        // `home` -> `var/home`, and inside it `tools` -> `opt`.
        std::fs::create_dir_all(base.join("var/home/opt/bin")).unwrap();
        std::os::unix::fs::symlink("var/home", base.join("home")).unwrap();
        std::os::unix::fs::symlink("opt", base.join("var/home/tools")).unwrap();
        assert_eq!(
            symlinks_along(&base.join("home/tools/bin")),
            [
                (base.join("home"), PathBuf::from("var/home")),
                (base.join("var/home/tools"), PathBuf::from("opt")),
            ]
        );
        assert_eq!(symlinks_along(&base.join("var/home/opt")), []);
    }

    #[test]
    fn symlinks_inside_a_link_target_are_found() {
        let root = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        // `home/tools` -> `current` -> `../opt/tools`.
        std::fs::create_dir_all(base.join("opt/tools")).unwrap();
        std::fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink("current", base.join("home/tools")).unwrap();
        std::os::unix::fs::symlink("../opt/tools", base.join("home/current")).unwrap();
        assert_eq!(
            symlinks_along(&base.join("home/tools")),
            [
                (base.join("home/tools"), PathBuf::from("current")),
                (base.join("home/current"), PathBuf::from("../opt/tools")),
            ]
        );
        // A loop stops the search instead of recursing forever.
        std::os::unix::fs::symlink("loop-b", base.join("loop-a")).unwrap();
        std::os::unix::fs::symlink("loop-a", base.join("loop-b")).unwrap();
        assert_eq!(symlinks_along(&base.join("loop-a/x")), []);
    }

    #[test]
    fn links_in_allow_write_and_allow_read_names_are_kept() {
        let root = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(root.path()).unwrap();
        std::fs::create_dir_all(base.join("srv/cache")).unwrap();
        std::fs::create_dir_all(base.join("srv/data")).unwrap();
        std::fs::create_dir_all(base.join("home")).unwrap();
        std::os::unix::fs::symlink(base.join("srv/cache"), base.join("home/cache-link")).unwrap();
        std::os::unix::fs::symlink(base.join("srv/data"), base.join("home/data-link")).unwrap();
        let config = ProxyConfig {
            sandbox_readable: Some(Vec::new()),
            sandbox_allow_write: vec!["~/cache-link".to_string()],
            sandbox_allow_read: vec!["~/data-link".to_string()],
            ..ProxyConfig::default()
        };
        let policy = policy_in(root.path(), &config);
        assert!(
            policy
                .links
                .contains(&(base.join("home/cache-link"), base.join("srv/cache")))
        );
        assert!(
            policy
                .links
                .contains(&(base.join("home/data-link"), base.join("srv/data")))
        );
    }

    #[test]
    fn deny_read_and_allow_write_resolve_relative_to_the_project() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("project/secrets")).unwrap();
        std::fs::create_dir_all(root.path().join("home/.cache")).unwrap();
        let config = ProxyConfig {
            sandbox_deny_read: vec!["secrets".to_string()],
            sandbox_allow_write: vec!["~/.cache".to_string(), "~/missing".to_string()],
            ..ProxyConfig::default()
        };
        let policy = policy_in(root.path(), &config);
        assert!(hidden(&policy).contains(&"secrets".to_string()));
        assert_eq!(policy.writable.len(), 2);
        assert!(policy.writable[1].ends_with("home/.cache"));
    }

    #[test]
    fn git_hooks_and_config_are_read_only() {
        let root = tempfile::tempdir().unwrap();
        let policy = policy_in(root.path(), &ProxyConfig::default());
        assert_eq!(policy.read_only.len(), GIT_CODE_PATHS.len());
        assert!(
            policy
                .read_only
                .iter()
                .all(|path| path.starts_with(&policy.cwd))
        );
    }

    /// A policy for a project directory inside `root`; `root` also holds the
    /// home directory, which is therefore outside the writable project.
    fn project(root: &Path, fnox_files: &[&str], config: &ProxyConfig) -> SandboxPolicy {
        std::fs::create_dir_all(root.join("project")).unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        let cwd = std::fs::canonicalize(root.join("project")).unwrap();
        let mut policy = SandboxPolicy::build(PolicyInputs {
            cwd: cwd.clone(),
            cwd_writable: true,
            home: std::fs::canonicalize(root.join("home")).unwrap(),
            account_home: None,
            fnox_dirs: Vec::new(),
            fnox_files: fnox_files.iter().map(|file| cwd.join(file)).collect(),
            environment: Vec::new(),
            system_paths: Vec::new(),
            config,
        });
        // Not part of what these tests check, and bubblewrap never sees it.
        policy
            .hide
            .retain(|hidden| !hidden.path.ends_with(MACOS_KEYCHAIN_PATH));
        policy
    }

    #[test]
    fn bwrap_protects_git_entries_across_writable_roots() {
        let root = tempfile::tempdir().unwrap();
        let extra = root.path().join("extra");
        std::fs::create_dir_all(extra.join("nested/.git")).unwrap();
        let config = ProxyConfig {
            sandbox_allow_write: vec!["../extra".into()],
            sandbox_allow_read: vec!["fnox.toml".into()],
            ..Default::default()
        };
        let cwd = root.path().join("project");
        std::fs::create_dir_all(cwd.join(".git/worktrees/wt")).unwrap();
        std::fs::create_dir_all(cwd.join(".worktrees/wt")).unwrap();
        std::fs::write(
            cwd.join(".worktrees/wt/.git"),
            "gitdir: ../../.git/worktrees/wt",
        )
        .unwrap();
        let mut policy = project(root.path(), &["fnox.toml"], &config);
        protect_bwrap_git(&mut policy).unwrap();
        let args = argv(&policy);
        assert!(policy.read_only.contains(&policy.cwd.join("fnox.toml")));
        assert!(!policy.read_only.contains(&policy.cwd.join(".git/hooks")));
        for path in [
            policy.cwd.join(".git"),
            policy.cwd.join(".worktrees/wt/.git"),
            extra.canonicalize().unwrap().join("nested/.git"),
        ] {
            let name = path.to_str().unwrap();
            let mount = position(&args, &["--ro-bind", name, name]).unwrap();
            let mut child = mount;
            for parent in path
                .ancestors()
                .skip(1)
                .take_while(|p| *p != policy.cwd.parent().unwrap())
            {
                let name = parent.to_str().unwrap();
                let bind = position(&args, &["--bind", name, name]).unwrap();
                assert!(bind < child);
                child = bind;
            }
        }
    }

    #[test]
    fn bwrap_refuses_writable_git_paths_from_a_subdirectory() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".git/hooks")).unwrap();
        let policy = |path: &str| {
            let config = ProxyConfig {
                sandbox_allow_write: vec![path.into()],
                ..Default::default()
            };
            project(root.path(), &[], &config)
        };
        assert!(protect_bwrap_git(&mut policy("../.git/hooks")).is_err());
        protect_bwrap_git(&mut policy("../.git")).unwrap();
    }

    #[test]
    fn bwrap_keeps_a_listed_git_dir_writable_but_not_what_runs_code() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().join("project");
        std::fs::create_dir_all(cwd.join(".git/worktrees/wt")).unwrap();
        std::fs::create_dir_all(cwd.join("nested/.git")).unwrap();
        std::fs::write(cwd.join(".git/HEAD"), "").unwrap();
        std::fs::write(cwd.join(".git/worktrees/wt/commondir"), "../..").unwrap();
        let config = ProxyConfig {
            sandbox_allow_write: vec![".git".into()],
            ..Default::default()
        };
        let mut policy = project(root.path(), &[], &config);
        protect_bwrap_git(&mut policy).unwrap();
        let args = argv(&policy);
        let git = policy.cwd.join(".git");
        assert!(!policy.read_only.contains(&git));
        assert!(policy.read_only.contains(&git.join("modules")));
        for dir in [git.clone(), git.join("worktrees/wt")] {
            let name = dir.to_str().unwrap();
            let pin = position(&args, &["--bind", name, name]).unwrap();
            for code in GIT_CODE_PATHS {
                let path = dir.join(code);
                assert!(policy.read_only.contains(&path), "{}", path.display());
                let mount = args
                    .windows(3)
                    .position(|part| part[0] == "--ro-bind" && Path::new(&part[2]) == path)
                    .unwrap();
                assert!(pin < mount);
            }
        }
        // Not listed, so none of it is writable.
        assert!(policy.read_only.contains(&policy.cwd.join("nested/.git")));
    }

    #[test]
    fn bwrap_keeps_a_directory_with_a_listed_git_from_becoming_a_repository() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().join("project");
        std::fs::create_dir_all(cwd.join("deep/nested/.git")).unwrap();
        let config = ProxyConfig {
            sandbox_allow_write: vec!["deep/nested/.git".into()],
            ..Default::default()
        };
        let protected = || {
            let mut policy = project(root.path(), &[], &config);
            protect_bwrap_git(&mut policy).map(|()| {
                let cwd = policy.cwd.clone();
                move |path: &str| policy.read_only.contains(&cwd.join(path))
            })
        };
        // Git goes on to the parents.
        let all = protected().unwrap();
        for dir in ["deep/nested", "deep", "."] {
            let dir = Path::new(dir);
            for name in ["refs", "commondir"] {
                assert!(all(dir.join(name).to_str().unwrap()), "{dir:?} {name}");
            }
        }
        // An empty `.git` doesn't stop it, even if the command can't write that.
        std::fs::create_dir_all(cwd.join("deep/.git")).unwrap();
        let past = protected().unwrap();
        assert!(past("deep/.git") && past("deep/refs") && past("refs"));
        // A directory of the project stays writable, and one is enough.
        std::fs::create_dir(cwd.join("deep/nested/refs")).unwrap();
        let other = protected().unwrap();
        assert!(other("deep/nested/objects") && !other("deep/nested/refs"));
        std::fs::create_dir(cwd.join("deep/nested/objects")).unwrap();
        assert!(protected().is_err());
        std::fs::remove_dir(cwd.join("deep/nested/objects")).unwrap();
        std::fs::write(cwd.join("deep/nested/commondir"), ".\n").unwrap();
        assert!(protected().is_ok());
        std::fs::write(cwd.join("deep/nested/commondir"), "elsewhere").unwrap();
        assert!(protected().is_err());
    }

    #[test]
    fn seatbelt_keeps_directories_with_a_git_from_becoming_repositories() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().join("project");
        std::fs::create_dir_all(cwd.join(".git")).unwrap();
        std::fs::create_dir_all(cwd.join("deep/nested/.git")).unwrap();
        std::fs::create_dir_all(cwd.join("source")).unwrap();
        let mut policy = project(
            root.path(),
            &[],
            &allow_write(&[".git", "deep/nested/.git"]),
        );
        protect_seatbelt_git(&mut policy).unwrap();
        for (path, expected) in [
            ("HEAD", true),
            ("deep/HEAD", true),
            ("deep/nested/HEAD", true),
            ("source/HEAD", false),
            // Git has to replace it to switch branches.
            (".git/HEAD", false),
            ("config", false),
        ] {
            let path = policy.cwd.join(path);
            assert_eq!(policy.read_only.contains(&path), expected, "{path:?}");
        }
        // With a `HEAD` that is there already, the rest is enough.
        std::fs::write(cwd.join("HEAD"), "ref: refs/heads/main").unwrap();
        let mut policy = project(
            root.path(),
            &[],
            &allow_write(&[".git", "deep/nested/.git"]),
        );
        protect_seatbelt_git(&mut policy).unwrap();
        for name in GIT_CODE_PATHS {
            assert!(policy.read_only.contains(&policy.cwd.join(name)), "{name}");
            assert!(
                !policy
                    .read_only
                    .contains(&policy.cwd.join("deep").join(name))
            );
        }
        // Git reads the config from where `commondir` says.
        std::fs::write(cwd.join("commondir"), "shared").unwrap();
        let mut policy = project(
            root.path(),
            &[],
            &allow_write(&[".git", "deep/nested/.git"]),
        );
        protect_seatbelt_git(&mut policy).unwrap();
        assert!(policy.read_only.contains(&policy.cwd.join("shared/config")));
    }

    #[test]
    fn allowing_a_worktrees_git_file_allows_the_directories_it_names() {
        let root = tempfile::tempdir().unwrap();
        let main = root.path().join("main/.git");
        let cwd = root.path().join("project");
        std::fs::create_dir_all(main.join("worktrees/wt")).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::write(main.join("HEAD"), "").unwrap();
        std::fs::write(main.join("worktrees/wt/HEAD"), "").unwrap();
        std::fs::write(main.join("worktrees/wt/commondir"), "../..").unwrap();
        std::fs::write(cwd.join(".git"), "gitdir: ../main/.git/worktrees/wt\n").unwrap();
        let config = ProxyConfig {
            sandbox_allow_write: vec![".git".into()],
            ..Default::default()
        };
        let main = std::fs::canonicalize(main).unwrap();
        let policy = project(root.path(), &[], &config);
        assert!(policy.writable.contains(&main));
        assert!(policy.writable.contains(&main.join("worktrees/wt")));
        assert!(policy.read_only.contains(&main.join("hooks")));
        assert!(policy.read_only.contains(&policy.cwd.join(".git")));
        // A file that names something else opens nothing, nor does one that
        // names a Git directory whose submodules wouldn't be found.
        let other = root.path().join("other");
        std::fs::create_dir_all(other.join("modules/sub")).unwrap();
        std::fs::write(cwd.join(".git"), "gitdir: ../other").unwrap();
        for metadata in [None, Some("HEAD"), Some("config")] {
            if let Some(name) = metadata {
                std::fs::write(other.join(name), "").unwrap();
            }
            let policy = project(root.path(), &[], &config);
            assert_eq!(
                policy.writable,
                [policy.cwd.clone(), policy.cwd.join(".git")]
            );
        }
    }

    #[test]
    fn seatbelt_protects_what_runs_code_in_every_git_dir() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().join("project");
        // `lost` had its HEAD deleted by an earlier command.
        for dir in [
            ".git/objects/config",
            ".git/worktrees/wt",
            ".git/modules/a/lost",
            ".git/modules/config/refs",
            ".git/modules/objects",
            "deep/child",
            "deep/hooks",
            "dotted/.git",
            ".worktrees/wt",
            "nested/.git",
            "real-git",
            "linked",
        ] {
            std::fs::create_dir_all(cwd.join(dir)).unwrap();
        }
        for file in [
            ".git/HEAD",
            ".git/worktrees/wt/commondir",
            ".git/modules/a/lost/config",
            ".git/modules/config/config",
            ".git/modules/objects/config",
            ".worktrees/wt/.git",
        ] {
            std::fs::write(cwd.join(file), "").unwrap();
        }
        std::os::unix::fs::symlink("../real-git", cwd.join("linked/.git")).unwrap();
        std::os::unix::fs::symlink("../alias/hooks", cwd.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink("shared", cwd.join("alias")).unwrap();
        std::fs::create_dir_all(cwd.join("shared/hooks")).unwrap();
        std::os::unix::fs::symlink("../../hook.sh", cwd.join("shared/hooks/pre-push")).unwrap();
        std::fs::write(cwd.join("hook.sh"), "").unwrap();
        std::os::unix::fs::symlink("deep/child", cwd.join("jump")).unwrap();
        std::os::unix::fs::symlink("../../jump/../hooks", cwd.join("dotted/.git/hooks")).unwrap();
        let mut policy = project(
            root.path(),
            &[],
            &allow_write(&[".git", "nested/.git", "dotted/.git"]),
        );
        protect_seatbelt_git(&mut policy).unwrap();
        for path in [
            ".git/config",
            ".git/config.worktree",
            ".git/commondir",
            ".git/hooks",
            "alias/hooks",
            "shared/hooks",
            "hook.sh",
            ".git/worktrees/wt/commondir",
            ".git/worktrees/wt/config.worktree",
            ".git/modules",
            ".git/modules/a/lost/hooks",
            ".git/modules/config/config",
            ".git/modules/objects/hooks",
            "jump",
            "deep/hooks",
            ".worktrees/wt/.git",
            "nested/.git/config",
            "linked/.git",
            // A `.git` that is a link stays read-only as a whole.
            "real-git",
        ] {
            assert!(policy.read_only.contains(&policy.cwd.join(path)), "{path}");
        }
        // Commits need the rest.
        for path in [
            ".git",
            ".git/objects/config",
            ".git/objects/hooks",
            ".git/modules/config",
        ] {
            assert!(!policy.read_only.contains(&policy.cwd.join(path)), "{path}");
        }
        let profile = seatbelt_profile(&policy, 1);
        for path in [
            "",
            ".git",
            ".worktrees/wt",
            "nested/.git",
            "nested",
            "alias",
        ] {
            let path = policy.cwd.join(path);
            let path = path.to_str().unwrap().trim_end_matches('/');
            let rule = format!("(deny file-write-unlink (literal \"{path}\"))");
            assert!(profile.contains(&rule), "{rule}");
        }
    }

    fn allow_write(paths: &[&str]) -> ProxyConfig {
        ProxyConfig {
            sandbox_allow_write: paths.iter().map(ToString::to_string).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn seatbelt_keeps_git_dirs_read_only_unless_they_are_listed() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().join("project");
        for dir in [".git/worktrees/wt", ".git/modules/sub", "nested/.git", "wt"] {
            std::fs::create_dir_all(cwd.join(dir)).unwrap();
        }
        std::fs::create_dir_all(root.path().join("extra/repo/.git")).unwrap();
        for file in [".git/HEAD", ".git/modules/sub/HEAD", "nested/.git/HEAD"] {
            std::fs::write(cwd.join(file), "").unwrap();
        }
        std::fs::write(cwd.join("wt/.git"), "gitdir: ../.git/worktrees/wt").unwrap();
        // A hook that leads out of it is still protected.
        std::fs::create_dir(cwd.join(".git/hooks")).unwrap();
        std::os::unix::fs::symlink("../../hook.sh", cwd.join(".git/hooks/pre-push")).unwrap();
        let protected = |paths: &[&str]| {
            let mut policy = project(root.path(), &[], &allow_write(paths));
            protect_seatbelt_git(&mut policy).map(|()| policy)
        };
        let all = [
            ".git",
            "nested/.git",
            "../extra/repo/.git",
            "wt/.git",
            "hook.sh",
        ];
        let check = |paths: &[&str], writable: &[&str]| {
            let policy = protected(paths).unwrap();
            for path in all {
                let full = std::path::absolute(policy.cwd.join(path)).unwrap();
                let full = canonicalize_lossy(&full);
                assert_eq!(
                    policy.read_only.contains(&full),
                    !writable.contains(&path),
                    "{paths:?} {path}"
                );
            }
            // Only where the command can break `.git`.
            assert_eq!(
                policy.read_only.contains(&policy.cwd.join("HEAD")),
                !writable.is_empty()
            );
        };
        check(&["../extra"], &[]);
        check(&["../extra", ".git"], &[".git"]);
        check(&["../extra", "nested/.git"], &["nested/.git"]);
        // A worktree's file opens the directories that it names.
        std::fs::write(cwd.join(".git/worktrees/wt/HEAD"), "").unwrap();
        std::fs::write(cwd.join(".git/worktrees/wt/commondir"), "../..").unwrap();
        check(&["../extra", "wt/.git"], &[".git"]);
        // The same as under `bwrap`.
        for path in [".git/hooks", ".git/modules/sub"] {
            let error = protected(&[path]).err().unwrap().to_string();
            assert!(error.contains("sandbox_allow_write"), "{error}");
        }
    }

    #[test]
    fn seatbelt_refuses_more_git_dirs_than_a_profile_can_hold() {
        let root = tempfile::tempdir().unwrap();
        for index in 0..=MAX_SEATBELT_GIT_DIRS {
            std::fs::create_dir_all(root.path().join(format!("project/{index}/.git"))).unwrap();
        }
        let mut policy = project(root.path(), &[], &ProxyConfig::default());
        let error = protect_seatbelt_git(&mut policy).unwrap_err().to_string();
        assert!(error.contains("sandbox_allow_write"), "{error}");

        // Listing the working directory again does not count them twice.
        std::fs::remove_dir_all(root.path().join("project/0")).unwrap();
        let config = ProxyConfig {
            sandbox_allow_write: vec![".".into()],
            ..Default::default()
        };
        protect_seatbelt_git(&mut project(root.path(), &[], &config)).unwrap();
    }

    #[test]
    fn seatbelt_keeps_the_way_to_a_protected_path_in_place() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("project/there")).unwrap();
        let files = ["there/fnox.toml", "gone/deep/fnox.toml"];
        let policy = project(root.path(), &files, &ProxyConfig::default());
        let profile = seatbelt_profile(&policy, 1);
        let rule = |kind: &str, path: &str| {
            format!(
                "(deny {kind} (literal \"{}\"))\n",
                policy.cwd.join(path).display()
            )
        };
        assert!(profile.contains(&rule("file-write-unlink", "there")));
        assert!(profile.contains(&rule("file-write*", "gone")));
        assert!(!profile.contains(&rule("file-write*", "gone/deep")));
        // Files inside an existing directory stay writable.
        assert!(!profile.contains(&rule("file-write*", "there")));
    }

    #[test]
    fn seatbelt_keeps_git_dirs_elsewhere_read_only() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().join("project");
        for dir in [".git", "store/hooks/refs", "real-git", "wt"] {
            std::fs::create_dir_all(cwd.join(dir)).unwrap();
        }
        // The Git directory of a submodule named `hooks`, and one that a file names.
        std::fs::write(cwd.join("store/hooks/config"), "").unwrap();
        std::fs::write(cwd.join("real-git/HEAD"), "").unwrap();
        std::fs::write(cwd.join("wt/.git"), "gitdir: ../real-git").unwrap();
        std::os::unix::fs::symlink("../store", cwd.join(".git/modules")).unwrap();
        for listed in [&[][..], &[".git"]] {
            let mut policy = project(root.path(), &[], &allow_write(listed));
            protect_seatbelt_git(&mut policy).unwrap();
            let closed = |path: &str| {
                let path = policy.cwd.join(path);
                path.ancestors()
                    .any(|dir| policy.read_only.iter().any(|root| root == dir))
            };
            for path in [
                ".git/modules",
                "store/hooks/index",
                "real-git/index",
                "wt/.git",
            ] {
                assert!(closed(path), "{listed:?} {path}");
            }
            assert_eq!(closed("store/new"), !listed.is_empty());
            assert_eq!(closed(".git/index"), listed.is_empty());
        }
    }

    #[test]
    fn seatbelt_refuses_a_git_link_to_a_writable_path() {
        for listed in [".git", ".git/refs"] {
            let root = tempfile::tempdir().unwrap();
            let cwd = root.path().join("project");
            std::fs::create_dir_all(cwd.join("store/refs")).unwrap();
            std::fs::write(cwd.join("store/HEAD"), "").unwrap();
            std::os::unix::fs::symlink("store", cwd.join(".git")).unwrap();
            protect_seatbelt_git(&mut project(root.path(), &[], &allow_write(&[]))).unwrap();
            let mut policy = project(root.path(), &[], &allow_write(&[listed]));
            let error = protect_seatbelt_git(&mut policy).unwrap_err().to_string();
            assert!(error.contains("symlink"), "{error}");
        }
    }

    #[test]
    fn seatbelt_refuses_git_hooks_that_cannot_be_listed() {
        use std::os::unix::fs::PermissionsExt;
        // Another directory of that name is only made read-only.
        for (name, git) in [(".git/hooks", true), ("hooks", false)] {
            let root = tempfile::tempdir().unwrap();
            let hooks = root.path().join("project").join(name);
            std::fs::create_dir_all(&hooks).unwrap();
            let chmod = |mode| {
                std::fs::set_permissions(&hooks, std::fs::Permissions::from_mode(mode)).unwrap();
            };
            chmod(0o311);
            let mut policy = project(root.path(), &[], &ProxyConfig::default());
            let result = protect_seatbelt_git(&mut policy);
            // Root can list it anyway.
            let listed = std::fs::read_dir(&hooks).is_ok();
            chmod(0o755);
            assert_eq!(result.is_ok(), listed || !git, "{name}");
            assert!(listed || git || policy.read_only.contains(&policy.cwd.join(name)));
        }
    }

    #[test]
    fn a_linked_git_dir_is_protected_whichever_link_is_found_first() {
        // Of the writable roots, the last by name is scanned first.
        for other in ["a", "z"] {
            let root = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(root.path().join("project/store")).unwrap();
            std::fs::create_dir_all(root.path().join("project/linked")).unwrap();
            std::fs::create_dir_all(root.path().join(other).join(".git")).unwrap();
            let link = |target: &str, path: PathBuf| {
                std::os::unix::fs::symlink(target, root.path().join(path)).unwrap();
            };
            link("../store", "project/linked/.git".into());
            link("../../project/store", Path::new(other).join(".git/modules"));
            let config = ProxyConfig {
                sandbox_allow_write: vec![format!("../{other}")],
                ..Default::default()
            };
            let mut policy = project(root.path(), &[], &config);
            protect_seatbelt_git(&mut policy).unwrap();
            assert!(
                policy.read_only.contains(&policy.cwd.join("store")),
                "{other}"
            );
        }
    }

    #[test]
    fn a_file_the_config_names_is_not_put_down_to_git() {
        let root = tempfile::tempdir().unwrap();
        let fake = root.path().join("project/.git/worktrees/fake");
        std::fs::create_dir_all(&fake).unwrap();
        std::fs::write(fake.join("commondir"), "").unwrap();
        std::fs::write(root.path().join("project/token.json"), "").unwrap();
        std::os::unix::fs::symlink("../../../token.json", fake.join("config")).unwrap();
        let config = ProxyConfig {
            sandbox_allow_read: vec!["token.json".into()],
            ..Default::default()
        };
        // Reloading a config must not skip the check of a file it names,
        // although the scan finds it too.
        for (files, only_found) in [(&[][..], true), (&["token.json"][..], false)] {
            let policy = project(root.path(), files, &config);
            let token = policy.cwd.join("token.json");
            assert!(policy.read_only.contains(&token));
            assert_eq!(policy.found_git.contains(&token), only_found);
        }
    }

    #[test]
    fn git_metadata_granted_by_name_is_read_only() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join(".git/objects")).unwrap();
        std::fs::create_dir_all(root.path().join(".git/hooks")).unwrap();
        std::fs::create_dir_all(root.path().join(".git/worktrees/wt")).unwrap();
        std::fs::write(root.path().join(".git/worktrees/wt/commondir"), "../..").unwrap();
        std::fs::create_dir_all(root.path().join("wt")).unwrap();
        std::fs::write(root.path().join("wt/.git"), "gitdir: ../.git/worktrees/wt").unwrap();
        let root_path = std::fs::canonicalize(root.path()).unwrap();
        for (grant, protected, expected) in [
            ("../.git", ".git/hooks", true),
            ("../.git/hooks", ".git/hooks", true),
            ("../.git/worktrees/wt", ".git/worktrees/wt/commondir", true),
            ("../.git/worktrees", ".git/worktrees/wt/commondir", true),
            (
                "../.git/worktrees/wt/commondir",
                ".git/worktrees/wt/commondir",
                true,
            ),
            ("../wt", "wt/.git", true),
            ("../wt/.git", "wt/.git", true),
            ("..", ".git/hooks", true),
            ("../.git/objects", ".git/objects/hooks", false),
        ] {
            let config = ProxyConfig {
                sandbox_allow_write: vec![grant.into()],
                ..Default::default()
            };
            let policy = project(root.path(), &[], &config);
            assert_eq!(
                policy.read_only.contains(&root_path.join(protected)),
                expected,
                "{grant}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn bwrap_rejects_nested_git_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let mut policy = project(root.path(), &[], &ProxyConfig::default());
        for name in [
            "nested/.git",
            "other/.git/hooks",
            "sub/.git/modules/mod/config",
            "repo/.git/worktrees/wt/commondir",
        ] {
            let link = policy.cwd.join(name);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink("missing", &link).unwrap();
            assert!(protect_bwrap_git(&mut policy).is_err(), "{name}");
            std::fs::remove_file(link).unwrap();
        }
    }

    #[test]
    fn config_files_that_do_not_exist_yet_cannot_be_created() {
        let root = tempfile::tempdir().unwrap();
        let policy = project(
            root.path(),
            &["fnox.local.toml", ".config/fnox.toml"],
            &ProxyConfig::default(),
        );
        assert_eq!(hidden(&policy), ["fnox.toml", "fnox.local.toml"]);
        let args = argv(&policy);
        let local = policy
            .cwd
            .join("fnox.local.toml")
            .to_string_lossy()
            .to_string();
        // `.config` is missing too, so it is what gets masked.
        let config_dir = policy.cwd.join(".config").to_string_lossy().to_string();
        assert!(position(&args, &["--ro-bind", "/dev/null", &local]).is_some());
        assert!(position(&args, &["--ro-bind", "/dev/null", &config_dir]).is_some());
        std::fs::write(&config_dir, "").unwrap();
        let second = argv(&policy);
        assert!(position(&second, &["--ro-bind", "/dev/null", &config_dir]).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn links_to_missing_targets_are_followed() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        std::fs::create_dir_all(root.join("home")).unwrap();
        // An ancestor that is a relative link to a link to nothing.
        symlink("../moved", root.join("home/Library")).unwrap();
        symlink(root.join("volume"), root.join("moved")).unwrap();
        assert_eq!(
            follow_links(&root.join("home/Library/Keychains")),
            root.join("volume/Keychains")
        );
        // `..` after a link to nothing is relative to where that link leads.
        symlink(root.join("volume/missing/deep"), root.join("bridge")).unwrap();
        symlink("bridge/../vault", root.join("Keychains")).unwrap();
        assert_eq!(
            follow_links(&root.join("Keychains")),
            root.join("volume/missing/vault")
        );
        symlink("loop", root.join("loop")).unwrap();
        follow_links(&root.join("loop/Keychains"));
    }

    #[test]
    fn a_failed_or_empty_account_lookup_is_an_error_when_required() {
        let failed = || Err(std::io::Error::other("lookup failed"));
        assert!(require_account_home(failed(), true).is_err());
        assert!(require_account_home(Ok(None), true).is_err());
        assert_eq!(require_account_home(failed(), false).unwrap(), None);
        assert_eq!(require_account_home(Ok(None), false).unwrap(), None);
        let home = PathBuf::from("/Users/me");
        assert_eq!(
            require_account_home(Ok(Some(home.clone())), true).unwrap(),
            Some(home)
        );
    }

    #[test]
    fn missing_paths_outside_writable_locations_are_hidden_without_a_mount() {
        let root = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(root.path()).unwrap();
        let (cwd, home) = (root.join("project"), root.join("home"));
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        // What appears behind a link to nothing is what has to be hidden.
        std::os::unix::fs::symlink("dotfiles/npmrc", home.join(".npmrc")).unwrap();
        let build = |allow: &[&str]| {
            SandboxPolicy::build(PolicyInputs {
                cwd: cwd.clone(),
                cwd_writable: true,
                home: home.clone(),
                account_home: None,
                fnox_dirs: Vec::new(),
                fnox_files: vec![cwd.join("fnox.toml")],
                environment: Vec::new(),
                system_paths: Vec::new(),
                config: &ProxyConfig {
                    sandbox_allow_read: allow.iter().map(|path| path.to_string()).collect(),
                    ..ProxyConfig::default()
                },
            })
        };
        let hides = |policy: &SandboxPolicy, path: &str| {
            policy
                .hide
                .iter()
                .any(|h| h.path == home.join(path) && h.is_dir)
        };
        let policy = build(&[]);
        for path in [".netrc", ".aws", ".config/gh", "dotfiles/npmrc"] {
            assert!(hides(&policy, path), "{path}");
        }
        // So is what replaces the link itself.
        assert!(hides(&policy, ".npmrc"));
        let args = argv(&policy).join(" ");
        assert!(!args.contains(home.to_str().unwrap()), "{args}");
        // The command could create this one, so it is mounted over.
        assert!(args.contains(cwd.join("fnox.toml").to_str().unwrap()));

        let policy = build(&["~/.netrc", "~/.npmrc"]);
        assert!(!hides(&policy, ".netrc"));
        assert!(!hides(&policy, ".npmrc"));
        assert!(!hides(&policy, "dotfiles/npmrc"));
        assert!(hides(&policy, ".aws"));
    }

    #[cfg(unix)]
    #[test]
    fn links_to_existing_files_are_hidden_without_a_mount() {
        use std::os::unix::fs::symlink;
        // The sandbox's own /tmp would hide everything already.
        let root = tempfile::tempdir_in("/var/tmp").unwrap();
        let root = std::fs::canonicalize(root.path()).unwrap();
        let (cwd, home) = (root.join("project"), root.join("home"));
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(home.join("dot/config/gh")).unwrap();
        for file in ["dot/npmrc", "dot/key", "dot/fnox.toml"] {
            std::fs::write(home.join(file), "").unwrap();
        }
        symlink("dot/npmrc", home.join(".npmrc")).unwrap();
        symlink("dot/config", home.join(".config")).unwrap();
        symlink("dot/key", home.join("key")).unwrap();
        symlink(home.join("dot/fnox.toml"), cwd.join("fnox.toml")).unwrap();
        let build = |allow: &[&str]| {
            SandboxPolicy::build(PolicyInputs {
                cwd: cwd.clone(),
                cwd_writable: true,
                home: home.clone(),
                account_home: None,
                fnox_dirs: Vec::new(),
                fnox_files: vec![cwd.join("fnox.toml")],
                environment: Vec::new(),
                system_paths: Vec::new(),
                config: &ProxyConfig {
                    sandbox_allow_read: allow.iter().map(|path| path.to_string()).collect(),
                    sandbox_deny_read: vec!["~/key".to_string()],
                    ..ProxyConfig::default()
                },
            })
        };
        let hides = |policy: &SandboxPolicy, path: &Path| {
            policy.hide.iter().any(|hidden| hidden.path == path)
        };
        let policy = build(&[]);
        let links = [
            (home.join(".npmrc"), "dot/npmrc"),
            (home.join(".config/gh"), "dot/config/gh"),
            (home.join("key"), "dot/key"),
            (cwd.join("fnox.toml"), "dot/fnox.toml"),
        ];
        let args = argv(&policy);
        for (link, target) in &links {
            let target = home.join(target);
            assert!(hides(&policy, link), "{}", link.display());
            assert!(hides(&policy, &target), "{}", target.display());
            // A mount at the link would go over its target.
            assert!(!args.contains(&link.to_string_lossy().into_owned()));
            assert!(args.contains(&target.to_string_lossy().into_owned()));
        }

        // Allowing the link allows its target and what replaces it.
        let policy = build(&["~/.npmrc"]);
        assert!(!hides(&policy, &home.join(".npmrc")));
        assert!(!hides(&policy, &home.join("dot/npmrc")));
        assert!(hides(&policy, &home.join("key")));
    }

    #[test]
    fn git_hooks_are_protected_before_they_exist() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("project/.git")).unwrap();
        let policy = project(root.path(), &[], &ProxyConfig::default());
        assert_eq!(policy.read_only.len(), GIT_CODE_PATHS.len());
        let hooks = policy.cwd.join(".git/hooks").to_string_lossy().to_string();
        assert!(position(&argv(&policy), &["--ro-bind", "/dev/null", &hooks]).is_some());
        // Without a repository there is nothing to protect.
        let bare = tempfile::tempdir().unwrap();
        assert!(
            project(bare.path(), &[], &ProxyConfig::default())
                .read_only
                .is_empty()
        );
    }

    #[test]
    fn unhidden_files_in_the_project_stay_read_only() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("project")).unwrap();
        std::fs::write(root.path().join("project/fnox.toml"), "").unwrap();
        let config = ProxyConfig {
            sandbox_allow_read: vec!["fnox.toml".to_string()],
            ..ProxyConfig::default()
        };
        let policy = project(root.path(), &["fnox.toml"], &config);
        assert!(hidden(&policy).is_empty());
        assert_eq!(policy.read_only, [policy.cwd.join("fnox.toml")]);
    }

    #[cfg(unix)]
    #[test]
    fn allow_read_follows_symlinks() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("project")).unwrap();
        std::fs::write(root.path().join("project/real.toml"), "").unwrap();
        std::os::unix::fs::symlink("real.toml", root.path().join("project/link.toml")).unwrap();
        let config = ProxyConfig {
            sandbox_allow_read: vec!["link.toml".to_string()],
            ..ProxyConfig::default()
        };
        let policy = project(root.path(), &["real.toml"], &config);
        assert!(hidden(&policy).is_empty());
    }

    #[test]
    fn a_missing_file_that_is_allowed_to_be_read_cannot_be_created() {
        let root = tempfile::tempdir().unwrap();
        let config = ProxyConfig {
            sandbox_allow_read: vec!["fnox.local.toml".to_string()],
            ..ProxyConfig::default()
        };
        let policy = project(root.path(), &["fnox.local.toml"], &config);
        assert!(hidden(&policy).is_empty());
        assert_eq!(policy.read_only, [policy.cwd.join("fnox.local.toml")]);
        let local = policy
            .cwd
            .join("fnox.local.toml")
            .to_string_lossy()
            .to_string();
        assert!(position(&argv(&policy), &["--ro-bind", "/dev/null", &local]).is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_locked_project_file_is_not_a_mount_point() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("existing");
        let file = std::fs::File::create(&path).unwrap();
        file.lock_shared().unwrap();
        assert!(MountPoint::acquire(path.clone()).unwrap().is_none());
        assert!(path.is_file());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_empty_policy_with_private_tmp_needs_no_registry() {
        let root = tempfile::tempdir().unwrap();
        let mut policy = project(root.path(), &[], &ProxyConfig::default());
        policy.hide.clear();
        assert!(!binds_registry_parent(&policy));
        assert!(prepare_mount_points(&policy).unwrap().is_empty());
        assert!(!argv(&policy).iter().any(|arg| arg.contains("/fnox-bwrap-")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn writable_parent_masks_registry_even_without_placeholders() {
        let root = tempfile::tempdir().unwrap();
        let mut policy = project(root.path(), &[], &ProxyConfig::default());
        policy.hide.clear();
        policy.writable.push(PathBuf::from("/tmp"));
        assert!(prepare_mount_points(&policy).unwrap().is_empty());
        let registry = mount_point::ensure_registry().unwrap().to_owned();
        assert!(registry.is_dir());
        assert!(position(&argv(&policy), &["--tmpfs", registry.to_str().unwrap()]).is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_only_aliases_cannot_rebind_the_registry() {
        let root = tempfile::tempdir().unwrap();
        let mut policy = project(root.path(), &[], &ProxyConfig::default());
        let registry = mount_point::ensure_registry().unwrap().to_owned();
        let alias = policy.cwd.join("alias");
        std::os::unix::fs::symlink(&registry, &alias).unwrap();
        let dangling = policy.cwd.join("dangling");
        std::os::unix::fs::symlink(registry.join("missing"), &dangling).unwrap();
        policy.read_only = vec![registry.clone(), alias, dangling];
        policy.hide.push(HiddenPath {
            path: registry.join("hidden"),
            is_dir: false,
        });
        let _points = prepare_mount_points(&policy).unwrap();
        let args = argv(&policy);
        for path in &policy.read_only {
            let path = path.to_str().unwrap();
            assert!(position(&args, &["--ro-bind", path, path]).is_none());
            assert!(position(&args, &["--ro-bind", "/dev/null", path]).is_none());
        }
        assert!(!args.contains(&registry.join("hidden").display().to_string()));
        assert!(position(&args, &["--tmpfs", registry.to_str().unwrap()]).is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reject_git_hooks_alias_to_host_tmp_even_when_writable() {
        let root = tempfile::tempdir().unwrap();
        let git = root.path().join("project/.git");
        std::fs::create_dir_all(&git).unwrap();
        std::os::unix::fs::symlink("/tmp", git.join("hooks")).unwrap();
        let mut policy = project(root.path(), &[], &ProxyConfig::default());
        assert!(prepare_mount_points(&policy).is_err());
        policy.writable.push("/tmp".into());
        assert!(prepare_mount_points(&policy).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn external_git_symlink_is_rejected_before_creating_placeholders() {
        let root = tempfile::tempdir().unwrap();
        let cwd = root.path().join("project");
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir(root.path().join("gitdir")).unwrap();
        std::os::unix::fs::symlink("../gitdir", cwd.join(".git")).unwrap();
        let policy = project(root.path(), &[], &ProxyConfig::default());
        assert!(prepare_mount_points(&policy).is_err());
        assert!(!cwd.join(".git/config").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reject_replaceable_git_entries_before_creating_placeholders() {
        for name in [".git", ".git/hooks", ".git/config"] {
            let root = tempfile::tempdir().unwrap();
            let cwd = root.path().join("project");
            let link = cwd.join(name);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            let target = cwd.join("shared");
            if name == ".git/config" {
                std::fs::write(&target, "").unwrap();
            } else {
                std::fs::create_dir(&target).unwrap();
            }
            std::os::unix::fs::symlink(target, link).unwrap();
            let policy = project(root.path(), &["fnox.local.toml"], &ProxyConfig::default());
            assert!(prepare_mount_points(&policy).is_err(), "{name}");
            assert!(!cwd.join("fnox.local.toml").exists());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unreadable_empty_files_are_masked_but_never_owned() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let config = ProxyConfig {
            sandbox_deny_read: vec!["private".into()],
            ..Default::default()
        };
        let policy = project(root.path(), &[], &config);
        let private = policy.cwd.join("private");
        std::fs::write(&private, "").unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000)).unwrap();
        let points = prepare_mount_points(&policy).unwrap();
        assert!(
            position(
                &argv(&policy),
                &["--ro-bind", "/dev/null", private.to_str().unwrap()]
            )
            .is_some()
        );
        drop(points);
        assert!(private.is_file());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_sandboxes_share_only_their_own_mount_points() {
        let root = tempfile::tempdir().unwrap();
        let files = [
            "fnox.local.toml",
            ".config/fnox.toml",
            "existing",
            "changed",
            "replaced",
        ];
        let policy = project(root.path(), &files, &ProxyConfig::default());
        let cwd = &policy.cwd;
        std::fs::write(cwd.join("existing"), "").unwrap();
        let first = prepare_mount_points(&policy).unwrap();
        let second =
            prepare_mount_points(&project(root.path(), &files, &ProxyConfig::default())).unwrap();
        drop(first);
        assert!(cwd.join(".config").is_file());
        assert!(cwd.join("fnox.local.toml").is_file());
        std::fs::write(cwd.join("changed"), "data").unwrap();
        std::fs::remove_file(cwd.join("replaced")).unwrap();
        std::fs::write(cwd.join("replaced"), "").unwrap();
        drop(second);
        assert!(!cwd.join(".config").exists());
        assert!(!cwd.join("fnox.local.toml").exists());
        for name in ["existing", "changed", "replaced"] {
            assert!(cwd.join(name).is_file());
        }
    }

    fn argv(policy: &SandboxPolicy) -> Vec<String> {
        bwrap_args(
            policy,
            Path::new("/usr/bin/fnox"),
            Path::new("/tmp/fnox-sandbox-x/proxy.sock"),
            Path::new("/tmp/fnox-sandbox-x"),
            Path::new("/tmp/fnox-proxy-ca.pem"),
            &[],
            &["node".to_string(), "agent.js".to_string()],
        )
        .into_iter()
        .map(|arg| arg.to_string_lossy().to_string())
        .collect()
    }

    fn position(args: &[String], window: &[&str]) -> Option<usize> {
        args.windows(window.len())
            .position(|candidate| candidate == window)
    }

    #[test]
    fn bwrap_isolates_and_runs_the_bridge() {
        let root = tempfile::tempdir().unwrap();
        let policy = policy_in(root.path(), &ProxyConfig::default());
        let args = argv(&policy);
        for flag in [
            "--unshare-net",
            "--unshare-pid",
            "--new-session",
            "--die-with-parent",
        ] {
            assert!(args.contains(&flag.to_string()), "missing {flag}");
        }
        let cwd = policy.cwd.to_string_lossy().to_string();
        assert!(position(&args, &["--bind", &cwd, &cwd]).is_some());
        assert!(position(&args, &["--tmpfs", "/run"]).is_some());
        let separator = args.iter().position(|arg| arg == "--").unwrap();
        assert_eq!(
            args[separator + 1..],
            [
                "/tmp/.fnox-sandbox/fnox",
                "sandbox-bridge",
                "--port",
                "18099",
                "--socket",
                "/tmp/.fnox-sandbox/proxy.sock",
                "--",
                "node",
                "agent.js"
            ]
        );
    }

    #[test]
    fn bwrap_masks_come_after_the_writable_binds() {
        let root = tempfile::tempdir().unwrap();
        let policy = policy_in(root.path(), &ProxyConfig::default());
        let args = argv(&policy);
        let cwd = policy.cwd.to_string_lossy().to_string();
        let bind = position(&args, &["--bind", &cwd, &cwd]).unwrap();
        let config = policy.cwd.join("fnox.toml").to_string_lossy().to_string();
        let mask = position(&args, &["--ro-bind", "/dev/null", &config]).unwrap();
        assert!(mask > bind, "fnox.toml must be masked after cwd is bound");
    }

    #[test]
    fn bwrap_mounts_only_readable_paths_when_they_are_listed() {
        let policy = SandboxPolicy {
            loopback: false,
            loopback_ports: Vec::new(),
            cwd: PathBuf::from("/work"),
            hide: vec![HiddenPath {
                path: PathBuf::from("/home/me/.ssh"),
                is_dir: true,
            }],
            writable: vec![PathBuf::from("/work")],
            read_only: Vec::new(),
            found_git: Vec::new(),
            readable: Some(vec![
                PathBuf::from("/proc"),
                PathBuf::from("/tmp/elsewhere"),
                PathBuf::from("/usr"),
                PathBuf::from("/work"),
            ]),
            links: vec![
                (PathBuf::from("/bin"), PathBuf::from("usr/bin")),
                (PathBuf::from("/dev/fd"), PathBuf::from("self/fd")),
            ],
            keychain: false,
            devices: Vec::new(),
            device_links: Vec::new(),
        };
        let args = argv(&policy);
        assert!(position(&args, &["--ro-bind", "/", "/"]).is_none());
        let bind = position(&args, &["--ro-bind", "/usr", "/usr"]).unwrap();
        // The system mounts come first, and are never mounted over.
        assert!(position(&args, &["--tmpfs", "/run"]).unwrap() < bind);
        assert!(!args.contains(&"/tmp/elsewhere".to_string()));
        assert!(position(&args, &["--symlink", "self/fd", "/dev/fd"]).is_none());
        assert!(position(&args, &["--ro-bind", "/proc", "/proc"]).is_none());
        assert!(position(&args, &["--symlink", "usr/bin", "/bin"]).is_some());
        assert!(position(&args, &["--bind", "/work", "/work"]).unwrap() > bind);
        // ~/.ssh is outside every readable path: nothing to mask.
        assert!(!args.contains(&"/home/me/.ssh".to_string()));
    }

    #[test]
    fn bwrap_masks_hidden_paths_in_its_own_dev_and_proc() {
        // Nothing in /dev or /proc is readable, but bwrap mounts both fresh
        // whatever is, so the masks are still needed.
        let policy = SandboxPolicy {
            loopback: false,
            loopback_ports: Vec::new(),
            cwd: PathBuf::from("/work"),
            hide: vec![
                HiddenPath {
                    path: PathBuf::from("/dev/zero"),
                    is_dir: false,
                },
                HiddenPath {
                    path: PathBuf::from("/proc/cpuinfo"),
                    is_dir: false,
                },
            ],
            writable: vec![PathBuf::from("/work")],
            read_only: Vec::new(),
            found_git: Vec::new(),
            readable: Some(vec![PathBuf::from("/usr"), PathBuf::from("/work")]),
            links: Vec::new(),
            keychain: false,
            devices: Vec::new(),
            device_links: Vec::new(),
        };
        assert!(!policy.exposes(Path::new("/dev/zero")));
        assert!(!policy.exposes(Path::new("/proc/cpuinfo")));
        let args = argv(&policy);
        assert!(position(&args, &["--ro-bind", "/dev/null", "/dev/zero"]).is_some());
        // A missing path, as this one is on macOS, gets no mask.
        assert_eq!(
            position(&args, &["--ro-bind", "/dev/null", "/proc/cpuinfo"]).is_some(),
            Path::new("/proc/cpuinfo").exists()
        );
    }

    #[cfg(unix)]
    #[test]
    fn devices_are_bound_with_device_access_before_masks() {
        let root = tempfile::tempdir().unwrap();
        let config = ProxyConfig {
            sandbox_allow_devices: vec![
                "/dev/zero".to_string(),
                "/dev/zero".to_string(),
                "/dev/fnox-missing".to_string(),
            ],
            sandbox_deny_read: vec!["/dev/zero".to_string()],
            ..ProxyConfig::default()
        };
        let policy = policy_in(root.path(), &config);
        assert_eq!(policy.devices, [PathBuf::from("/dev/zero")]);
        assert_eq!(policy.device_links, []);
        let args = argv(&policy);
        let bind = position(&args, &["--dev-bind-try", "/dev/zero", "/dev/zero"]).unwrap();
        assert!(position(&args, &["--dev", "/dev"]).unwrap() < bind);
        assert!(position(&args, &["--ro-bind", "/dev/null", "/dev/zero"]).unwrap() > bind);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_of_devices_holds_nothing_else() {
        let root = tempfile::tempdir().unwrap();
        let nested = root.path().join("by-id");
        std::fs::create_dir(&nested).unwrap();
        std::os::unix::fs::symlink("/dev/zero", nested.join("board")).unwrap();
        check_device_dir(root.path()).unwrap();
        let socket = nested.join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let reason = check_device_dir(root.path()).unwrap_err();
        assert_eq!(
            reason,
            format!("{} in it is not a device", socket.display())
        );

        // The socket could still be reached by name.
        use std::os::unix::fs::PermissionsExt;
        let mode = |mode| {
            std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o311);
        // Root can list it anyway.
        if std::fs::read_dir(&nested).is_err() {
            let reason = check_device_dir(root.path()).unwrap_err();
            assert!(reason.contains("cannot be checked"), "{reason}");
        }
        mode(0o755);
    }

    #[cfg(unix)]
    #[test]
    fn the_resolved_devices_are_checked_too() {
        // As if a listed symlink led to a terminal when it was resolved.
        let root = tempfile::tempdir().unwrap();
        let devices = [PathBuf::from("/dev/tty1")];
        let config = ProxyConfig::default();
        let error = check_devices(&config, &devices, root.path(), root.path()).unwrap_err();
        assert!(error.to_string().contains("terminals"), "{error}");
    }

    #[test]
    fn a_device_link_is_recreated() {
        let root = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy {
            devices: vec![PathBuf::from("/dev/ttyUSB0")],
            device_links: vec![(
                PathBuf::from("/dev/serial/by-id/board"),
                PathBuf::from("../../ttyUSB0"),
            )],
            ..policy_in(root.path(), &ProxyConfig::default())
        };
        let args = argv(&policy);
        let link = ["--symlink", "../../ttyUSB0", "/dev/serial/by-id/board"];
        assert!(position(&args, &link).is_some());
    }

    #[test]
    fn seatbelt_lets_the_command_write_allowed_devices() {
        let root = tempfile::tempdir().unwrap();
        let policy = SandboxPolicy {
            devices: vec![PathBuf::from("/dev/cu.usbserial-1")],
            ..policy_in(root.path(), &ProxyConfig::default())
        };
        let profile = seatbelt_profile(&policy, 1234);
        let (_, writes) = profile.split_once("(allow file-write*").unwrap();
        let (writes, _) = writes.split_once("\n)\n").unwrap();
        assert!(writes.contains("(subpath \"/dev/cu.usbserial-1\")"));
    }

    #[cfg(unix)]
    #[test]
    fn only_devices_can_be_allowed_as_devices() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("file"), "").unwrap();
        std::os::unix::fs::symlink("/dev", root.path().join("link")).unwrap();
        let check = |entry: &str| {
            let config = ProxyConfig {
                sandbox_allow_devices: vec![entry.to_string()],
                ..ProxyConfig::default()
            };
            check_devices(&config, &[], root.path(), root.path())
        };
        check("/dev/zero").unwrap();
        // Missing hardware is only a warning.
        check("/dev/fnox-missing").unwrap();
        for device in ["tty", "ttyS0", "ttyUSB0", "vcsm", "vcsm-cma"] {
            assert!(
                !is_virtual_console(&Path::new("/dev").join(device)),
                "{device}"
            );
        }
        for (entry, reason) in [
            ("file", "not in /dev"),
            ("/", "not in /dev"),
            ("/dev/fnox-missing/../../etc", "not in /dev"),
            ("/dev", "every device"),
            ("/dev/", "every device"),
            ("link", "every device"),
            ("/dev/pts", "terminals"),
            ("/dev/pts/0", "terminals"),
            ("/dev/console", "terminals"),
            ("/dev/tty0", "terminals"),
            ("/dev/tty12", "terminals"),
            ("/dev/vcs1", "terminals"),
            ("/dev/vcs", "terminals"),
            ("/dev/vcsa", "terminals"),
            ("/dev/vcsu2", "terminals"),
            ("/dev/shm", "shared memory"),
        ] {
            // macOS has no /dev/pts or /dev/shm; they are refused by name.
            let error = check(entry).unwrap_err().to_string();
            assert!(error.contains(reason), "{entry}: {error}");
        }
    }

    #[test]
    fn bwrap_masks_a_hidden_working_directory_it_mounts_as_writable() {
        let root = tempfile::tempdir().unwrap();
        let work = std::fs::canonicalize(root.path()).unwrap();
        let policy = SandboxPolicy {
            loopback: false,
            loopback_ports: Vec::new(),
            cwd: work.clone(),
            hide: vec![HiddenPath {
                path: work.clone(),
                is_dir: true,
            }],
            writable: vec![work.clone()],
            read_only: Vec::new(),
            found_git: Vec::new(),
            // The policy drops readable paths inside hidden ones.
            readable: Some(vec![PathBuf::from("/usr")]),
            links: Vec::new(),
            keychain: false,
            devices: Vec::new(),
            device_links: Vec::new(),
        };
        let args = argv(&policy);
        let work = work.to_string_lossy().to_string();
        let bind = position(&args, &["--bind", &work, &work]).unwrap();
        let mask = position(&args, &["--tmpfs", &work]).unwrap();
        assert!(mask > bind);
    }

    #[test]
    fn bwrap_mounts_the_whole_root_by_default() {
        let root = tempfile::tempdir().unwrap();
        let policy = policy_in(root.path(), &ProxyConfig::default());
        let args = argv(&policy);
        let bind = position(&args, &["--ro-bind", "/", "/"]).unwrap();
        assert!(bind < position(&args, &["--dev", "/dev"]).unwrap());
    }

    #[test]
    fn paths_the_sandbox_tmpfs_already_hides_are_not_mounted_over() {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        let project = dir.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("fnox.toml"), "").unwrap();
        let policy = SandboxPolicy {
            loopback: false,
            loopback_ports: Vec::new(),
            cwd: PathBuf::from("/work"),
            hide: vec![
                HiddenPath {
                    path: PathBuf::from("/run/user/1000"),
                    is_dir: true,
                },
                HiddenPath {
                    path: project.join("fnox.toml"),
                    is_dir: false,
                },
            ],
            writable: vec![project.clone()],
            read_only: Vec::new(),
            found_git: Vec::new(),
            readable: None,
            links: Vec::new(),
            keychain: false,
            devices: Vec::new(),
            device_links: Vec::new(),
        };
        let args = argv(&policy);
        assert!(position(&args, &["--tmpfs", "/run/user/1000"]).is_none());
        // Inside a bound path the mask is still needed.
        let config = project.join("fnox.toml").to_string_lossy().to_string();
        assert!(position(&args, &["--ro-bind", "/dev/null", &config]).is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn forwarding_slots_run_out_and_come_back() {
        let open = Default::default();
        let mut slots: Vec<_> = std::iter::from_fn(|| Slot::take(&open))
            .take(MAX_FORWARDED + 1)
            .collect();
        assert_eq!(slots.len(), MAX_FORWARDED);
        slots.pop();
        assert!(Slot::take(&open).is_some());
    }

    #[test]
    fn seatbelt_profile_opens_only_the_listed_loopback_ports() {
        let root = tempfile::tempdir().unwrap();
        let mut config = ProxyConfig {
            sandbox_allow_loopback_ports: vec![11434, 8888, 8888],
            ..ProxyConfig::default()
        };
        let profile = seatbelt_profile(&policy_in(root.path(), &config), 4000);
        for port in [4000, 8888, 11434] {
            assert!(profile.contains(&format!("(remote ip \"localhost:{port}\")")));
        }
        assert!(!profile.contains("localhost:*"));
        assert!(!profile.contains("network-bind"));

        config.sandbox_allow_loopback = true;
        let profile = seatbelt_profile(&policy_in(root.path(), &config), 4000);
        assert!(profile.contains("network-bind network-inbound (local ip \"localhost:*\")"));
        assert!(profile.contains("network-outbound (remote ip \"localhost:*\")"));
    }

    #[test]
    fn seatbelt_profile_limits_network_writes_and_reads() {
        let policy = SandboxPolicy {
            loopback: false,
            loopback_ports: Vec::new(),
            cwd: PathBuf::from("/work"),
            hide: vec![
                HiddenPath {
                    path: PathBuf::from("/Users/me/.ssh"),
                    is_dir: true,
                },
                HiddenPath {
                    path: PathBuf::from("/work/fnox.toml"),
                    is_dir: false,
                },
            ],
            writable: vec![PathBuf::from("/work"), PathBuf::from("/odd\"dir")],
            read_only: vec![PathBuf::from("/work/.git/hooks")],
            found_git: Vec::new(),
            readable: None,
            links: Vec::new(),
            keychain: false,
            devices: Vec::new(),
            device_links: Vec::new(),
        };
        let profile = seatbelt_profile(&policy, 4242);
        assert!(profile.contains("(deny network*)"));
        assert!(profile.contains("(deny lsopen)"));
        assert!(profile.contains("(deny appleevent-send)"));
        assert!(profile.contains("(deny mach-lookup (global-name \"com.apple.cfprefsd.agent\"))"));
        assert!(profile.contains("(deny mach-lookup (global-name \"com.apple.cfprefsd.daemon\"))"));
        assert!(profile.contains("(deny mach-lookup (global-name \"com.apple.SecurityServer\"))"));
        assert!(profile.contains("(deny mach-lookup (global-name \"com.apple.securityd.xpc\"))"));
        assert!(profile.contains("(allow network-outbound (remote ip \"localhost:4242\"))"));
        assert!(profile.contains("(subpath \"/work\")"));
        assert!(profile.contains("(subpath \"/odd\\\"dir\")"));
        assert!(profile.contains("(deny file-write* (subpath \"/work/.git/hooks\"))"));
        assert!(profile.contains("(deny file-read* file-write* (subpath \"/Users/me/.ssh\"))"));
        assert!(profile.contains("(deny file-read* file-write* (literal \"/work/fnox.toml\"))"));
        // Later rules win, so the denies must follow the write allowance.
        assert!(
            profile.find("(allow file-write*").unwrap() < profile.find("(deny file-read*").unwrap()
        );
        assert!(!profile.contains("(allow file-read-metadata)"));
    }

    #[test]
    fn seatbelt_profile_leaves_the_keychain_open_when_allowed() {
        let policy = SandboxPolicy {
            cwd: PathBuf::from("/work"),
            hide: Vec::new(),
            writable: Vec::new(),
            read_only: Vec::new(),
            found_git: Vec::new(),
            readable: None,
            links: Vec::new(),
            keychain: true,
            devices: Vec::new(),
            device_links: Vec::new(),
            loopback: false,
            loopback_ports: Vec::new(),
        };
        let profile = seatbelt_profile(&policy, 4242);
        assert!(KEYCHAIN_SERVICES.iter().all(|name| !profile.contains(name)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn keychain_files_are_hidden_unless_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let keychains = root.join("home").join(MACOS_KEYCHAIN_PATH);
        let hidden =
            |policy: SandboxPolicy| policy.hide.iter().any(|h| h.path == keychains && h.is_dir);

        // Also before it exists, as something else could create it.
        std::fs::create_dir_all(root.join("home")).unwrap();
        assert!(hidden(policy_in(&root, &ProxyConfig::default())));
        std::fs::create_dir_all(&keychains).unwrap();
        assert!(hidden(policy_in(&root, &ProxyConfig::default())));
        // The account's home, when `HOME` is another one, is hidden too.
        let policy = SandboxPolicy::build(PolicyInputs {
            cwd: root.join("home"),
            cwd_writable: true,
            home: root.join("home"),
            account_home: Some(root.join("account")),
            fnox_dirs: Vec::new(),
            fnox_files: Vec::new(),
            environment: Vec::new(),
            system_paths: Vec::new(),
            config: &ProxyConfig::default(),
        });
        let account = root.join("account").join(MACOS_KEYCHAIN_PATH);
        assert!(policy.hide.iter().any(|h| h.path == account && h.is_dir));
        // A relative `HOME` without a Keychain directory is still hidden.
        let policy = SandboxPolicy::build(PolicyInputs {
            cwd: root.clone(),
            cwd_writable: false,
            home: PathBuf::from("relative"),
            account_home: None,
            fnox_dirs: Vec::new(),
            fnox_files: Vec::new(),
            environment: Vec::new(),
            system_paths: Vec::new(),
            config: &ProxyConfig::default(),
        });
        let relative = root.join("relative").join(MACOS_KEYCHAIN_PATH);
        assert!(policy.hide.iter().any(|h| h.path == relative && h.is_dir));
        let config = ProxyConfig {
            sandbox_allow_keychain: true,
            ..ProxyConfig::default()
        };
        assert!(!hidden(policy_in(&root, &config)));

        // A read exception naming a link to nothing covers its target.
        std::fs::remove_dir(&keychains).unwrap();
        std::os::unix::fs::symlink(root.join("volume"), &keychains).unwrap();
        let hides_target = |config: &ProxyConfig| {
            let policy = policy_in(&root, config);
            policy.hide.iter().any(|h| h.path == root.join("volume"))
        };
        assert!(hides_target(&ProxyConfig::default()));
        let config = ProxyConfig {
            sandbox_allow_read: vec!["~/Library/Keychains".to_string()],
            ..ProxyConfig::default()
        };
        assert!(!hides_target(&config));
    }

    #[test]
    fn seatbelt_profile_limits_reads_to_readable_paths() {
        let policy = SandboxPolicy {
            loopback: false,
            loopback_ports: Vec::new(),
            cwd: PathBuf::from("/work"),
            hide: vec![HiddenPath {
                path: PathBuf::from("/work/fnox.toml"),
                is_dir: false,
            }],
            writable: vec![PathBuf::from("/work")],
            read_only: Vec::new(),
            found_git: Vec::new(),
            readable: Some(vec![PathBuf::from("/usr"), PathBuf::from("/work")]),
            links: Vec::new(),
            keychain: false,
            devices: Vec::new(),
            device_links: Vec::new(),
        };
        let profile = seatbelt_profile(&policy, 4242);
        let deny_all = profile.find("(deny file-read*)\n").unwrap();
        let allow = profile.find("(allow file-read*\n").unwrap();
        let hide = profile
            .find("(deny file-read* file-write* (literal \"/work/fnox.toml\"))")
            .unwrap();
        assert!(deny_all < allow && allow < hide, "{profile}");
        assert!(profile.contains("(allow file-read-metadata)"));
        assert!(profile[allow..hide].contains("(subpath \"/usr\")"));
        assert!(
            profile[hide..].contains("(deny file-read-metadata (literal \"/work/fnox.toml\"))")
        );
        assert!(profile[allow..hide].contains("(subpath \"/work\")"));
    }
}
