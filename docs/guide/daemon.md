---
description: "Turn on the optional fnox daemon to keep resolved secrets in memory for your session, so repeated reads from remote providers are instant."
---

# Memory cache (daemon)

The fnox daemon is an optional per-user background process that keeps resolved secrets in memory. The first `fnox exec` in a session reads from your providers; later ones are served from memory. It helps most when your config points at remote vaults and you run many short commands, or use [shell integration](/guide/shell-integration), which resolves at every directory change.

## Turn it on

```toml
# fnox.toml, or ~/.config/fnox/config.toml for every project
[daemon]
enabled = true
idle_timeout = "8h" # default
```

Or for your session: `export FNOX_DAEMON=on`. Read commands start the daemon automatically when they need it. To skip it for one command, use `--no-daemon`; to turn it off for a session, `export FNOX_DAEMON=off`.

```sh
fnox daemon status
fnox daemon stop
```

## Prewarm the cache for several commands

By default, each read command has its own cache entries. To let `get`, `exec`, and
shell integration reuse values from `export`, put this in `~/.config/fnox/config.toml`:

```toml
[daemon]
enabled = true
share_across_commands = true
socket_scope = "user"
```

Run `fnox --if-missing error export --all >/dev/null` from the project while
you can answer any provider prompts. Later, `fnox --if-missing error get API_TOKEN`
can reuse the warmed value. Every command still applies its own environment
filtering, and each audit record identifies the command that performed the read. The
`PURPOSE` column in daemon status shows which command filled the entry.
`check --all` still reads from providers, and cache exclusions and TTLs still apply.

The settings are independent. `share_across_commands` shares entries within a
daemon. `socket_scope = "user"` shares the daemon process across profiles and
flags for the same global configuration directory and socket directory. Cache
entries still distinguish profiles, `--no-defaults`, age key paths, and
missing-value overrides. Warm and read from the same directory.

### Git worktrees

Cache keys normally include the absolute path of each config file, so every git
worktree of a project gets its own entries and prompts again. Set
`share_across_worktrees = true` to key project config files, and the working
directory when `share_across_commands` is on, by path relative to the project
directory instead:

```toml
[daemon]
enabled = true
share_across_worktrees = true
```

Entries are still keyed by each file's content, so a worktree whose `fnox.toml`
or `fnox.local.toml` differs gets its own entries. Config files outside the
project directory, such as the global config, still count by absolute path.
Relative age key file paths still resolve against each worktree, so they do not
share entries. Configs with a provider that reads local files (`plain` with
`file`, `age` with `key_file` or `identities`, `doppler` without both `project` and `config`, `keepass`, `enpass`, `passage`, `password-store`, `foks`, `keeper-sm`,
`lua`) keep per-worktree entries, because each worktree may hold different file
contents. A relative `GOOGLE_APPLICATION_CREDENTIALS`, `AZURE_FEDERATED_TOKEN_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `AWS_CONFIG_FILE` or `AWS_WEB_IDENTITY_TOKEN_FILE` keeps the working directory in the key too. Loading a config with an explicit `-c/--config` path has no project
directory, so it does not share either.

A read can use a value cached under a stricter `--if-missing` (or
`FNOX_IF_MISSING`) override, but not under a laxer one. From strictest:

| The read uses | It can use values cached with |
| ------------- | ----------------------------- |
| no override   | no override, `error`          |
| `ignore`      | `ignore`, `warn`, `error`     |
| `warn`        | `warn`, `error`               |
| `error`       | `error`                       |

So warming with `--if-missing error` covers later reads with any setting. This
needs one daemon to see both requests, as `socket_scope = "user"` does. With
`socket_scope = "context"` (the default), profiles,
`--no-defaults`, age key paths, and missing-value overrides
select separate daemons. In user scope, the first caller to start the daemon
sets the process idle timeout.

If a read asks your provider again when you expected a cached value, run it with
`--verbose`. When the secret has a cache entry that the read couldn't use, fnox
logs why:

```
cache miss for API_TOKEN: if_missing differs (entry=default, request=error)
```

## Refresh a changed secret

The daemon doesn't know when a value changes in your vault. After rotating a secret, refresh just that one:

```sh
fnox get --refresh API_TOKEN               # re-read now and cache the new value
fnox exec --refresh API_TOKEN -- ./deploy  # same, while the rest come from the cache
fnox daemon clear API_TOKEN                # just evict it
fnox daemon clear                          # evict everything
```

The cache is also dropped automatically when:

- the daemon stops, or exits after `idle_timeout` with no requests;
- an entry's `cache_ttl` or `max_cache_ttl` runs out (only that entry);
- a config file, the selected profile, a provider setting, or a relevant `FNOX_*` or provider credential variable (such as `AWS_*`) changes.

A `default` used because a provider read failed is not cached, and neither is a
value read with it, such as a `default` built from it or a secret whose provider
took its token from it. The next read tries the provider again, and warns again
if it still fails.

## Expire cached secrets

By default a cached value stays until the daemon exits, and every request, including the shell hook's, keeps the daemon running. To make a secret behind a passphrase or hardware key ask again, give entries a time limit. The two timers work like gpg-agent's `default-cache-ttl` and `max-cache-ttl`:

```toml
[daemon]
idle_timeout = "8h"   # when the daemon process exits (unchanged)
cache_ttl = "30m"     # sliding: each read restarts it
max_cache_ttl = "4h"  # absolute: counted from when the value was stored

[secrets]
PROD_DB = { provider = "age", value = "...", cache_ttl = "5m", max_cache_ttl = "15m" }
```

An entry expires when either timer runs out. The next read resolves it again, so any passphrase or PIN prompt comes back. The daemon keeps running with the rest of its cache. A sliding `cache_ttl` alone never expires a value that the shell hook keeps reading, so set `max_cache_ttl` when that matters.

Each timer comes from the secret, else its provider, else `[daemon]`. Durations look like `"30m"` or `"2h30m"`; `"0s"` is an error, so use `daemon_cache = false` to turn caching off.

See what is cached, without the values:

```sh
fnox daemon status --verbose
```

```
KEY      PROFILE  PURPOSE  AGE  IDLE LEFT  MAX LEFT  IF MISSING
PROD_DB  default  get      12m  2m         3m        -
FOO      default  exec     2h   28m        2h        error
```

`IF MISSING` is the override the value was cached under. `CWD`, `AGE KEY FILE`
and `NO DEFAULTS` columns appear when they limit which reads can use an entry.
`PURPOSE` is the command that filled it. `-` means not set. `--json` prints the same data for scripts.

The timers limit how long a value stays readable by other programs running as you. They don't affect a value that was already read or exported, and they are not rotation.

## After upgrading fnox

Upgrading fnox doesn't stop a running daemon. What happens next depends on the daemon's protocol version, which most releases don't change:

- **Same protocol:** the new fnox keeps using the running daemon and its cache. Fixes to the daemon itself take effect once it restarts. To restart it sooner, run `fnox daemon stop`. Once the old daemon has exited, the next read starts a new one with an empty cache.
- **Different protocol:** the first read starts a new daemon with an empty cache. The old one exits after its idle timeout.

Run `daemon stop` from the same project and shell environment as your reads, because the config and environment variables select which daemon it reaches. With the default `socket_scope = "context"`, also pass the same profile and flags, as in `fnox --profile prod daemon stop`, and repeat it for each combination you use.

Projects that use different fnox versions can also share a daemon if their protocol versions match. The daemon runs the version of whichever fnox started it, so after a stop, run the new fnox first.

### Stop the daemon after a mise upgrade

If you use `mise upgrade fnox`, add a [tool-level postinstall command](https://mise.jdx.dev/dev-tools/tool-options.html#tool-postinstall-commands) to your existing fnox entry in `mise.toml`. Keep your version constraint. For example, if you track `latest`:

```toml
[tools]
fnox = { version = "latest", postinstall = "fnox daemon stop" }
```

When mise installs fnox, including on a fresh install or reinstall, it asks the selected daemon to stop. Once it exits, the next daemon-enabled read starts a new one with an empty cache. If mise skips installation, the hook doesn't run.

Run the upgrade from the project and shell environment you normally use. A global mise entry won't stop every project's daemon. The hook can also miss mise `[env]` values marked `tools = true` that your reads get through `mise exec`. Pass the profile explicitly and set any required socket or config variables in the hook. For example, if your reads use `FNOX_PROFILE=prod`, use `postinstall = "fnox --profile prod daemon stop"`.

## Where the socket lives

The daemon's socket goes in `$XDG_RUNTIME_DIR/fnox` when that is set. Otherwise it goes in `/tmp/fnox-<uid>/fnox`, or on macOS in the per-user directory from `confstr(_CS_DARWIN_USER_TEMP_DIR)`. `TMPDIR` is ignored, so tools that set their own `TMPDIR` (nix-shell, CI runners, sandboxed agents) share one daemon instead of each starting their own.

To pin the directory, set `FNOX_DAEMON_SOCKET_DIR`:

```bash
export FNOX_DAEMON_SOCKET_DIR="$HOME/.cache/fnox-daemon"
```

Use a dedicated directory: fnox creates it if missing and sets its mode to `0700`, even if it already exists, which revokes access for other users. fnox refuses a directory owned by another user. It must be an absolute path; a relative value is ignored, because it would name a different socket from every working directory.

Unix socket paths are limited to about 100 characters. If the socket path under the chosen directory would be longer, fnox uses a short hashed directory, `/tmp/fnox-<uid>/<hash>/fnox`, instead.

## What uses it

Read commands: `exec`, `get`, `export`, `list --values`, `env --json`, shell integration, `tui`, `mcp`, and `proxy run`. `check --all` connects to the daemon but always re-reads from providers, so it reports the current state.

Commands that write or administer (`set`, `remove`, `sync`, `reencrypt`, `edit`, `provider`, `lease create`) always resolve directly.

## Prompts and hardware keys

On a cache miss, fnox resolves the secret in your terminal and hands the result to the daemon. That way 1Password or SSO prompts, FIDO2 PINs, and YubiKey touches happen where you can see them. With `--non-interactive`, misses are resolved inside the daemon and never prompt.

For a local sync cache encrypted with Apple's Secure Enclave, the first read of
an uncached secret runs `age-plugin-se` and may show macOS's Touch ID prompt.
When caching is allowed, later reads can reuse a matching entry. Profile,
configuration, credential, or relevant environment changes can
cause a miss; `--refresh` evicts the entry before reading. Secrets or original
providers with `daemon_cache = false` are not cached and may prompt again.
Clearing the cache, stopping the daemon, or its idle timeout also removes cached
values. Other uncached secrets can still need their first decryption. See
[Touch ID and the daemon](/guide/sync#touch-id-and-the-daemon) for setup.

## Exclude a secret or provider

```toml
[secrets]
PAYMENT_API_KEY = { provider = "op", value = "Payments/api-key", daemon_cache = false }

[providers.op]
type = "1password"
vault = "Engineering"
daemon_cache = false # applies to every secret from this provider
```

Those values are re-read on every request.

When one value unlocks another, such as a provider `token = { secret = "..." }` decrypted with age, set `daemon_cache = false` on both providers to keep both out of the cache. [Keep production out of the daemon](/guide/sync#keep-production-out-of-the-daemon) shows a production profile set up this way.

## Security

- Values are held in memory only; the daemon never writes them to disk.
- It listens on a Unix domain socket (Linux, macOS, FreeBSD, OpenBSD) in a private runtime directory, or a named pipe on Windows that only your user can open. There is no network listener.
- Both sides check that the other belongs to the same user before exchanging data.

Don't forward the daemon socket to another host: its clients choose what the daemon runs with. To read secrets from a remote host, use [forwarding over SSH](/guide/forwarding).

Anything running as your user can ask the daemon for cached values, just as it could run `fnox get`. If that's a concern for a secret, set `daemon_cache = false` on it.

## Other programs {#other-programs-mise}

Tools that start processes themselves, such as mise, can read the daemon's cache directly with the [`fnox-client`](https://crates.io/crates/fnox-client) Rust crate. A request returns the same document as [`fnox env --json`](/reference/env-json).

Rules for client authors:

- Run `fnox env --json --describe` first, and talk to the daemon only if it reports `daemon_enabled: true`.
- Use the `daemon_socket` address from that document when present. Pass it to
  `Client::with_socket_path` with the usual request settings.
- The client only reads: it never starts the daemon, stores values, or triggers provider calls. On a miss, run `fnox env --json` yourself; that resolves in the user's terminal and fills the cache.
- Send exactly the environment you would give `fnox env --json`. The cache is keyed on `FNOX_*` and provider credential variables, so a different environment always misses.
- A `disabled` answer means this project, or `FNOX_DAEMON=off` in the request, doesn't use the daemon. Resolve directly.

The wire protocol is version 10.

## Daemon or sync?

Use the daemon for speed within a session. Use [sync](/guide/sync) when you also want reads to work offline and survive restarts. They work together.

## See also

- [Local sync cache](/guide/sync): encrypted, persistent, offline.
- [`fnox daemon` reference](/cli/daemon): `start`, `status`, `clear`, `stop`.
- [Configuration reference](/reference/configuration#daemon): `[daemon]` and `daemon_cache`.
