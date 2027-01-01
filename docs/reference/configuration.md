---
description: "Look up every fnox.toml field, its default, and how fnox merges global, project, profile, and local config files."
---

# Configuration reference

`fnox.toml` declares providers, secrets, profiles, and the settings that control how fnox resolves and injects them. This page lists every field and how config files combine. For a walkthrough, see [config files](/guide/config-files). For provider-specific fields, see the [provider catalog](/providers/overview).

## JSON schema

The schema at `https://fnox.jdx.dev/schema.json` provides completion and validation in editors that support TOML schemas, such as VS Code with Even Better TOML. Reference it from the first line of the file:

```toml
#:schema https://fnox.jdx.dev/schema.json
```

## Files and load order

fnox merges config files in this order. A later file overrides an earlier one.

1. The global config, `config.toml` in [`FNOX_CONFIG_DIR`](/reference/environment#fnox-config-dir) (default: `~/.config/fnox/config.toml`).
2. For each directory, from the filesystem root down to the current directory:
   1. `fnox.toml`, `.fnox.toml`, `.config/fnox.toml`
   2. `fnox.<profile>.toml`, `.fnox.<profile>.toml`, `.config/fnox.<profile>.toml` for each active profile, in order
   3. `fnox.local.toml`, `.fnox.local.toml`, `.config/fnox.local.toml`

The upward search stops at the first directory whose config sets [`root = true`](#root); the global config still loads. Each file is merged over the files it [imports](#import). Run `fnox config-files` to list the files fnox finds for the current directory.

| File                  | Purpose                                                                                                                                                                      |
| --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fnox.toml`           | Project config, usually committed.                                                                                                                                           |
| `fnox.<profile>.toml` | Loaded only while `<profile>` is active. Its top-level `providers`, `secrets`, `leases`, and `default_provider` belong to that profile. `fnox.default.toml` is never loaded. |
| `fnox.local.toml`     | Personal overrides and `fnox sync --local-file` caches. Keep it out of git.                                                                                                  |
| global `config.toml`  | Providers and secrets for every project on the machine. Create it with `fnox init --global`.                                                                                 |

### Explicit config paths

`-c, --config` with a path other than the bare names `fnox.toml`, `.fnox.toml`, `fnox.local.toml`, or `.fnox.local.toml` turns off directory discovery. Write `./fnox.local.toml` to load a local file on its own. fnox loads that file, the files it imports, and the global config, without parent directories, profile files, or local overrides. To load a file with no global layer, point `FNOX_CONFIG_DIR` at a directory without a `config.toml`:

```sh
FNOX_CONFIG_DIR=/nonexistent fnox -c ./ci.toml get MY_SECRET
```

### Merge rules

| Field                                                                                      | When a later file sets it                                                                       |
| ------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------- |
| `providers.<name>`                                                                         | Replaces the earlier entry of that name as a whole, unless [`merge`](#provider-merge) is set.   |
| `secrets.<name>`, `leases.<name>`, `plugins.<name>`                                        | Replaces the earlier entry of that name as a whole. A secret stays [`read_only`](#read-only).   |
| `profiles.<name>`                                                                          | Merged: its providers, secrets, and leases by name; `inherits` and `default_provider` replaced. |
| `default_provider`, `if_missing`, `env`, `prompt_auth`, `redact_exec`, `expires_warn_days` | Replaced. [`env`](#env) cannot loosen the global default for global secrets.                    |
| `daemon`, `mcp`                                                                            | Merged field by field. `mcp.secrets` is replaced as a whole.                                    |
| `proxy`                                                                                    | Replaced as a whole, including every rule.                                                      |

### Path values

Relative paths in a config file resolve against the directory of the file that declares them. This applies to `import` and to these provider fields: `age.key_file`, `enpass.vault`, `enpass.keyfile`, `foks.home`, `keepass.database`, `keepass.keyfile`, `keeper-sm.config_file`, `kubernetes.kubeconfig`, `lua.plugin` (when it is a path), `password-store.store_dir`, and `plain.file`. A leading `~` expands to your home directory. Paths given on the command line resolve against the current directory.

## File structure

```toml
default_provider = "age"
if_missing = "warn"

[providers.age]
type = "age"
recipients = ["age1..."]

[providers.aws]
type = "aws-sm"
region = "us-east-1"

[secrets]
DATABASE_URL = { provider = "age", value = "YWdl..." } # ciphertext, abbreviated

[profiles.production.secrets]
DATABASE_URL = { provider = "aws", value = "database-url" }
```

## Top-level settings

| Field               | Type                            | Default  | Description                                                                          |
| ------------------- | ------------------------------- | -------- | ------------------------------------------------------------------------------------ |
| `default_provider`  | string                          | none     | Provider for secrets that do not name one, and the default target of write commands. |
| `if_missing`        | `"error"`, `"warn"`, `"ignore"` | `"warn"` | Missing-secret behavior for secrets that do not set their own.                       |
| `env`               | `true`, `"exec"`, `false`       | `true`   | Injection mode for secrets that do not set their own.                                |
| `import`            | array of paths                  | `[]`     | Config files to merge underneath this one.                                           |
| `root`              | boolean                         | `false`  | Stop the upward directory search at this file.                                       |
| `prompt_auth`       | boolean                         | `true`   | Offer to run a provider's auth command when authentication fails.                    |
| `redact_exec`       | boolean                         | `false`  | Redact secret values from piped `fnox exec` output.                                  |
| `expires_warn_days` | integer, 0 or more              | `14`     | Days before a secret's [`expires`](#expires) date that fnox starts warning.          |
| `age_key_file`      | path                            | none     | Accepted for compatibility; has no effect.                                           |
| `providers`         | table                           | `{}`     | [Provider instances](#provider-configuration), by name.                              |
| `secrets`           | table                           | `{}`     | [Secrets](#secrets) for the default profile, by name.                                |
| `profiles`          | table                           | `{}`     | [Named profiles](#profile-configuration).                                            |
| `leases`            | table                           | `{}`     | [Lease backends](#lease-backend-settings), by name.                                  |
| `plugins`           | table                           | `{}`     | [Lua plugin sources](#plugins), by name.                                             |
| `daemon`            | table                           | none     | [Daemon settings](#daemon).                                                          |
| `mcp`               | table                           | none     | [MCP server settings](#mcp-server-settings).                                         |
| `proxy`             | table                           | none     | [Credential proxy rules](#proxy).                                                    |

### `default_provider`

Names the provider for secrets that set a `value` but no `provider`. It is also the default target of `fnox set` and `fnox sync`, and of new secrets added in `fnox edit`. A profile's `default_provider` overrides the top-level one. When neither is set and exactly one provider is available, fnox uses that provider. When no provider applies, `fnox set` stores the value in plain text.

### `if_missing`

What fnox does when a secret resolves to nothing: `"error"` fails the command, `"warn"` prints a warning and continues, and `"ignore"` continues silently. The effective value is the first of these that is set:

1. `--if-missing`
2. `FNOX_IF_MISSING`
3. The secret's `if_missing`
4. The top-level `if_missing`
5. `FNOX_IF_MISSING_DEFAULT`
6. `"warn"`

See [missing secrets](/guide/missing-secrets).

### `env`

Default injection mode for every secret that does not set [`env`](#env-1) itself. With `env = "exec"`, no secret enters the interactive shell unless it opts back in with `env = true`; `fnox exec` still injects them.

```toml
env = "exec"

[secrets]
DATABASE_URL = { provider = "age", value = "YWdl..." } # exec only, inherited
GITHUB_TOKEN = { provider = "age", value = "YWdl...", env = true } # also in the shell
```

A project's `env` applies to secrets from the [global config](/guide/config-files#global-config) only where it is stricter than the `env` set there. With `env = "exec"` in the global config and `env = true` in a project, the project's own secrets enter the shell and your global ones stay exec-only. To load a global secret into the shell, set `env = true` on that secret. A project entry of the same name follows the project's `env` if it reads a different `provider` or `value`; a copy of the global entry, such as one that `fnox sync` writes, stays limited.

This limits what other programs in your shell can read from the environment. It is not an access boundary: anything that can run commands in your shell can still run `fnox get`.

### `import`

Paths of config files to merge underneath this one, relative to this file. The importing file overrides its imports, and an earlier import overrides a later one. Imports are not recursive: an imported file's own `import` and `root` are ignored.

```toml
import = ["./shared/base.toml"]
```

### `root`

`root = true` stops the upward search for config files at this file's directory. The global config still loads.

### `prompt_auth`

When a provider fails to authenticate in a terminal, fnox offers to run its [`auth_command`](#auth-command). Set `prompt_auth = false` to turn this off. `FNOX_PROMPT_AUTH` overrides this setting, and `--non-interactive` turns off all prompts.

### `redact_exec`

Set `redact_exec = true` to replace secret values with `[REDACTED]` in the stdout and stderr of `fnox exec` when they are piped or redirected. Terminals are never filtered. `FNOX_EXEC_REDACT` overrides this setting, and `--redact` / `--no-redact` override both. See [redact output](/guide/running-commands#redact-output); this is not a sandbox.

### `age_key_file`

Parsed for compatibility with older configs, but nothing reads it. Set [`key_file`](/providers/age#set-decryption-key) on the age provider, or set `FNOX_AGE_KEY_FILE`.

## Providers {#provider-configuration}

```toml
[providers.op]
type = "1password"
vault = "Engineering"
```

Every provider entry needs a `type`. These fields apply to every type; the rest depend on the type and are listed on each [provider page](/providers/overview).

| Field           | Type     | Default             | Description                                                                            |
| --------------- | -------- | ------------------- | -------------------------------------------------------------------------------------- |
| `type`          | string   | required            | Provider type, such as `age`, `1password`, or `aws-sm`.                                |
| `merge`         | boolean  | unset               | [Combine](#provider-merge) with same-named entries in other files.                     |
| `auth_command`  | string   | the type's built-in | Command to offer when authentication fails. `""` turns off the prompt.                 |
| `daemon_cache`  | boolean  | `true`              | Set `false` to stop the daemon caching values from this provider.                      |
| `cache_ttl`     | duration | `[daemon]` value    | Sliding TTL for values cached from this provider. Overrides `[daemon] cache_ttl`.      |
| `max_cache_ttl` | duration | `[daemon]` value    | Absolute TTL for values cached from this provider. Overrides `[daemon] max_cache_ttl`. |

Provider types: `1password`, `age`, `aws-kms`, `aws-ps`, `aws-sm`, `azure-ac`, `azure-kms`, `azure-sm`, `bitwarden`, `bitwarden-sm`, `doppler`, `enpass`, `fido2`, `foks`, `gcp-kms`, `gcp-sm`, `gopass`, `infisical`, `keepass`, `keeper-sm`, `keychain`, `kubernetes`, `lua`, `password-store`, `passwordstate`, `plain`, `proton-pass`, `vault`, `yubikey`.

### `merge` {#provider-merge}

`merge = true` combines the entry with same-named entries from other config files instead of replacing them. A global config entry is only combined if it sets `merge = true` itself. See [combine provider fields](/guide/config-files#merge-providers).

### `auth_command`

```toml
[providers.rbw]
type = "bitwarden"
backend = "rbw"
auth_command = "rbw unlock"
```

### Secret references in provider fields {#provider-specific-fields}

Many provider fields accept `{ secret = "NAME" }` instead of a literal, so a provider's credentials can be secrets themselves. fnox looks the name up among the configured secrets first, then in the environment, and reports a dependency cycle as an error.

```toml
[providers.vault]
type = "vault"
address = "https://vault.example.com:8200"
token = { secret = "VAULT_TOKEN" }

[secrets]
VAULT_TOKEN = { provider = "age", value = "YWdl..." } # ciphertext, abbreviated
```

See [secret references in provider config](/guide/config-files#secret-references-in-provider-config).

## Secrets

```toml
[secrets]
DATABASE_URL = { provider = "op", value = "Database/url", description = "Main database" }
```

Secret names are environment variable names: they must match `^[A-Za-z_][A-Za-z0-9_]*$`. Every field is optional; `API_KEY = {}` declares a secret that comes from the environment.

| Field               | Type                            | Default                       | Description                                                                                              |
| ------------------- | ------------------------------- | ----------------------------- | -------------------------------------------------------------------------------------------------------- |
| `provider`          | string                          | `default_provider`            | Provider that holds or decrypts the value.                                                               |
| `value`             | string                          | none                          | Ciphertext for encryption providers, or the item reference for remote providers.                         |
| `source`            | string                          | none                          | File holding the ciphertext instead of `value`. See [separate files](/guide/config-files#source-files).  |
| `default`           | string                          | none                          | Fallback when the provider returns nothing or fails.                                                     |
| `if_missing`        | `"error"`, `"warn"`, `"ignore"` | inherited                     | Missing-secret behavior for this secret.                                                                 |
| `env`               | `true`, `"exec"`, `false`       | top-level `env`               | Where the secret is injected as an environment variable.                                                 |
| `as_file`           | boolean                         | `false`                       | Inject the path of a temporary file holding the value.                                                   |
| `sensitive`         | boolean                         | `true`                        | Set `false` to leave the value readable in redacted output. See [`sensitive`](#sensitive).               |
| `json_path`         | string                          | none                          | Extract a field from a JSON value, with dot notation for nesting.                                        |
| `line`              | integer, 1 or more              | none                          | Extract one line from a multi-line value.                                                                |
| `description`       | string                          | none                          | Shown by `fnox list`.                                                                                    |
| `url`               | string                          | none                          | `http(s)` page where a new value is created. Shown by `fnox list`; `fnox set KEY --open` opens it.       |
| `renew`             | table                           | none                          | Token creation settings for [`fnox renew`](/guide/renew#token-creation-forms).                           |
| `expires`           | date                            | none                          | Day the value stops working. See [`expires`](#expires).                                                  |
| `expires_warn_days` | integer, 0 or more              | top-level `expires_warn_days` | Days before `expires` that warnings start. See [`expires`](#expires).                                    |
| `revoke_old`        | boolean                         | `false`                       | Whether the previous value may still work. Written by [`fnox renew`](/guide/renew#revoke-the-old-value). |
| `daemon_cache`      | boolean                         | `true`                        | Set `false` to resolve this secret directly instead of from the daemon cache.                            |
| `cache_ttl`         | duration                        | provider or `[daemon]` value  | Sliding TTL for this secret in the daemon cache. Overrides the provider and `[daemon]` values.           |
| `max_cache_ttl`     | duration                        | provider or `[daemon]` value  | Absolute TTL for this secret in the daemon cache. Overrides the provider and `[daemon]` values.          |
| `read_only`         | boolean                         | `false`                       | Refuse to write the secret. See [`read_only`](#read-only).                                               |
| `sync`              | table                           | none                          | Encrypted cache written by `fnox sync`.                                                                  |
| `push`              | array of strings or tables      | none                          | [Push targets](#push-targets) that `fnox push` copies the value into, optionally under another name.     |

### Resolution order

fnox resolves a secret from the first source that produces a value:

1. The `sync` cache, decrypted with its provider. Without one, the `provider` and `value`.
2. `default`, with any `${NAME}` references expanded.
3. An environment variable with the secret's name.

If none produces a value, [`if_missing`](#if-missing) decides the outcome. `json_path` and `line` apply to whichever value was found.

### `url`

`url` records the page where a new value for the secret is created, such as a personal access token page. It must be an `http://` or `https://` URL.

```toml
[secrets]
GITHUB_TOKEN = { provider = "keychain", value = "GITHUB_TOKEN", url = "https://github.com/settings/tokens" }
```

`fnox list` adds a URL column when any secret has one, and `fnox tui` shows it in the secret details. To rotate the token, run:

```bash
fnox set GITHUB_TOKEN --open
```

fnox prints the URL, opens it in your default browser, then prompts for the new value with hidden input. If no browser can be launched (for example over SSH), open the printed URL yourself. `--open` needs an interactive terminal and cannot be combined with `VALUE`, `--from-file`, or `--generate`. Without a `url` on the secret, it prints a warning and goes straight to the prompt. `fnox set KEY --url URL` records the URL without asking for a value.

### `renew`

`renew` builds token creation links for `fnox renew` from service settings. Supported types are `"github"` (fine-grained personal access tokens), `"cloudflare"` (general account API tokens), and `"cloudflare-r2"` (R2 account tokens). R2's name, bucket, permission and TTL are printed as manual instructions because Cloudflare does not document prefill parameters for them. When both `renew` and `url` are set, `renew` supplies the creation link and `url` remains the page for revoking the old token. See [token creation forms](/guide/renew#token-creation-forms) for fields and examples.

These settings do not replace `provider`, which controls secret storage, or `expires`, which records the actual expiration date. They do not create tokens or contain credential values.

### `expires`

`expires` records the day the secret's value stops working, such as the expiration date GitHub shows for a personal access token. Write it as a TOML date or as a `"YYYY-MM-DD"` string; a time of day is rejected.

```toml
[secrets]
GITHUB_TOKEN = { provider = "keychain", value = "GITHUB_TOKEN", url = "https://github.com/settings/tokens", expires = 2027-03-01 }
```

From 14 days before the date, and on every day after it, fnox warns:

- `fnox check` reports the secret as a warning. Once the date has passed, a secret whose effective [`if_missing`](#if-missing) is `error` fails the check instead. `--strict` turns the warnings into errors.
- `fnox list` adds an Expires column when any secret has a date, and prints a warning for each secret that is due.
- `fnox tui` marks due secrets in the list and shows the date in the secret details.

Each warning says what to do next. For a secret without a value of its own, that is [`fnox renew KEY`](/guide/renew). Otherwise, with a `url`, it points at that page and suggests `fnox set KEY --open --expires <date>`; without one, `fnox set KEY`, which prompts for the new value. Storing a new value while the old date is due, from `fnox set`, `fnox tui` or an agent's secret request, reminds you to record the new one with `fnox set KEY --expires <date>`. Dates are compared with today's date in the local time zone.

Set the top-level `expires_warn_days` to change how far ahead the warnings start. `expires_warn_days = 0` warns only from the day itself.

A secret can set its own `expires_warn_days`, which replaces the top-level one. Use it for a key that has to be renewed long before it stops working, such as a signing key whose users need time to fetch the new public key:

```toml
expires_warn_days = 31

[secrets]
DEPLOY_TOKEN = { provider = "keychain", value = "DEPLOY_TOKEN", expires = 2027-03-01 }
RELEASE_GPG_KEY = { provider = "1password", value = "Release key/private", expires = 2028-10-02, expires_warn_days = 365 }
```

`fnox list --due` shows only the secrets whose warning has started, soonest first. An entry doesn't need a value for this: one that records only a `url`, an `expires` date and other notes can track a key that fnox doesn't store. [`fnox renew`](/guide/renew) goes through these secrets one by one.

`fnox set KEY --expires 2027-03-01` records the date, with or without a new value. When you store a new value for a secret whose date is due and leave out `--expires`, `fnox set` keeps the old date and warns that it still needs updating.

### `value`

For an encryption provider such as `age` or `aws-kms`, `value` is ciphertext that `fnox set` writes. For a remote provider such as `1password` or `aws-sm`, it names the item; each provider's page gives the format.

```toml
[secrets]
DATABASE_URL = { provider = "age", value = "YWdl..." } # ciphertext, abbreviated
STRIPE_KEY = { provider = "aws", value = "stripe-key" } # AWS Secrets Manager secret name
```

### `default`

Used when the provider returns nothing, including after a provider error. `${NAME}` inside a default expands to another secret's resolved value, in any declaration order:

```toml
[secrets]
API_BASE_URL = { default = "https://api.${BASE_URL}" }
BASE_URL = { default = "example.com" }
```

An undefined reference or a cycle is an error. A reference to a secret that resolves to nothing under `warn` or `ignore` expands to an empty string. Expansion applies only to `default`.

A `default` can also contain a [template](#templates). Templates render first, then `${NAME}` expands.

### `env` {#env-1}

| Value            | Shell integration and `fnox export` | `fnox exec` | `fnox get` |
| ---------------- | ----------------------------------- | ----------- | ---------- |
| `true` (default) | yes                                 | yes         | yes        |
| `"exec"`         | no                                  | yes         | yes        |
| `false`          | no                                  | no          | yes        |

`fnox export --all` includes all three. A provider or lease backend that depends on an `env = false` secret can still read it.

### `as_file`

fnox writes the value to a temporary file that only you can read, and sets the variable to the file's path. `fnox exec` deletes the file when the command exits. Store file contents with `fnox set KEY --from-file PATH`, which keeps them byte for byte, including trailing newlines.

```toml
[secrets]
GOOGLE_APPLICATION_CREDENTIALS = { provider = "op", value = "GCP/key file", as_file = true }
```

### `sensitive`

Output redaction (`fnox exec --redact`, the MCP `exec` tool and `ci-redact`) hides every secret value by default. Set `sensitive = false` on plain configuration, such as a log level or an endpoint, so its value stays readable instead of corrupting ordinary output:

```toml
[secrets]
LOG_LEVEL = { default = "INFO", sensitive = false }   # readable in output
API_KEY = { provider = "kv", value = "api-key" }      # redacted
```

`sensitive = false` applies whatever the value's source, so use it only for values that are not secrets. An `aws-ps` provider with [`non_sensitive_as_string`](/providers/aws-ps#string-parameters) also writes such a secret as a `String` parameter. `fnox set --sensitive=false` records the setting. The usual limits still apply to everything else: `fnox exec` filters only output that is not a terminal (piped or redirected), and `fnox exec` and the MCP `exec` tool skip values shorter than 3 bytes after trimming. `ci-redact` has no length limit but cannot mask multi-line values.

### `json_path` and `line` {#json-path}

`json_path` parses the value as JSON and extracts a field, using dot notation for nested keys. `line` returns the Nth line, counting from 1. They cannot be combined.

```toml
[secrets]
DB_PASSWORD = { provider = "aws", value = "db-credentials", json_path = "credentials.password" }
USERNAME = { provider = "pass", value = "master", line = 2 }
```

### `read_only` {#read-only}

Set `read_only = true` on a secret that something else manages, such as a parameter Terraform creates or a key a rotation job replaces. Secrets you manage with fnox can use the same provider:

```toml
[secrets]
DATABASE_URL = { provider = "ps", value = "DATABASE_URL", read_only = true }
LOG_LEVEL = { provider = "ps", value = "LOG_LEVEL" }
```

fnox reads, checks and injects a read-only secret like any other, but refuses to write it:

- `fnox set` fails before asking for a value. This includes `--generate`, `--provider`, `--key-name` and `--source`. Changing only `--description`, `--url`, `--if-missing` or `--default` is allowed.
- `fnox edit` refuses to change its value or provider, and `fnox import` refuses an input that contains it.
- The MCP `request_secret` tool does not ask for it.
- `fnox tui` marks it `ro` and does not open it for editing.

`fnox sync`, `fnox reencrypt` and `fnox push` still work, because they do not change the value at its source. `fnox remove` still removes the entry from the config.

Once set, `read_only` stays set: an entry that overrides a read-only one in a [profile](/guide/profiles) or a later config file is read-only too, even when it changes the provider or sets `read_only = false`. A setting in a profile applies only when that profile, or one that inherits it, is active or being written. To manage a secret yourself in one environment and not another, set `read_only` on the profile entries rather than the top-level one:

```toml
[profiles.prod.secrets]
DATABASE_URL = { provider = "ps", value = "/prod/db", read_only = true }

[profiles.dev.secrets]
DATABASE_URL = { provider = "ps", value = "/dev/db" }
```

This guards against mistakes; it is not access control. Anyone who can edit the config can remove it, and it does not stop another entry that points at the same item from writing it. Use your provider's permissions to enforce who can write.

### `sync`

`fnox sync` writes `sync = { provider = "...", value = "..." }`, where `value` is the secret encrypted with `provider`. Resolution uses it instead of the original provider until `fnox sync` replaces it or `fnox reencrypt` clears it. Let `fnox sync` maintain this field. See [sync](/guide/sync).

## Files {#files}

```toml
# ~/.config/fnox/config.toml
[files]
"~/.kube/config" = { provider = "age", value = "YWdl..." } # ciphertext, abbreviated

[profiles.work.files]
"~/.aws/credentials" = { provider = "age", source = "files/aws-credentials.age" }
```

A file is a secret whose value is a whole file, keyed by the path it belongs at. It uses the same providers as a secret and is never an environment variable. The key is an absolute path or starts with `~/`; `~/.kube/config` and `/home/me/.kube/config` name the same file.

Files can only be declared in the global config (`~/.config/fnox/config.toml`, or `FNOX_CONFIG_DIR`). A project `fnox.toml` that declares them is an error, because it would let a cloned repository choose which paths fnox writes.

| Field         | Type   | Default            | Description                                                                                                              |
| ------------- | ------ | ------------------ | ------------------------------------------------------------------------------------------------------------------------ |
| `provider`    | string | `default_provider` | Provider that encrypts or stores the file. It must be able to encrypt or store, so `plain` is refused.                   |
| `value`       | string | none               | Ciphertext for encryption providers, or the item reference for remote providers.                                         |
| `source`      | path   | none               | File holding what `value` would hold, relative to the config directory and inside it. Use `source` or `value`, not both. |
| `description` | string | none               | Note about the file.                                                                                                     |

See [secret files](/guide/files).

## Templates {#templates}

A secret `default` and any literal string in a provider field that also accepts `{ secret = "NAME" }` is rendered as a [Tera](https://keats.github.io/tera/docs/) template when it contains <code v-pre>{{</code>, <code v-pre>{%</code> or <code v-pre>{#</code>. Strings without those delimiters are used as written.

| Variable        | Value                                                                     |
| --------------- | ------------------------------------------------------------------------- |
| `fnox.profile`  | The highest-priority selected profile, or `default` when none is selected |
| `fnox.profiles` | Every selected profile as a list, lowest priority first                   |

```toml
[providers.aws]
type = "aws-ps"
region = "eu-central-1"
profile = "{{ fnox.profile }}"

[secrets]
SST_STAGE = { default = "{{ fnox.profile }}" }
```

With `fnox exec --profile staging -- sst deploy`, `SST_STAGE` is `staging` and the provider reads the AWS profile `staging`. `FNOX_PROFILE` is not set in the child process.

An undefined variable or a syntax error fails with a message naming the field. Any of those three delimiters makes the whole string a template, including a lone `{#` that is not a comment. To keep a literal marker, wrap it in a raw block:

```toml
[secrets]
TEMPLATE = { default = "{% raw %}{{ not rendered }}{% endraw %}" }
```

`${NAME}` references may appear inside a template branch, and only the references in the rendered result are required. Templates do not apply to `value`, `description`, list fields such as age `recipients`, or `credential_command`, which has its own <code v-pre>{{ address }}</code>-style context. A `default` is rendered when it is used, so a bad template in an unused default does not fail a secret whose provider returns a value.

To fill secrets into a whole file, see [config templates](/guide/render).

## Profiles {#profile-configuration}

```toml
[profiles.production]
default_provider = "aws"

[profiles.production.providers]
aws = { type = "aws-sm", region = "us-east-1" }

[profiles.production.secrets]
DATABASE_URL = { provider = "aws", value = "database-url" }
```

| Field              | Type             | Description                                                  |
| ------------------ | ---------------- | ------------------------------------------------------------ |
| `inherits`         | array of strings | Profiles applied before this one, in order.                  |
| `providers`        | table            | Providers added to the top-level providers for this profile. |
| `secrets`          | table            | Secrets that override top-level secrets of the same name.    |
| `leases`           | table            | Lease backends for this profile.                             |
| `targets`          | table            | Push targets for this profile.                               |
| `default_provider` | string           | Overrides the top-level `default_provider`.                  |

Other fields are rejected. Settings such as `if_missing`, `env`, `daemon`, `mcp`, and `proxy` are top-level only.

A named profile starts from the top-level secrets and providers, applies each profile in `inherits` in order, then its own tables; later entries win. `--no-defaults` or `FNOX_NO_DEFAULTS` drops the top-level secrets but keeps the top-level providers. The name `default` refers to the top level, and a `[profiles.default]` table is ignored. Select profiles with `-P` or `FNOX_PROFILE`; several comma-separated profiles apply left to right. See [profiles](/guide/profiles).

## Lease backend settings

```toml
[leases.aws]
type = "aws-sts"
region = "us-east-1"
role_arn = "arn:aws:iam::123456789012:role/dev-role"
duration = "1h"
```

Define lease backends under `[leases.<name>]` or `[profiles.<profile>.leases.<name>]`. Every backend has a `type` and an optional `duration` (default: `15m`); the service may cap the actual lifetime. Types: [`aws-sts`](/leases/aws-sts), [`azure-token`](/leases/azure-token), [`cloudflare`](/leases/cloudflare), [`command`](/leases/command), [`gcp-iam`](/leases/gcp-iam), [`github-app`](/leases/github-app), [`github-oauth`](/leases/github-oauth), [`gitlab`](/leases/gitlab), [`kubernetes`](/leases/kubernetes), [`oauth2-client-credentials`](/leases/oauth2-client-credentials), [`tailscale`](/leases/tailscale), and [`vault`](/leases/vault). See [credential leases](/guide/leases).

## Push targets

```toml
[targets.gh]
type = "github-actions"
repo = "acme/api"
environment = "production"

[secrets]
STRIPE_KEY = { provider = "op", value = "Stripe/secret key", push = ["gh"] }
```

Define push targets under `[targets.<name>]` or `[profiles.<profile>.targets.<name>]`, and list them in a secret's `push` field. An entry is a target name, or `{ target = "gh", name = "OTHER_NAME" }` to store the secret [under another name](/guide/push#use-another-name-at-a-target). `fnox push` resolves each such secret and writes it to its targets. Types: [`azure-container-apps`](/targets/azure-container-apps), [`cloudflare-workers`](/targets/cloudflare-workers), [`fly`](/targets/fly), [`forgejo-actions`](/targets/forgejo-actions), [`github-actions`](/targets/github-actions), [`gitlab-ci`](/targets/gitlab-ci), [`hcp-terraform`](/targets/hcp-terraform), and [`vercel`](/targets/vercel). See [push targets](/guide/push).

## `plugins`

```toml
[plugins]
corp = "acme/fnox-plugin-corp#v1.2.0"

[providers.corp]
type = "lua"
plugin = "corp"
```

Maps a plugin name to its git source. A source is a git URL, optionally followed by `#<ref>` to pin a tag, branch, or commit; `owner/repo` is shorthand for GitHub. `fnox plugin install` installs declared plugins. See [Lua plugins](/providers/lua).

## `daemon`

```toml
[daemon]
enabled = true
idle_timeout = "8h"
cache_ttl = "30m"
max_cache_ttl = "4h"
```

| Field                    | Type     | Default     | Description                                                                                                                                                         |
| ------------------------ | -------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `enabled`                | boolean  | `false`     | Resolve secrets through the per-user daemon. `FNOX_DAEMON` overrides it.                                                                                            |
| `share_across_commands`  | boolean  | `false`     | Let eligible read commands reuse the same cached value.                                                                                                             |
| `share_across_worktrees` | boolean  | `false`     | Let checkouts of one project, such as git worktrees, share cached values. Cache keys name config files and the working directory relative to the project directory. |
| `socket_scope`           | string   | `"context"` | Use separate daemons by invocation context, or set `"user"` to share one for this user's global configuration and runtime directories.                              |
| `idle_timeout`           | duration | `"8h"`      | How long the daemon runs without requests before it exits.                                                                                                          |
| `cache_ttl`              | duration | unset       | Sliding TTL for each cached secret; each read restarts it. Unset means no expiry from inactivity.                                                                   |
| `max_cache_ttl`          | duration | unset       | Absolute TTL for each cached secret, counted from when it was stored. Unset means no absolute limit.                                                                |

A secret or provider can override both TTLs; see the tables below.

See [daemon](/guide/daemon).

## `forward`

Secrets shared with another host by [`fnox forward serve`](/guide/forwarding).

```toml
[forward]
secrets = ["GITHUB_TOKEN"]
```

| Setting      | Type             | Default | Description                                                                                                                                                                                                                                                     |
| ------------ | ---------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `secrets`    | array of strings | none    | Names the serving host answers for, and that a host with `FNOX_FORWARD_SOCK` set reads from it. Such a host reads a name it doesn't define, or defines with a `value` or synced copy; one it defines with only a `default` or from the environment stays local. |
| `use_daemon` | boolean          | `false` | Whether `forward serve` reads through the [daemon](/guide/daemon), so its cache and TTLs apply. Needs the daemon enabled.                                                                                                                                       |

A later config file that sets `secrets` replaces the list.

## `audit`

```toml
[audit]
enabled = true
path = "~/.local/state/fnox/audit.log"
```

| Field     | Type    | Default                 | Description                                                                                        |
| --------- | ------- | ----------------------- | -------------------------------------------------------------------------------------------------- |
| `enabled` | boolean | `false`                 | Append one JSON line per secret read. `FNOX_AUDIT` overrides it.                                   |
| `path`    | path    | `<state dir>/audit.log` | Log file. A leading `~` is expanded. `FNOX_AUDIT_PATH` overrides it. Set it in your global config. |

Entries name the secret, never its value. See [audit log](/guide/audit).

## `mcp` {#mcp-server-settings}

```toml
[mcp]
tools = ["exec"]
secrets = ["DATABASE_URL"]
```

| Field               | Type               | Default                  | Description                                                                      |
| ------------------- | ------------------ | ------------------------ | -------------------------------------------------------------------------------- |
| `tools`             | array of strings   | `["get_secret", "exec"]` | Tools that `fnox mcp` offers: `get_secret`, `exec`, `request_secret`.            |
| `secrets`           | array of strings   | every secret             | Allowlist of secrets the tools can reach, and that `request_secret` can ask for. |
| `exec_timeout_secs` | integer, 1 or more | `300`                    | Time limit, in seconds, for a command run by the `exec` tool.                    |
| `redact_output`     | boolean            | `true`                   | Replace resolved secret values in `exec` output with `[REDACTED]`.               |

Redaction is not a sandbox: a command can transform a value before printing it. See [MCP server](/guide/mcp).

## `proxy`

```toml
[proxy]
egress = "strict"
audit = true
allow_domains = ["registry.npmjs.org"]
allow_private = ["10.20.0.0/16"]

[[proxy.rules]]
secret = "GITHUB_TOKEN"
domain = "api.github.com"
methods = ["GET", "POST"]
paths = ["/repos/example/**"]

[[proxy.rules]]
secret = "MAPS_KEY"
domain = "*.maps.example.com"
query = "key"

[[proxy.rules]]
lease = "forge"
domain = "forge.example.com"
header = "private-token"
```

| Field                           | Type                       | Default                     | Description                                                                                                                                                                                                                                             |
| ------------------------------- | -------------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `egress`                        | `"strict"`, `"permissive"` | `"strict"`                  | Reject destinations without a rule, or tunnel them without credentials.                                                                                                                                                                                 |
| `audit`                         | boolean                    | `true`                      | Log proxied and refused requests. Headers, bodies, and values are never logged.                                                                                                                                                                         |
| `allow_domains`                 | array of strings           | none                        | Domains tunneled without credentials, even with strict egress. Same patterns as `rules[].domain`.                                                                                                                                                       |
| `max_body_bytes`                | integer                    | none                        | Largest request body the proxy accepts, in bytes. Unlimited by default: bodies are passed on as they arrive, not held in memory. Must be above 0.                                                                                                       |
| `allow_private`                 | array of IPs or CIDRs      | none                        | Non-public networks the proxy may connect to, each optionally with a port (`"127.0.0.1:4790"`). Refused otherwise.                                                                                                                                      |
| `sandbox`                       | boolean                    | `false`                     | Run `fnox proxy run` commands in an OS sandbox whose only network route is the proxy. See [sandbox](/guide/proxy#sandbox).                                                                                                                              |
| `sandbox_backend`               | `"bwrap"`, `"landlock"`    | `"bwrap"`                   | Linux sandbox to use. `landlock` works without user namespaces but keeps the working directory read-only. See [without user namespaces](/guide/proxy#without-user-namespaces).                                                                          |
| `sandbox_allow_write`           | array of paths             | none                        | Extra paths the sandboxed command may write, besides the working directory (except under `landlock`) and temporary files. List `.git` to let the command commit, except under `landlock`.                                                               |
| `sandbox_deny_read`             | array of paths             | none                        | Extra paths the sandboxed command may not read.                                                                                                                                                                                                         |
| `sandbox_allow_read`            | array of paths             | none                        | Paths the sandbox hides by default that the command may read, such as `fnox.toml`.                                                                                                                                                                      |
| `sandbox_allow_devices`         | array of paths             | none                        | Devices in `/dev` that the sandboxed command may use, such as `/dev/dri/renderD128` for the GPU. See [devices](/guide/proxy#devices-such-as-the-gpu).                                                                                                   |
| `sandbox_readable`              | array of paths             | unset (everything readable) | When set, the sandboxed command can read only these paths, system directories, the working directory, writable paths, and temporary files. `[]` leaves only those. See [reading only listed paths](/guide/proxy#reading-only-listed-paths).             |
| `sandbox_allow_loopback`        | boolean                    | `false`                     | Let the sandboxed command listen on a port and connect to it. `bwrap` always allows this. See [local ports](/guide/proxy#local-ports) for what it opens on macOS.                                                                                       |
| `sandbox_allow_loopback_ports`  | array of ports             | none                        | Ports of services on this machine's `127.0.0.1` that the sandboxed command may connect to. On macOS, on any of this machine's addresses.                                                                                                                |
| `projects."<dir>"`              | table                      | none                        | Extra `sandbox_*` paths, devices and ports for one project. Only in config files in `~/.config/fnox`. See [exceptions for one project](/guide/proxy#exceptions-for-one-project).                                                                        |
| `rules[].secret`                | string                     | none                        | Secret to inject, from the active profile. Set exactly one of `secret` and `lease`.                                                                                                                                                                     |
| `rules[].lease`                 | string                     | none                        | Lease from `[leases]` whose credential the proxy mints, renews, and revokes. See [leases](/guide/proxy#short-lived-credentials-from-a-lease).                                                                                                           |
| `rules[].credential`            | string                     | the only one                | Variable of the lease to inject, for a lease that produces several. Lease rules only.                                                                                                                                                                   |
| `rules[].domain`                | string                     | required                    | TLS server name the secret may be sent to. A leading `*.` matches one subdomain label.                                                                                                                                                                  |
| `rules[].env`                   | string                     | the secret or credential    | Variable that holds the placeholder in the command's environment. `fnox proxy serve` ignores it.                                                                                                                                                        |
| `rules[].header`                | string                     | `"authorization"`           | Header, case-insensitive, in which the placeholder is replaced. Not allowed with `query` or `json_pointer`.                                                                                                                                             |
| `rules[].query`                 | string                     | none                        | Query parameter in which the placeholder is replaced, instead of a header. Not allowed with `header` or `json_pointer`.                                                                                                                                 |
| `rules[].json_pointer`          | string                     | none                        | JSON Pointer to the string in a JSON body in which the placeholder is replaced, instead of a header. Needs `methods` and `paths`, whose requests are refused unless they fit. See [secrets in a JSON body](/guide/proxy#secrets-in-a-json-body).        |
| `rules[].json_require`          | table                      | none                        | Exact values that other fields of the body must have, by JSON Pointer: strings, integers, `true`, or `false`. Needs `json_pointer`.                                                                                                                     |
| `rules[].methods`               | array of strings           | every method                | Allowed HTTP methods.                                                                                                                                                                                                                                   |
| `rules[].paths`                 | array of globs             | every path                  | Allowed URL paths. Setting it also refuses encoded slashes, unless `allow_encoded_slashes` is set.                                                                                                                                                      |
| `rules[].allow_encoded_slashes` | boolean                    | `false`                     | With `paths`, accept a path containing `%2F` if the globs allow it both as written and decoded. See [encoded slashes](/guide/proxy#encoded-slashes-in-paths).                                                                                           |
| `rules[].graphql`               | table                      | every operation             | GraphQL operations to allow at the endpoint in `paths`, which is then required: `queries` and `mutations` list top-level fields, and `"*"` allows all. An empty or missing list allows none. See [GraphQL operations](/guide/proxy#graphql-operations). |
| `rules[].machines`              | array of strings           | none                        | Machines that [`fnox proxy serve`](/cli/proxy/serve) applies the rule to, by the names given to `fnox proxy accept`. Required there; other commands ignore it.                                                                                          |
| `rules[].placeholder`           | string                     | generated                   | Placeholder value given to the command. `fnox proxy serve` requires it.                                                                                                                                                                                 |

[`fnox proxy ssh`](/guide/remote-proxy) uses the same table. It applies the `sandbox_*` settings on the other machine and always sandboxes the command unless you pass `--no-sandbox`, so it ignores `sandbox`.

A later config file that sets `[proxy]` replaces the whole table, so it must restate every rule it allows. See [credential proxy](/guide/proxy).

## See also

- [Config files](/guide/config-files): how global, project, profile, and local files work together.
- [Environment variables](/reference/environment): variables that override these settings.
- [Provider catalog](/providers/overview): fields and reference formats for each provider type.
