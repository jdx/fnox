---
description: "Read 1Password items and Environments with fnox through the op CLI, using desktop sign-in locally and a service account in CI."
---

# 1Password

Read vault items and 1Password Environments through the 1Password CLI (`op`). `fnox.toml` stores references; values stay in 1Password. The provider is read-only: create and edit items in 1Password, not with `fnox set`.

|                     |                                                                 |
| ------------------- | --------------------------------------------------------------- |
| Config type         | `1password`                                                     |
| Storage             | Remote service (1Password vault)                                |
| Writes (`fnox set`) | No (read-only)                                                  |
| Requires            | [`op` CLI](https://developer.1password.com/docs/cli/) on `PATH` |

## Quick start

Sign in with `op` (the desktop-app integration works), then reference an existing item:

```toml
[providers.op]
type = "1password"
vault = "Engineering"

[secrets]
DATABASE_URL = { provider = "op", value = "Database/url" }
```

```sh
fnox provider test op
fnox exec -- npm start
```

`op` is the provider instance name; any name works. For a team setup with offline reads, follow [use an existing vault](/guide/existing-vault).

## Authentication

fnox runs `op` and uses whatever session `op` has. It adds `--account` when `account` is set.

### Local development

Use any [`op` sign-in method](https://developer.1password.com/docs/cli/get-started/), including the desktop-app integration. Check access with `op vault list`. When `op` reports that you are not signed in, fnox offers to run `op signin` in a terminal.

### CI

Create a [service account](https://developer.1password.com/docs/service-accounts/) with access to the vaults the job reads. fnox passes the first token it finds to `op` as `OP_SERVICE_ACCOUNT_TOKEN`:

1. The provider's `token` field
2. `FNOX_OP_SERVICE_ACCOUNT_TOKEN`
3. `OP_SERVICE_ACCOUNT_TOKEN`

```yaml
- run: fnox --non-interactive exec --if-missing error -- npm test
  env:
    OP_SERVICE_ACCOUNT_TOKEN: ${{ secrets.OP_SERVICE_ACCOUNT_TOKEN }}
```

To keep a token on a workstation, store it with another provider and point `token` at it:

```toml
[providers.op]
type = "1password"
vault = "Engineering"
token = { secret = "OP_SERVICE_ACCOUNT_TOKEN" }

[secrets]
OP_SERVICE_ACCOUNT_TOKEN = { provider = "age", value = "YWdl...", env = false } # ciphertext, abbreviated
```

## Configuration

| Field     | Required | Default        | Description                                                                                      |
| --------- | -------- | -------------- | ------------------------------------------------------------------------------------------------ |
| `vault`   | No       | none           | Vault for `item` and `item/field` references. Those forms fail without it.                       |
| `account` | No       | `op`'s default | Account passed to `op --account`, for example `my.1password.com`.                                |
| `token`   | No       | env vars       | Service account token. Overrides `FNOX_OP_SERVICE_ACCOUNT_TOKEN` and `OP_SERVICE_ACCOUNT_TOKEN`. |

Each field accepts `{ secret = "NAME" }` to read its value from another secret. Fields shared by all providers, such as `auth_command` and `daemon_cache`, are in the [configuration reference](/reference/configuration).

## Discover items by tag

Narrow discovery to items tagged for a project before selecting a secret reference:

```sh
fnox provider discover op --tags project/example
fnox provider discover op --tags project/example --json
```

Discovery runs `op item list` with the configured 1Password account. If you configure a vault, results are limited to that vault; otherwise, fnox lists items in every vault accessible to the account. Output includes item IDs, titles, tags, and vault metadata, but no secret fields. Discovery does not change `fnox.toml`. Provider credential references are resolved directly, bypassing the daemon cache. Archived items are excluded. JSON output is an array; no matches return `[]`.

Pass comma-separated tags or repeat `--tags`. Matching follows the [1Password CLI's tag rules](https://www.1password.dev/cli/reference/management-commands/item#item-list), including nested tags: `project/example` also finds `project/example/development`. Omitting `--tags` lists every non-archived item within the configured vault, or across all accessible vaults when none is configured.

Once you choose an item, use its vault and item IDs in an `op://<vault-id>/<item-id>/<field>` reference. Choose the field explicitly; discovery does not assume that every item has a password field. Reading that reference is a separate operation through the normal provider and optional daemon cache.

## Reference formats

| `value`                              | What fnox reads                                                      |
| ------------------------------------ | -------------------------------------------------------------------- |
| `Database`                           | `op://<vault>/Database/password`                                     |
| `Database/username`                  | `op://<vault>/Database/username`                                     |
| `op://Engineering/Database/password` | That secret reference as written; `vault` is ignored                 |
| `environment://<id>/DATABASE_URL`    | One variable from a [1Password Environment](#1password-environments) |

Copy full `op://` references from 1Password when a project reads from several vaults. Field names are the labels shown on the item.

To add a reference without editing TOML, pass it as the value. For a read-only provider, `fnox set` records the value as the reference:

```sh
fnox set DB_USER "Database/username" --provider op
```

When several secrets use the same provider, fnox resolves them with one `op inject` call, and falls back to one `op read` per secret if that call fails.

## 1Password Environments {#1password-environments}

[1Password Environments](https://developer.1password.com/docs/environments/) are named sets of environment variables. Reference one variable with `environment://<environment-id>/<VARIABLE>`:

```toml
[providers.op]
type = "1password"

[secrets]
DATABASE_URL = { provider = "op", value = "environment://blgexucrwfr2dtsxe2q4uu7dp4/DATABASE_URL" }
STRIPE_KEY = { provider = "op", value = "environment://blgexucrwfr2dtsxe2q4uu7dp4/STRIPE_KEY" }
```

- fnox runs `op environment secret list <id> --reveal --format=dotenv` once per Environment and serves every variable that references it from that read.
- Environment references ignore `vault` and can sit next to vault item references in the same provider.
- A variable missing from the Environment is an error, not an empty value.
- This needs 1Password CLI 2.42.0 or later. fnox falls back to `op environment read` for the old betas (2.33.0-beta.02 and later) that predate `op environment secret list`. Authenticate as usual: the desktop app, or a service account that can access the Environment.

## Troubleshooting

### Authentication required

`op` is not signed in to the selected account, or the service account token is not in fnox's environment. Check the session `op` sees:

```sh
op whoami
```

### A read hangs until the 1Password app approves it

With the desktop-app integration, `op` waits for you to approve access in the app, and fnox waits with it. `--non-interactive` doesn't stop that prompt. Where nobody will see it, such as a shell startup hook, set a deadline with `--timeout 5s` or `FNOX_TIMEOUT=5s`; see [fnox hangs while reading a secret](/guide/troubleshooting#fnox-hangs-while-reading-a-secret).

### Unknown secret vault

A short reference (`Item` or `Item/field`) needs `vault` in the provider config. Set it, or use a full `op://vault/item/field` reference.

### Item or vault not found

Check the vault, item and field names, and that the signed-in identity can access the vault. Item listings show names and metadata, so review output before sharing it.

```sh
op item list --vault Engineering
fnox provider test op
```

### `unknown command` for an `environment://` reference

Your `op` build does not include `op environment secret list` or `op environment read`. Update the 1Password CLI to 2.42.0 or later (`op --version` shows the installed version).

## See also

- [Use an existing vault](/guide/existing-vault): reference 1Password items and keep a personal offline cache.
- [CI/CD](/guide/ci): supply the service account token in a pipeline.
- [Provider catalog](/providers/overview): compare 1Password with other providers.
