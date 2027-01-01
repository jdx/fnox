---
description: "Replace keys before they expire with fnox renew: it opens each page, asks for the new value, sends it everywhere the key is used, and records the new date."
---

# Renew secrets

Keys that expire do less harm when they leak, but someone has to replace them in time, in every place that uses them. `fnox renew` goes through the secrets that are due and does everything except creating the key.

## Set up

Give each secret the page where a new value is created, the day it expires, and the [push targets](/guide/push) that use it:

```toml
expires_warn_days = 31

[targets.api]
type = "github-actions"
repo = "acme/api"

[targets.web]
type = "vercel"

[secrets]
MAIL_API_KEY = { url = "https://mail.example.com/keys", expires = 2027-01-20, push = ["api", "web"] }
```

This secret has no `provider` and no `value`, so fnox never keeps a copy of the key. Such a file holds only names, dates and places.

A secret that does have a `provider` works too: fnox stores the new value there first, then pushes it. It refuses to store a value in plain text.

## Token creation forms

Use `renew` to have fnox build a token creation link from settings in `fnox.toml`. This describes the service that issues the token; `provider` still describes where fnox stores its value. These settings contain names and permissions, never credentials.

### GitHub

For a [fine-grained personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#pre-filling-fine-grained-personal-access-token-details-using-url-parameters):

```toml
[secrets.GITHUB_TOKEN]
provider = "keychain"
value = "GITHUB_TOKEN"
renew = { type = "github", name = "Example reader", target_name = "example-org", expires_in = 30, permissions = { contents = "read" } }
```

`fnox renew GITHUB_TOKEN` opens GitHub's form with the name, resource owner, 30-day lifetime and Contents read permission filled in. Replace `example-org` with a user or organization you can access. Select the repositories in the form, review the permissions and create the token yourself. GitHub's organization policies can restrict its lifetime or require approval.

`name` is required. `description`, `target_name`, `expires_in` and `permissions` are optional. `expires_in` accepts 1–366 days. Permission values are `"read"`, `"write"` or `"admin"`; use the permission names and supported levels in GitHub's documentation.

### Cloudflare account API tokens

Cloudflare's [general account token form](https://developers.cloudflare.com/fundamentals/api/how-to/account-owned-token-template/) supports prefilled names and permissions:

```toml
[secrets.CLOUDFLARE_API_TOKEN]
provider = "keychain"
value = "CLOUDFLARE_API_TOKEN"
renew = { type = "cloudflare", name = "Example DNS editor", permissions = [{ key = "dns", type = "edit" }] }
```

`name` and a nonempty `permissions` list are required. Each permission has a Cloudflare short `key` or permission group ID and a `type`: `"read"`, `"edit"`, `"revoke"`, `"run"` or `"purge"`. A permission group ID selects that exact group; Cloudflare ignores its `type`. Optionally set `account_id` to a 32-character hexadecimal account ID; otherwise the dashboard lets you choose the account. Select resource restrictions and TTL in the dashboard. This form is separate from R2's S3 credential form.

### Cloudflare R2 account tokens

Cloudflare does not document URL parameters to prefill the R2 form's name, Object Read & Write permission, bucket or TTL. Fnox opens the account-token creation form and prints those settings as manual instructions:

```toml
[secrets.R2_SECRET_ACCESS_KEY]
provider = "keychain"
value = "R2_SECRET_ACCESS_KEY"
renew = { type = "cloudflare-r2", name = "Example storage", bucket = "example-assets", permission = "object-read-write", ttl_days = 90 }
```

`name`, `bucket` and `permission` are required. `permission` accepts `"object-read-write"` or `"object-read-only"`. `ttl_days` is an optional positive number of days to enter manually. `account_id` is optional, as above. Follow Cloudflare's [R2 token instructions](https://developers.cloudflare.com/r2/api/tokens/) and copy the appropriate Access Key ID or Secret Access Key into fnox. For a token's two halves, give both secrets the same `renew` settings; fnox opens their shared page once per run. Each secret still has its own value, expiry date and push targets.

### Other services and custom links

A plain `url` can already contain a service's supported query parameters. Fnox passes them to the browser without needing a built-in service type. If both `url` and `renew` are set, `renew` supplies the creation link and fnox uses `url` in reminders to revoke the old token. Without `url`, those reminders point to the service's token management page. Keep credentials out of URLs, which can appear in browser history and terminal output.

Token creation settings only prepare the browser workflow. They do not create tokens or set fnox's `expires` date; enter the actual expiration shown by the service when fnox asks.

Preview the generated links and manual instructions with `fnox renew KEY --dry-run`. This opens no pages and changes no values or dates.

## Go through what is due

`fnox list --due` shows the secrets whose warning has started. `fnox renew` walks through them, soonest first. For each one, it:

1. opens the secret's `url` or generated `renew` page in your browser; secrets with the same URL and token settings share one opening, while different token settings open separately
2. asks for the new value with hidden input; leave it empty to skip this secret
3. asks when the new value expires, and suggests one year from today; clear the date if the value never expires
4. writes the value to every push target
5. records the new `expires` date in the file that defines the secret, or removes the old date if there is none
6. asks whether the old value is revoked

If a target refuses the value, fnox offers to try the failed ones again, so you can fix the cause, such as an expired login, without creating another key. If you give up, the date stays as it was and the secret stays due. A value that fnox stores itself is already safe, so fnox doesn't ask, and `fnox push KEY` finishes the job.

Name secrets to renew them before they are due, and preview with `--dry-run`:

```sh
fnox renew MAIL_API_KEY
fnox renew --dry-run
```

## Revoke the old value

Most services keep the old key working until you revoke it. Check that the new one works first. If you answer "No" to the last question, fnox writes `revoke_old = true` to the secret. `fnox check` and `fnox list` then remind you, and the next `fnox renew` asks again. You can also confirm it directly:

```sh
fnox renew MAIL_API_KEY --revoked
```

## Values with several lines

The prompt takes one line. If you paste more, fnox uses none of it and asks again. Pipe in longer values, such as private keys, for one named secret at a time. `--expires` is required then:

```sh
gpg --armor --export-secret-keys KEYID | fnox renew RELEASE_GPG_KEY --expires 2028-01-02
```

fnox removes whitespace around the value and keeps the lines in between.

## Keys that you renew by hand

Some keys aren't replaced. A GPG key, for example, usually gets a later expiry date and stays the same key. Leave out `push`, point `url` at your instructions, and start the warning early enough for others to fetch the updated public key:

```toml
[secrets]
RELEASE_GPG_KEY = { url = "https://example.com/extend-gpg-key", expires = 2028-01-02, expires_warn_days = 365 }
```

`fnox renew` then opens the page, waits until you say that it's done, and asks only for the new date.

## What it does not renew

`fnox renew` leaves these to you and says so:

- secrets with [`read_only`](/reference/configuration#read-only), which are managed elsewhere
- secrets that use `json_path` or `line`, because they are one part of a larger item; change them with `fnox edit`
- secrets whose only value is a plain `default`; change it in the config
- secrets that fnox stores for another profile than the active one, or whose provider the current directory overrides; renew them with the profile and in the directory that define them
- secrets cached by `fnox sync`; store the new value with `fnox set`, then sync again
