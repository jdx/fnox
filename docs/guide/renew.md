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

## Go through what is due

`fnox list --due` shows the secrets whose warning has started. `fnox renew` walks through them, soonest first. For each one, it:

1. opens the secret's `url` in your browser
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
