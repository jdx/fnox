---
description: "Let every session on a build machine use Git and gh while the GitHub token stays on another machine: set up fnox proxy serve, fnox proxy relay, SSH, and the services that keep them running."
---

# Shared credential proxy

Run one [credential proxy](/guide/proxy) all the time, and let every program on another machine use it. The credentials stay on the machine that runs the proxy. The other machine has only placeholders, so there is no token on it to steal.

This guide sets it up for Git and `gh` with GitHub, between two machines:

- **`proxyhost`** has the credentials and runs `fnox proxy serve`.
- **`buildbox`** has none and runs `fnox proxy relay`. Its Git and `gh` settings send GitHub traffic to the relay.

```text
git ──┐            ssh, with a key that
gh  ──┴─> relay ══ can only do this ══> fnox proxy serve ──> GitHub
          buildbox: placeholders         proxyhost: rules, token, log
```

To run a single command on another machine instead, use [`fnox proxy ssh`](/guide/remote-proxy). It needs no setup there and sandboxes the command. The shared proxy sandboxes nothing: read [what it does not protect against](#what-it-does-not-protect-against) first.

::: warning Experimental
Use the same fnox version on both machines. A different one may not connect.
:::

## Requirements

- Linux or macOS on both machines, with fnox installed on both.
- [age](https://age-encryption.org) on `proxyhost`, for its `age-keygen` command.
- An SSH server on `proxyhost` that `buildbox` can reach. fnox itself opens no network port.
- Git 2.47 or later on `buildbox`, built with libcurl 7.84 or later. Older versions can't use a Unix socket as a proxy.

## Set up proxyhost

### 1. Write the rules

The token is encrypted with [age](/providers/age) here, because `serve` can then read it before anyone signs in. Create a key for it, and note the public key that this prints:

```sh
mkdir -p ~/.config/fnox
age-keygen -o ~/.config/fnox/shared-proxy.txt
```

Put a `fnox.toml` in a directory of its own, such as `~/fnox-proxy`, with that public key as the recipient:

```toml
root = true

[audit]
enabled = true

[providers.shared-proxy]
type = "age"
key_file = "~/.config/fnox/shared-proxy.txt"
recipients = ["age1..."]

[secrets]
GITHUB_TOKEN = { provider = "shared-proxy", env = false }

# Clone and fetch any repository the token can read
[[proxy.rules]]
secret = "GITHUB_TOKEN"
placeholder = "placeholder-for-buildbox"
machines = ["buildbox"]
domain = "github.com"
methods = ["GET", "POST"]
paths = ["/*/*/info/refs", "/*/*/git-upload-pack"]

# Push to one repository. List it with and without `.git`: remotes use both.
[[proxy.rules]]
secret = "GITHUB_TOKEN"
placeholder = "placeholder-for-buildbox"
machines = ["buildbox"]
domain = "github.com"
methods = ["POST"]
paths = ["/example/app/git-receive-pack", "/example/app.git/git-receive-pack"]

# Read anything through the API
[[proxy.rules]]
secret = "GITHUB_TOKEN"
placeholder = "placeholder-for-buildbox"
machines = ["buildbox"]
domain = "api.github.com"
methods = ["GET"]

# Change one repository through the API, and use GraphQL
[[proxy.rules]]
secret = "GITHUB_TOKEN"
placeholder = "placeholder-for-buildbox"
machines = ["buildbox"]
domain = "api.github.com"
methods = ["POST", "PATCH", "PUT", "DELETE"]
paths = ["/graphql", "/repos/example/app/**"]
allow_encoded_slashes = true
```

- **`machines`** names the machines a rule is for. You choose the names. A machine can't claim another's: its SSH key decides which one it is.
- **`placeholder`** is a constant that you put in the settings on `buildbox`. It is not secret.
- **`allow_encoded_slashes`** lets `gh pr merge --delete-branch` and `gh pr close --delete-branch` delete the branch. `gh` writes a slash in that request as `%2F`, which a rule with `paths` refuses otherwise. An encoded slash can't take the request to another repository: see [encoded slashes](/guide/proxy#encoded-slashes-in-paths).

::: danger The rules can't limit GraphQL to a repository
`gh pr create` and many other `gh` commands use `/graphql`. With the rules above, a request there can change anything the token can, including merging a pull request, whatever the other rules say. Use a token that is limited to the repositories you mean, or [one token per repository](#one-token-per-repository), and protect their branches on GitHub. Leave `/graphql` out if you only need Git.

To allow only some operations, such as creating a pull request but not merging it, give `/graphql` a rule of its own with [`graphql`](/guide/proxy#graphql-operations). Then limit the REST paths too: `/repos/example/app/**` above also allows `PUT /repos/example/app/pulls/1/merge`.
:::

Then store the token. In the same directory, run this and paste the token when it asks:

```sh
fnox set -P default GITHUB_TOKEN
```

This adds the encrypted token to `fnox.toml`, in the default profile, which the services below use. `serve` reads it once, when it starts, so restart `serve` after you change a secret or a rule.

Another [provider](/providers/overview) works too if it can return the token without asking you, whenever `serve` starts. `keychain` can on a Mac while you are signed in. On Linux it needs a Secret Service, which usually stays locked until you sign in, so `serve` can't start with it after a reboot.

### 2. Create an account for the connections

Give the other machines' keys an account of their own, without admin rights. In your own account, one mistake in `authorized_keys` would give a machine a full login. On Linux:

```sh
sudo useradd --system --create-home --shell /bin/sh fnox-proxy
```

It needs a real shell, because the SSH server uses it to run the key's command. On macOS, add a standard user in System Settings, and allow it under Sharing, Remote Login.

Then create a directory for the socket that this account can reach, owned by you:

```sh
sudo install -d -m 755 -o "$(id -un)" /usr/local/var/fnox-proxy
```

### 3. Limit the account

Keep its keys in a file that only root can change. Create `/etc/ssh/sshd_config.d/fnox-proxy.conf`:

```text
Match User fnox-proxy
    AuthorizedKeysFile /etc/ssh/fnox-proxy_keys
    AuthenticationMethods publickey
    DisableForwarding yes
    PermitTTY no
```

On `buildbox`, create a key without a passphrase, since nobody is there to type it:

```sh
ssh-keygen -t ed25519 -N "" -f ~/.ssh/fnox-proxy
```

Add its public half to `/etc/ssh/fnox-proxy_keys` on `proxyhost`, on one line that starts with the only command it may run:

```text
restrict,command="/usr/local/bin/fnox proxy accept --socket /usr/local/var/fnox-proxy/serve.sock buildbox" ssh-ed25519 AAAA... buildbox
```

The name at the end of the command is the one in `machines`. Use the full path of fnox, in a place that the new account can read. For another machine, add another line with its own key and name.

Make the file readable by the account and check the server's configuration:

```sh
sudo chmod 644 /etc/ssh/fnox-proxy_keys
sudo sshd -t
```

Then reload the SSH server. On Linux that is `sudo systemctl reload ssh` or `sudo systemctl reload sshd`. macOS reads the file at the next connection.

### 4. Keep serve running

On macOS, save this as `~/Library/LaunchAgents/fnox-proxy-serve.plist`, with your own paths:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>fnox-proxy-serve</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/fnox</string>
    <string>proxy</string>
    <string>serve</string>
    <string>-P</string>
    <string>default</string>
    <string>--allow-user</string>
    <string>fnox-proxy</string>
    <string>--socket</string>
    <string>/usr/local/var/fnox-proxy/serve.sock</string>
  </array>
  <key>WorkingDirectory</key>
  <string>/Users/me/fnox-proxy</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardErrorPath</key>
  <string>/Users/me/fnox-proxy/serve.log</string>
</dict>
</plist>
```

```sh
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/fnox-proxy-serve.plist
```

It runs while you are signed in. Set the Mac not to sleep, or `buildbox` loses the proxy when it does.

On Linux, save this as `~/.config/systemd/user/fnox-proxy-serve.service`:

```ini
[Unit]
Description=fnox credential proxy

[Service]
WorkingDirectory=%h/fnox-proxy
ExecStart=/usr/local/bin/fnox proxy serve -P default --allow-user fnox-proxy --socket /usr/local/var/fnox-proxy/serve.sock
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

```sh
systemctl --user enable --now fnox-proxy-serve
loginctl enable-linger
```

Lingering starts your services when the machine boots, before you sign in.

## Set up buildbox

### 1. Connect to proxyhost

Add the connection to `~/.ssh/config`:

```text
Host proxyhost
    HostName proxyhost.example.com
    User fnox-proxy
    IdentityFile ~/.ssh/fnox-proxy
    IdentitiesOnly yes
```

The relay only connects to a host whose key it already knows, because an impostor would see your requests. Print the key's fingerprint on `proxyhost`:

```sh
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Then connect once from `buildbox`, and answer `yes` only if it shows the same fingerprint:

```sh
ssh -o HostKeyAlgorithms=ssh-ed25519 proxyhost </dev/null >/dev/null
```

After that it should end without an error.

### 2. Keep the relay running

On Linux, save this as `~/.config/systemd/user/fnox-proxy-relay.service`:

```ini
[Unit]
Description=fnox credential proxy relay

[Service]
RuntimeDirectory=fnox
RuntimeDirectoryPreserve=yes
ExecStart=/usr/local/bin/fnox proxy relay --domain github.com --domain api.github.com --allow-redirects --socket %t/fnox/relay.sock proxyhost
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
```

```sh
systemctl --user enable --now fnox-proxy-relay
loginctl enable-linger
journalctl --user -u fnox-proxy-relay
```

The log should say ``connected to `fnox proxy serve` ``. If not, it says why, and the relay keeps trying.

The socket is `/run/user/1000/fnox/relay.sock`, if your user ID is 1000 (`id -u` prints it). The certificate for Git is beside it, in `relay.sock.pem`. On a Mac, run the same command from a launchd agent like the one above, and put the socket in a directory of yours.

`--allow-redirects` lets `gh` download Actions logs, artifacts and release files. See [downloads](#downloads) for what it does.

To tell sessions apart in the log, add `--label` with an environment variable that differs between them, such as `--label CLAUDE_CODE_SESSION_ID`. This works on Linux only. Don't name a variable that holds a secret.

### 3. Set up Git

Add this to `~/.gitconfig`:

```ini
[http "https://github.com"]
    proxy = socks5h://localhost/run/user/1000/fnox/relay.sock
    sslCAInfo = /run/user/1000/fnox/relay.sock.pem
[credential "https://github.com"]
    helper =
    helper = "!f() { test \"$1\" = get && echo username=x-access-token && echo password=placeholder-for-buildbox; }; f"
[url "https://github.com/"]
    insteadOf = git@github.com:
    insteadOf = ssh://git@github.com/
```

- **`http`** sends only `https://github.com` to the relay. Other hosts are reached as before.
- **`sslCAInfo`** is needed because the relay answers in GitHub's place. The certificate is made at each start and is only good for the relay's domains.
- **`credential`** drops every other helper, then returns the placeholder.
- **`url`** sends remotes that use SSH the same way.

### 4. Set up gh

Tell `gh` to use the socket, in `~/.config/gh/config.yml`:

```yaml
version: "1"
http_unix_socket: /run/user/1000/fnox/relay.sock
```

This applies to every host that `gh` uses. The relay refuses those it has no `--domain` for, except for [downloads](#downloads). If you also use GitHub Enterprise Server, keep these two files in a directory of their own, and set `GH_CONFIG_DIR` to it when you work with `github.com`.

And give it the placeholder, in `~/.config/gh/hosts.yml`, with your GitHub login:

```yaml
github.com:
  git_protocol: https
  user: your-login
  oauth_token: placeholder-for-buildbox
  users:
    your-login:
      oauth_token: placeholder-for-buildbox
```

Don't use `gh auth login`, now or later: it would store a real token.

### 5. Try it

Use a private repository here. Git asks for a public one without logging in, so that doesn't test the token.

```sh
git ls-remote https://github.com/example/app
gh api user --jq .login
```

Then run `fnox audit --command proxy` in the directory with the rules on `proxyhost`. It lists the requests with `machine=buildbox`, and `injected=GITHUB_TOKEN` for those that needed the token.

Downloads need `--allow-redirects`:

```sh
gh run view --repo example/app --log-failed 1234567890
gh run download --repo example/app 1234567890
gh release download --repo example/app v1.0.0
```

These don't show in that log. The relay's own log on `buildbox` has them, as `sending GET … directly, without a credential`.

### 6. Remove the old credentials

`buildbox` is only safe to lose once nothing on it can sign in to GitHub another way. Remove SSH keys that GitHub accepts, logins saved by Git, and tokens in environment variables and files, then revoke them on GitHub.

`gh` uses `GH_TOKEN` or `GITHUB_TOKEN` before `hosts.yml`. The proxy refuses a request that carries another credential where a rule puts one, so a leftover token fails with HTTP 403.

Other programs that take a token from `gh` get the placeholder, and GitHub answers them with a 401. For [mise](https://mise.jdx.dev), run `mise settings github.gh_cli_tokens=false`; it then uses GitHub without a login, at a lower rate limit.

## One token per repository

With a fixed token, the rules can't limit `/graphql` to a repository. With a [GitHub App](/leases/github-app), fnox can make a token for each repository instead, with its own permissions, and GitHub enforces them for everything the token is used for: Git, REST and GraphQL. Each token lasts an hour, and `serve` makes a new one in time.

The app then acts instead of you: pull requests and comments are by the app, so you can review its pull requests like anyone else's.

### On proxyhost

[Register a GitHub App](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/registering-a-github-app) with the most that any repository needs, and no webhook. [Install it](https://docs.github.com/en/apps/using-github-apps/installing-your-own-github-app) on only the repositories you mean. For Git, pull requests and CI results, choose these repository permissions:

| Permission      | Access | Used for                                             |
| --------------- | ------ | ---------------------------------------------------- |
| `contents`      | write  | Clone, fetch and push; merging a pull request        |
| `pull_requests` | write  | Open, comment on and review pull requests            |
| `issues`        | write  | Issues and their comments                            |
| `actions`       | read   | Workflow runs and their logs                         |
| `checks`        | read   | Check results                                        |
| `statuses`      | read   | Commit statuses                                      |
| `workflows`     | write  | Only to push changes to files in `.github/workflows` |

Then use one lease for each repository, in place of the `[secrets]` and rules above:

```toml
root = true
default_provider = "shared-proxy"

[audit]
enabled = true

[providers.shared-proxy]
type = "age"
key_file = "~/.config/fnox/shared-proxy.txt"
recipients = ["age1..."]

# The app. No rule names this lease, so `serve` makes no token for it.
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"

[leases.github.permissions]
contents = "write"
pull_requests = "write"
issues = "write"
actions = "read"
checks = "read"
statuses = "read"

# A token for each repository
[leases.app]
type = "github-app"
extends = "github"
repositories = ["app"]

[leases.web]
type = "github-app"
extends = "github"
repositories = ["web"]
permissions = { contents = "read" }

# Two rules for each token: Git and the API
[[proxy.rules]]
lease = "app"
placeholder = "placeholder-for-app"
machines = ["buildbox"]
domain = "github.com"

[[proxy.rules]]
lease = "app"
placeholder = "placeholder-for-app"
machines = ["buildbox"]
domain = "api.github.com"
paths = ["/graphql", "/repos/example/app", "/repos/example/app/**"]
allow_encoded_slashes = true

[[proxy.rules]]
lease = "web"
placeholder = "placeholder-for-web"
machines = ["buildbox"]
domain = "github.com"

[[proxy.rules]]
lease = "web"
placeholder = "placeholder-for-web"
machines = ["buildbox"]
domain = "api.github.com"
paths = ["/graphql", "/repos/example/web", "/repos/example/web/**"]
allow_encoded_slashes = true
```

- **[`extends`](/leases/github-app#several-tokens-from-one-app)** takes the app's settings from another lease. `permissions` replaces all of that lease's permissions.
- **`placeholder`** must be different for each lease, and none may contain another: `placeholder-app` and `placeholder-app-web` don't work together.
- **`paths`** keeps the token away from the rest of the API. Without it, a client could, for example, revoke the token itself with `DELETE /installation/token`, and then nothing works until the next one is made.
- **`machines`** works as before. Each machine gets tokens of its own.
- **`graphql`** can also limit what a token does in its repository, such as to create pull requests but not merge them. Move `/graphql` to [a rule of its own](/guide/proxy#graphql-operations) for each lease: a limit on one lease doesn't apply to the others.

Generate a private key in the app's settings, and store it in the same directory:

```sh
fnox set -P default FNOX_GITHUB_APP_PRIVATE_KEY --env false < app.private-key.pem
```

Delete the downloaded file. The key can make a token for every repository the app is installed on, and it never leaves `proxyhost`.

`serve` makes a token when a request first needs it, and a new one 5 minutes before it expires. If that fails, requests use the old one until it expires, and `serve` keeps trying. When it stops, it revokes the tokens that are still valid. `fnox lease list` shows them, and the log names the lease, as in `injected=lease:app`.

### On buildbox

Each repository now needs its own placeholder. In `~/.gitconfig`, replace the `[credential]` section with these. List each repository with and without `.git`:

```ini
[credential "https://github.com"]
    helper =
[credential "https://github.com/example/app"]
    helper = "!f() { test \"$1\" = get && echo username=x-access-token && echo password=placeholder-for-app; }; f"
[credential "https://github.com/example/app.git"]
    helper = "!f() { test \"$1\" = get && echo username=x-access-token && echo password=placeholder-for-app; }; f"
[credential "https://github.com/example/web"]
    helper = "!f() { test \"$1\" = get && echo username=x-access-token && echo password=placeholder-for-web; }; f"
[credential "https://github.com/example/web.git"]
    helper = "!f() { test \"$1\" = get && echo username=x-access-token && echo password=placeholder-for-web; }; f"
```

`gh` has one token for all of `github.com`, so it needs a small wrapper that asks Git for the placeholder of the checkout it runs in. Save this as `gh` in a directory that comes before the real `gh` in `PATH`, with the real one's path in the last line, and make it executable:

```sh
#!/bin/sh
# Use the placeholder that Git has for this checkout's `origin`
if url=$(git remote get-url origin 2>/dev/null); then
    GH_TOKEN=$(printf 'url=%s\n\n' "$url" | GIT_TERMINAL_PROMPT=0 git credential fill 2>/dev/null | sed -n 's/^password=//p')
    export GH_TOKEN
fi
exec /usr/bin/gh "$@"
```

Keep `http_unix_socket` in `config.yml`, and delete `hosts.yml`: `gh` then has no login outside these checkouts. The wrapper goes by the checkout, so `gh --repo` for another repository uses the wrong placeholder, and GitHub or a rule refuses it.

Try both:

```sh
git ls-remote https://github.com/example/app
cd app && gh pr list
```

### What an app can't do

An installation token belongs to the app, not to a user:

- **No user endpoints.** `gh api user` fails, and so do notifications, gists and stars. GitHub lists [what installation tokens can use](https://docs.github.com/en/rest/authentication/endpoints-available-for-github-app-installation-access-tokens).
- **Only where it is installed.** One token can't work across repositories, such as to open a pull request from a fork in another account.
- **Public repositories stay public.** Don't count on the token's limits to hide them.
- **One rate limit.** All tokens of an installation share its [limit](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api), which starts at 5,000 requests an hour.
- **Commits keep their author.** That comes from `user.name` and `user.email` on `buildbox`. Only the push is by the app.

The app can still merge a pull request in a repository where it has `contents = "write"`, so protect the branches on GitHub.

## Downloads

GitHub doesn't send Actions logs, artifacts and release files from `api.github.com`. It answers with a redirect to an address on another host, such as `productionresultssa2.blob.core.windows.net`. The host varies. The address is signed and expires soon, so it needs no token.

`gh` sends that second request to the relay too, which refuses it by default. With `--allow-redirects`, the relay makes the request itself, from `buildbox`:

- **Only the exact address.** It must be one that an answer from `proxyhost` redirected to in the last 5 minutes. Anyone can create a host under `blob.core.windows.net`, so the relay doesn't accept hosts by name, and there is no list of hosts to keep.
- **No credential.** The relay has none, and passes on only the headers `Accept`, `Accept-Encoding`, `If-Range`, `Range` and `User-Agent`. The placeholder stays on `buildbox`.
- **Only downloads.** It accepts `GET` and `HEAD`, over HTTPS on port 443.
- **Only public addresses.** It doesn't connect to a private or local IP address, even if the host's name leads to one.

`buildbox` needs a direct connection to the internet for this: the relay ignores `HTTPS_PROXY`. It works for programs that send plain HTTP to the socket, such as `gh`, but not for those that use it as a SOCKS5 proxy, such as Git.

A program that can reach only the relay's socket, such as one in a sandbox, can then also reach these addresses. Leave the option out if it must not.

## When something fails

| What you see on buildbox                                                             | What it means                                                                                                                                                                                    |
| ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `fnox: the credential proxy is down (no link for 2m). github.com was not contacted.` | The relay has no connection to `proxyhost`. Its log says why. It reconnects by itself, and nothing on `buildbox` needs a restart.                                                                |
| Git or `gh` can't connect to the socket                                              | The relay isn't running.                                                                                                                                                                         |
| `does not match an allowed route`                                                    | No rule on `proxyhost` allows the request.                                                                                                                                                       |
| `request path contains an ambiguous encoding`                                        | The path has an encoded character, such as `%2F`, that the rules don't allow. See [encoded slashes](/guide/proxy#encoded-slashes-in-paths).                                                      |
| `is not a placeholder`                                                               | The request carried another credential, such as one from `GH_TOKEN`.                                                                                                                             |
| `this relay is not for '…'`                                                          | The relay has no `--domain` for it. `gh` sends requests for every host to the relay, including a GitHub Enterprise one. If it was a download, the relay needs [`--allow-redirects`](#downloads). |
| `no recent answer redirected to this address`                                        | The relay allows downloads, but GitHub didn't send the program to exactly this address in the last 5 minutes.                                                                                    |
| `the direct connection failed`                                                       | `buildbox` can't reach the download's host itself.                                                                                                                                               |
| `Bad credentials` or `Invalid username or token`                                     | The request reached GitHub, which refused the token on `proxyhost`.                                                                                                                              |
| A certificate error from Git                                                         | `sslCAInfo` doesn't point to the relay's current certificate.                                                                                                                                    |

A request that arrives just after the connection is lost waits up to 5 seconds for it to return. A request that was in progress fails, and fnox doesn't repeat it, because GitHub may already have acted on it.

While the proxy is down, `gh auth status` says that the token is invalid. It isn't, so don't sign in again.

## Remove a machine

Do all of these on `proxyhost`, in this order. Deleting the key alone is not enough, because an SSH connection that is already open can still be used.

1. Remove the machine's name from `machines` in every rule, and delete the rules that name no other machine.
2. Delete its line from `/etc/ssh/fnox-proxy_keys`.
3. Restart `serve`. If no rules are left, it can't start, so stop it instead.
4. End the SSH connections that are open:

   ```sh
   sudo pkill -u fnox-proxy
   ```

   This ends the connections of every machine. The relays on the others connect again by themselves.

## What it does not protect against

**Anyone who can use the relay's socket can make any request the rules allow.** That is every program running as your user on `buildbox`, and root. They can't learn the token, but they can use it for as long as they are there. The limits are the rules, the token's own permissions, and branch protection on GitHub.

- **Labels can be faked.** The log on `proxyhost` shows them as `claimed`. The machine's name and address are not claims: they come from the SSH server.
- **The SSH key is a file.** Someone who copies it can connect as `buildbox` until you [remove the machine](#remove-a-machine). A key in a TPM or Secure Enclave can't be copied, and works too if `ssh` can use it without asking.
- **`proxyhost` sees everything** that goes through it, including your code, and all of it uses that machine's network connection. [Downloads](#downloads) that the relay makes itself are the exception.

### What isn't covered

- **Git LFS**, and other programs that don't read these Git and `gh` settings, such as `curl`.
- **Uploading release files.** `gh release upload` uses `uploads.github.com`, which needs its own rule and `--domain`.
- **Source archives.** `gh release download --archive` changes the address that GitHub redirects it to, so the relay refuses it. Use Git instead.
- **Commit signing**, which needs the key itself.
- **Windows.**

## See also

- [Credential proxy](/guide/proxy): how rules work, and [Git over HTTPS](/guide/proxy#git-over-https).
- [Credential proxy over SSH](/guide/remote-proxy): run one sandboxed command on another machine.
- [Audit log](/guide/audit)
- Reference: [`fnox proxy serve`](/cli/proxy/serve), [`fnox proxy accept`](/cli/proxy/accept), [`fnox proxy relay`](/cli/proxy/relay)
