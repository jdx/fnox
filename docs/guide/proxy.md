---
description: "Let an AI agent or other untrusted program call APIs without seeing the real credentials: fnox gives it placeholders and injects the real values into approved HTTPS requests."
---

# Credential proxy

`fnox proxy run` starts a command with **placeholder** credentials and a local HTTPS proxy. When the command sends a request that matches a rule you wrote, fnox swaps the placeholder for the real value on the way out. The command's environment holds only placeholders. (This does not stop other access by the same user; see [what it does not protect against](#what-it-does-not-protect-against).)

It's built for AI coding agents and other automation that needs API access but shouldn't be trusted with the keys.

```sh
fnox proxy run -- claude
fnox proxy run -- codex
fnox proxy run -- node agent.js
```

## Write rules

Each rule says which secret may be sent where:

```toml
[providers.op]
type = "1password"

[secrets]
GITHUB_TOKEN = { provider = "op", value = "GitHub/agent-token", env = false }

[proxy]
egress = "strict" # default: block hosts that have no rule

[[proxy.rules]]
secret = "GITHUB_TOKEN"
domain = "api.github.com"
header = "authorization"
methods = ["GET", "POST", "PATCH"]
paths = ["/repos/example/**"]
```

With this config, the agent sees a placeholder in `GITHUB_TOKEN`. fnox substitutes the real token only into the `Authorization` header of `GET`, `POST`, or `PATCH` requests to `https://api.github.com/repos/example/...`. Requests to hosts without a rule are refused.

Set `placeholder = "ghp_000…"` on a rule if an SDK checks the credential's format; otherwise fnox generates one per session.

### Encoded slashes in paths

Some APIs put an encoded slash inside one path segment. GitLab takes a URL-encoded project path as a project ID (`/api/v4/projects/group%2Fproject`), and Jenkins writes the branch `feat/login` as `/job/feat%252Flogin`. A rule without `paths` allows these, and fnox forwards the path as written:

```toml
[[proxy.rules]]
secret = "GITLAB_TOKEN"
domain = "gitlab.example.com"
header = "private-token"
methods = ["GET"]
```

A rule with `paths` refuses any path containing `%2F`, `%5C`, or `%25`, because the server may decode it into a path your globs don't allow. Every rule, with or without `paths`, refuses `.` and `..` segments, `%2E`, and backslashes.

To keep `paths` and still accept `%2F`, set `allow_encoded_slashes`. For example, `gh pr merge --delete-branch` deletes the branch `feat/login` with a request to `/repos/example/app/git/refs/heads%2Ffeat%2Flogin`:

```toml
[[proxy.rules]]
secret = "GITHUB_TOKEN"
domain = "api.github.com"
methods = ["DELETE"]
paths = ["/repos/example/app/git/refs/heads/**", "/repos/example/app/git/refs/heads%2F*"]
allow_encoded_slashes = true
```

The rule then accepts a path with `%2F` only if its globs allow the path **both as written and with every `%2F` decoded**, so it doesn't matter which one the server uses. The path is forwarded as written.

| Path                                       | With `paths = ["/repos/example/app/**"]`                 |
| ------------------------------------------ | -------------------------------------------------------- |
| `/repos/example/app/git/refs/heads%2Fmain` | Accepted                                                 |
| `/repos/example%2Fapp/issues`              | Refused: the globs don't allow it as written             |
| `/repos/example/app%2Fother`               | Refused: the globs don't allow it as written             |
| `/repos/example/app/..%2F..%2Fother`       | Refused: decoding shows a `..` segment                   |
| `/repos/example/app/x%2F%2Fy`              | Refused: decoding shows an empty segment                 |
| `/repos/example/app/x%252Fy`               | Refused: `%25` and `%5C` are never accepted with `paths` |

A `/` in a glob matches only a `/`, so a narrow rule needs a glob for each form, like the one above. A GitLab project needs both too, and `/**` doesn't cover the project's own path:

```toml
paths = [
  "/api/v4/projects/group%2Fapp",
  "/api/v4/projects/group%2Fapp/**",
  "/api/v4/projects/group/app",
  "/api/v4/projects/group/app/**",
]
```

Globs are case-sensitive, so write `%2F` the way your client does.

### GraphQL operations

A GraphQL API has one path for everything, so `methods` and `paths` can't tell reading from writing. Set `graphql` on a rule to list the top-level fields that a request may use. This lets an agent create a pull request on GitHub, but not merge it:

```toml
[[proxy.rules]]
secret = "GITHUB_TOKEN"
domain = "api.github.com"
methods = ["POST"]
paths = ["/graphql"]
graphql = { queries = ["__type", "repository", "viewer"], mutations = ["createPullRequest"] }
```

`gh pr merge` then fails with `GraphQL mutation 'mergePullRequest' is not allowed`, and nothing is sent to GitHub.

- **A list that is empty or missing allows nothing.** This is the opposite of `methods` and `paths`. `"*"` allows every field, so `queries = ["*"]` allows all reads.
- **`paths` is required.** Name only the GraphQL endpoint there.
- **Names are the real ones**, as in the API's documentation. An alias doesn't change them. Case matters.
- **All operations in a request count**, including those that `operationName` doesn't select, and fields with `@skip` or `@include`.

::: warning Limit the other ways to do the same
This setting covers only GraphQL. On GitHub, `PUT /repos/*/*/pulls/*/merge` merges a pull request too, `PUT /repos/*/*/contents/**` commits to a branch, and so does a `git push`. Allow REST writes one path at a time, as in the [example for `gh`](#example-for-gh), and not with `/repos/**`.
:::

#### What it can't limit

- **Repositories.** GitHub's mutations name what they change by an opaque ID, and a query can follow links from one repository to another. fnox can't tell which repository a request is about. Only the token's own access limits that, so use one for just the repositories you mean, or a GitHub App that makes [one token per repository](/guide/shared-proxy#one-token-per-repository).
- **What is inside an allowed field.** `updatePullRequest` can change a title, close the pull request, or change its base branch. A query for `repository` can read everything the token can in any repository.

#### How rules combine

Other rules for the same credential can't loosen the limit:

- It covers the endpoint for every method, also if another rule allows more, such as `GET` on every path.
- It covers other spellings of the endpoint. GitHub also answers GraphQL at `/GRAPHQL`, `/graphq%6C`, `/graphql/x` and `//x/graphql`, which a rule with broad `paths` would let through. For the same reason, a path that servers could read in several ways counts as the endpoint: one with an empty segment (`//`), a `..` segment, or a backslash, also if encoded. If the API has a second endpoint with another name or host, limit that one too.
- If several rules with `graphql` cover the endpoint, a request must be allowed by **each** of them. To allow more, extend the one list.

The limit belongs to a secret or lease. A rule for a different secret or lease isn't affected, so give it a `graphql` setting of its own. A request without any placeholder must pass every limit for the endpoint. With `fnox proxy serve`, it also belongs to the [machines](/guide/shared-proxy) of its rule: a machine that only a looser rule names has no limit.

#### What is refused

fnox holds the request in memory, checks it before it uses the credential, and then sends exactly the bytes it checked. Requests that no `graphql` rule covers are still passed on as they arrive. fnox refuses whatever it can't judge:

- Anything but a `POST` with one JSON object as `application/json`: `GET` requests, query strings (also encoded in the path), an `X-Original-URL` or `X-Rewrite-URL` header, forms, uploads, compressed bodies, and batches in an array
- JSON with a duplicate key, or with keys other than `query`, `variables`, `operationName`, and an empty `extensions`. This includes persisted queries, which name a document that is stored on the server.
- Subscriptions, and a document with a syntax error, an undefined fragment, or two fragments with one name
- Block strings (`"""`), backslashes, and unusual control characters or line breaks in the document, because servers may read them differently. Put such text in a variable.
- A body over 1 MiB, or `max_body_bytes` if that is smaller, a document with more than 20,000 tokens, and nesting deeper than 100 levels

The [audit log](/guide/audit) names the operations of each request that was sent, such as `graphql=(mutation createPullRequest)`, and the operation that a refusal was about. It never has the document or its variables.

#### Example for gh

With these rules, `gh` can read everything the token can, create pull requests, and comment, but not merge:

```toml
[[proxy.rules]]
secret = "GITHUB_TOKEN"
domain = "api.github.com"
methods = ["GET"]

[[proxy.rules]]
secret = "GITHUB_TOKEN"
domain = "api.github.com"
methods = ["POST"]
paths = ["/graphql"]
graphql = { queries = ["__type", "repository", "viewer"], mutations = ["createPullRequest", "addComment"] }
```

These are the fields that `gh` 2.108.0 sends. Another version may send others; the refusal names the one that is missing.

| Command                      | Queries                | Mutations                                                                     |
| ---------------------------- | ---------------------- | ----------------------------------------------------------------------------- |
| `gh pr view`                 | `repository`           |                                                                               |
| `gh pr checks`               | `__type`, `repository` |                                                                               |
| `gh pr create`               | `repository`           | `createPullRequest`                                                           |
| `gh pr create --label`       | `repository`           | also `updatePullRequest`                                                      |
| `gh pr create --assignee`    | `repository`           | also `replaceActorsForAssignable`                                             |
| `gh pr create --reviewer`    | `repository`           | also `requestReviewsByLogin`                                                  |
| `gh pr edit --title`         | `repository`           | `updatePullRequest`                                                           |
| `gh pr comment`              | `repository`           | `addComment`                                                                  |
| `gh pr merge`                | `__type`, `repository` | `mergePullRequest`, or `enablePullRequestAutoMerge` with `--auto` if it waits |
| `gh pr merge --disable-auto` | `__type`, `repository` | `disablePullRequestAutoMerge`                                                 |

`gh pr create` also asks for `viewer` when it has to ask you where to push the branch. Mutations that can change a branch without `mergePullRequest` include `createCommitOnBranch`, `updateRef`, `updateRefs`, `mergeBranch`, and `enqueuePullRequest`.

### Secrets in the query string

Some APIs take the key as a query parameter. Use `query` instead of `header` to name the parameter:

```toml
[[proxy.rules]]
secret = "MAPS_KEY"
domain = "maps.example.com"
query = "key"
methods = ["GET"]
```

A request to `https://maps.example.com/geocode?q=Paris&key=<placeholder>` is sent upstream with the real value in `key`, percent-encoded. A rule substitutes in one place: set only one of `query`, `header`, and [`json_pointer`](#secrets-in-a-json-body). The placeholder is refused if it shows up anywhere else, such as another parameter, the path, or a header, or if it appears more than once.

Query strings often end up in server logs and in `Location` headers, so prefer a header when the API accepts one. fnox redacts both the raw and the percent-encoded form of a query secret if a response echoes it.

### Secrets in a JSON body

Some APIs take your access token in a header and a second secret in the request body. One is an API that sets the secret variables of a build. Use `json_pointer` to name the one field that gets the real value:

```toml
[[proxy.rules]]
secret = "DEPLOY_TOKEN"
domain = "api.example.org"
methods = ["PATCH"]
paths = ["/builds/example/environment_variables"]
json_pointer = "/DEPLOY_TOKEN/value"
json_require = { "/DEPLOY_TOKEN/is_secret" = true }
```

The command sends this body, with the placeholder from its environment:

```json
{ "DEPLOY_TOKEN": { "value": "fnox_proxy_…", "is_secret": true } }
```

fnox checks the whole body, replaces that string with the real value, escaped for JSON, and sends the rest exactly as it was. The access token in the header needs a [header rule](#write-rules) of its own.

- **`json_pointer`** is a [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901): the keys on the way to the field, each after a `/`. In a key, write `~` as `~0` and `/` as `~1`. A number is a position in an array, starting at 0, so `/vars/0/value` is the `value` of the first entry. There are no wildcards.
- **`json_require`** lists other fields and the exact value each must have: a string, an integer, `true`, or `false`. `1` doesn't match `1.0` or `"1"`.
- **`methods` and `paths` are required**, because a request for another resource could store the secret somewhere else.
- **Leases work too**, with `lease` instead of `secret`.
- **A `placeholder` you set yourself** can't have a quote, a backslash, or a control character.

**Every request that matches the rule's `domain`, `methods`, and `paths` must fit the rule**, even one without a placeholder that another rule would allow. Otherwise the command could first store the secret and then send only `"is_secret": false`. If several such rules match, the request must fill in the field of each one.

fnox refuses these requests before it uses a credential, and the server receives nothing:

- The field is missing, isn't a string, or is anything but exactly the placeholder. `"Bearer <placeholder>"` is refused too.
- A field in `json_require` is missing or has another value.
- A query parameter names the credential field, a required field, or one of their parents. fnox compares each part of dotted and bracketed names, so even `page[value]` conflicts with `/DEPLOY_TOKEN/value`.
- A method override header such as `X-HTTP-Method-Override` or a query parameter named `_method` is present, regardless of its value or the method used on the same path. A matching JSON body also cannot contain a top-level `_method` field. For query parameters and top-level JSON fields, this includes dotted and bracketed names such as `_method.value` and `_method[0]`.
- A placeholder for the same domain is anywhere else in the body, or the same placeholder is also in a header or the query string.
- The body has a key twice, or, on the way to a field that the rule names, another key that a server could take for the same one, such as `Is_Secret` or `isSecret` for `is_secret`.
- The body isn't one JSON object sent as `application/json`: forms, compressed bodies, other JSON types such as `application/merge-patch+json`, and batches in an array.
- The body is over 1 MiB, or `max_body_bytes` if that is smaller.
- An `X-Original-URL` or `X-Rewrite-URL` header names another path. Requests to other paths of the same domain can't have these headers either.

Servers may also take a method override from a POST body. On the same path, even if the rule names only another method, a POST with a body must send plain JSON within the same size limits and without a top-level `_method`. fnox passes that JSON on unchanged if no JSON rule matches the method. A checksum or signature of the body that the client sends along no longer fits after the replacement.

With [`graphql`](#graphql-operations), the field must be a variable, such as `/variables/input/token`. The command chooses what the document does with the variable, so it could put the secret into a comment if the rule allows that mutation. To allow just one document, require its exact text: `json_require = { "/query" = "mutation…" }`.

::: warning A stored secret can be read again
A header is used for one request, but what is sent in a body is often kept. fnox controls only where the value goes, not what the server does with it afterwards. Before you add such a rule, check that the command can't get the value back:

- **From the API.** A rule that lets the command read the resource shows it any value stored in a readable field. Require the setting that makes it secret, and check that no other request your rules allow can change it, such as one with another method, on another path, or with the same path written differently (`//builds/…`, a `/` at the end). Header rules for this API should have narrow `paths` too.
- **From what uses it.** A build that the command can change can print its variables or send them somewhere.
- **From the other fields.** The command chooses everything that `json_require` doesn't name, such as a webhook address in the same body.

If the server sends the value back through the proxy, fnox replaces it with the placeholder, also if it is escaped for JSON in another way. It doesn't recognize a part of the value, or one that is encoded differently, such as in Base64 or as JSON inside a JSON string.
:::

### Basic logins

Some clients send the token as a password: `git`, `curl -u`, and any URL with a login in it. HTTP Basic encodes the username and password together, so the placeholder isn't visible in the header. A `header` rule covers this too. fnox decodes the login, replaces the placeholder, and encodes it again:

```sh
fnox proxy run -- sh -c 'curl -u "me:$JENKINS_TOKEN" https://jenkins.example.com/job/app/build -X POST'
```

The placeholder can be the password or the username, because some services take an API key as the username with an empty password. All the other checks are the same: it must be in the rule's header, on an allowed method and path, and appear only once. A Basic login without a placeholder is sent unchanged. If one with a placeholder has no `:`, or the value used as the username contains one, fnox refuses the request.

If a response echoes the encoded login, fnox replaces the part that encodes the real value, with two limits. Up to 4 bits of the value can remain visible at each end, because Base64 mixes neighboring bytes. A value shorter than 4 bytes is redacted only when it isn't encoded.

### Git over HTTPS

This lets `git` clone, fetch, and push one GitHub repository:

```toml
[[proxy.rules]]
secret = "GITHUB_TOKEN"
env = "GH_TOKEN"
domain = "github.com"
header = "authorization"
methods = ["GET", "POST"]
paths = [
  "/example/app.git/info/refs",
  "/example/app.git/git-upload-pack",
  "/example/app.git/git-receive-pack",
]
```

`git` then needs a credential helper that returns the placeholder. The GitHub CLI has one, which reads `GH_TOKEN`. Set it for this command only. The empty helper comes first to drop any others, which could return a real login or save the placeholder over it:

```sh
fnox proxy run -- git \
  -c credential.https://github.com.helper= \
  -c credential.https://github.com.helper='!gh auth git-credential' \
  push https://github.com/example/app.git HEAD:my-branch
```

For a command that runs `git` itself, such as an agent, use Git's variables for the same two settings:

```sh
env GIT_CONFIG_COUNT=2 \
  GIT_CONFIG_KEY_0=credential.https://github.com.helper GIT_CONFIG_VALUE_0= \
  GIT_CONFIG_KEY_1=credential.https://github.com.helper GIT_CONFIG_VALUE_1='!gh auth git-credential' \
  fnox proxy run -- your-agent
```

- **The paths must match the remote's URL.** If your remote has no `.git` at the end, leave it out of the rule too.
- **For read-only access, leave out `git-receive-pack`.** Pushes are then refused.
- **The proxy can't tell branches apart.** A rule that allows a push allows a push to any branch the token can write, including a force-push or a deletion. Protect branches on the server, and use a token limited to the repository.
- **Large pushes work without extra settings.** fnox passes a push on as Git sends it. If you set [`max_body_bytes`](#limits), Git reports `HTTP 413` for a push over it.
- **Git LFS isn't covered** by these paths.

### Subdomains

A leading `*.` matches exactly one subdomain label:

```toml
[[proxy.rules]]
secret = "S3_TOKEN"
domain = "*.s3.example.com"
```

This matches `bucket.s3.example.com`. It does not match `s3.example.com` itself or `a.b.s3.example.com`. `*` is allowed only as the first label, and the rest must have at least two labels, so `*.com` and `api.*` are rejected. The real value is sent to any host the pattern matches, so use a wildcard only for domains you control or fully trust.

### Short-lived credentials from a lease

A rule can name a [lease](/guide/leases) instead of a secret. fnox then mints the short-lived credential itself, and neither it nor the parent credential it is minted from reaches the command. Each rule sets exactly one of `secret` and `lease`.

```toml
[secrets]
GITLAB_TOKEN = { provider = "op", value = "Forge/parent token", env = false }

[leases.forge]
type = "gitlab"
url = "https://forge.example.com"
project = "team/app"
scopes = ["api"]
duration = "1h"

[[proxy.rules]]
lease = "forge"
domain = "forge.example.com"
header = "private-token"
methods = ["POST"]
paths = ["/api/v4/projects/42/merge_requests/*/notes"]
```

The command gets a placeholder in `GITLAB_TOKEN`, the variable the lease produces; set `env` to use another name. fnox sends the minted token only in the `PRIVATE-TOKEN` header of `POST` requests to that path, with the same checks as a secret rule, and redacts it from responses.

- **Minting.** fnox resolves the lease's parent credential at startup and refuses to start if it is missing. It mints the lease the first time a matching request carries the placeholder, so a session that never uses it creates nothing. Concurrent requests share one lease. fnox mints a replacement 5 minutes before the lease expires, or after three quarters of its lifetime for a shorter lease; the old value stays redacted from responses. The proxy drops an expired GitHub App token from memory at the first renewal at least 15 minutes after it expired, or when it stops, so a proxy that runs for weeks doesn't collect them. The encrypted copy in fnox's lease ledger is cleaned up separately.
- **Failures.** If minting the first lease fails, the request is refused, and a request at least 10 seconds later tries again. If a renewal fails, requests keep getting the current lease until it expires, and later requests try the renewal again. A backend's own error stays in fnox's log, because it can quote a parent credential (a `command` lease's stderr, for example). fnox removes the values it knows are parent credentials: the secrets the lease reads, and the variables a backend reads from fnox's environment. It can't know which other variables a `command` lease's script reads. Minting or revoking a lease may take 30 seconds, or a `command` lease's own `timeout` plus 5 seconds if that is longer. Encrypting a new lease's credentials for the ledger adds up to 5 more seconds; the ledger itself is written in the background, so a locked ledger doesn't hold up requests. At shutdown, fnox revokes all its leases at once, so it waits for the slowest backend, then up to 5 seconds more for the ledger to catch up. A lease it could neither revoke nor record by then is named in a warning, so you can revoke it in the service. A lease that has already expired is never injected.
- **Revocation.** When the command exits, including after fnox passes it a `SIGTERM`, `SIGHUP`, or an interrupt sent to fnox without a terminal, fnox revokes every lease it minted, for backends that support revocation, except GitHub App tokens that expired long ago. Minted leases are recorded in the [lease ledger](/guide/leases#how-caching-works), so `fnox lease list` shows them and `fnox lease revoke` can retry one that fnox couldn't revoke, for example because fnox was killed. When the default provider can encrypt, such as `age`, the ledger keeps the lease's credentials encrypted for that purpose only; backends such as GitHub App revoke a token by authenticating with it, so without them a later `fnox lease revoke` can only mark the lease revoked locally. `fnox exec` never reuses these credentials, and the proxy never reuses a lease that `fnox exec` cached, because that value has been in a command's environment.
- **Choosing a credential.** A lease that produces several variables, such as a Vault lease with an `env_map`, needs `credential = "NAME"` on the rule to pick one. So does a `command` lease, whose variables aren't known until it runs. A `command` lease may read any secret, so fnox removes every secret from the command's environment, but it can't tell which other variables the script reads: a parent credential the script takes from your shell's environment instead of a secret is still in the command's environment. `aws-sts` leases can't be used: their credentials sign requests instead of being sent in a request.

### Optional secrets

If some projects don't declare a secret, you can share a rule for its exact name across projects.

```toml
[[proxy.rules]]
secret = "SITE_TOKEN"
optional = true
domain = "api.example.com"
methods = ["GET"]
paths = ["/status"]
```

When the active profiles don't declare `SITE_TOKEN`, `fnox proxy rules` marks the rule dormant. It grants no route and creates no placeholder. The command won't inherit `SITE_TOKEN` or the rule's `env` variable from the shell. Other active rules for the host still work. Even with permissive egress or `allow_domains`, the proxy won't open an uninspected tunnel to a dormant rule's host.

[Reloading](#changing-the-config-during-a-run) leaves existing tunnels open until they close. fnox never injects credentials into them.

With `--reload`, adding the declaration activates the rule and removing it withdraws access. A running command's environment stays the same. Use the [MCP `get_secret` tool](/guide/mcp#inside-fnox-proxy-run) to get a new placeholder.

By default, undeclared names are errors. `optional = true` only applies to exact secret names. It doesn't support leases, match patterns, suppress provider errors or change how fnox handles a declared but unset secret.

### Secrets that aren't set yet

A rule can name a secret that has no value yet, as long as the secret is declared:

```toml
[secrets]
STRIPE_KEY = { description = "Stripe test key" }

[[proxy.rules]]
secret = "STRIPE_KEY"
domain = "api.stripe.com"
```

`fnox proxy run` starts anyway and warns that `STRIPE_KEY` isn't set. The command still gets its placeholder. A request that needs the secret is refused with `secret 'STRIPE_KEY' is not set yet`. Before refusing, fnox reads the config again and resolves the secret, at most once every few seconds. Once you set it, for example with `fnox set STRIPE_KEY` in another terminal, a matching request gets the real value without a restart. A request within 3 seconds of the last attempt is still refused, so retry after a moment. A lookup that takes longer than 15 seconds is abandoned and the request is refused; the next one tries again. A rule for a secret that isn't declared at all is still an error, so a typo in a rule doesn't go unnoticed.

An agent can also ask you for a pending secret itself: with `request_secret` enabled, the agent's `fnox mcp` relays to the proxy, which shows you a page to enter the value (see [MCP inside `fnox proxy run`](/guide/mcp#inside-fnox-proxy-run)).

### Changing the config during a run

By default, `fnox proxy run` keeps the secrets and rules it started with. With `--reload`, it uses changes to the config while the command keeps running:

```sh
fnox -c ~/.config/fnox/agent.toml proxy run --reload --sandbox -- your-agent
```

Before each request, fnox checks whether its config files changed. After an edit:

- **A rotated secret** replaces the old value behind the same placeholder. The old value stays redacted from responses. fnox resolves again only the secrets whose value the edit may have changed, when a request next needs them. These lookups don't use the [daemon](/guide/daemon), so a provider may ask you to sign in again.
- **A removed or narrowed rule** stops applying. Deleting every rule withdraws every credential. Requests already sent to the server finish.
- **A new rule** works at once, but its placeholder isn't in the running command's environment. An agent can get it from the [`get_secret` MCP tool](/guide/mcp#inside-fnox-proxy-run) and pass it to the commands that need it.
- **A config with an error** is ignored with a warning, and the previous rules stay in effect until you fix it. After revoking access, check that no warning appeared.

The proxy URL and its certificate don't change.

**Only reload a config the command can't edit.** Otherwise it could send your credentials to another host. With `--sandbox`, fnox refuses to start if the command can write to a directory on the path of any config file. The `bwrap` and macOS sandboxes let the command write the working directory, so a project's `fnox.toml` can't be used there. Keep the config in `~/.config/fnox`, which the sandbox hides completely, and name it with `-c`, or [ignore the project's config](#rules-for-one-project). fnox also ignores an edit that names an import, key file, or other credential file the running sandbox doesn't hide, until you restart. Without `--sandbox`, nothing stops a command running as your user from editing the config, so use `--reload` there only if you isolate the command some other way.

These still need a restart: new or changed leases and their parent credentials, `sandbox_*` settings, `mcp.tools`, and `[audit]`. A connection that fnox tunnels without inspecting it, to a host in `allow_domains` or with permissive egress, keeps working as it did until it closes: removing the host doesn't end it, and a new rule for the host applies only to new connections. fnox checks only its config files and the `source` files of secrets, so it doesn't notice a value changed in a remote provider. `fnox proxy ssh` and `fnox proxy serve` don't have `--reload`.

### Rules for one project

Rules for a project can be in your own config instead of the project's. Add a `[proxy.projects]` entry with the project's directory:

```toml
# ~/.config/fnox/config.toml
[providers.op]
type = "1password"

[secrets]
SITE_TOKEN = { provider = "op", value = "Docs site/token", env = false }

[proxy.projects."~/src/docs"]
ignore_project_config = true

[[proxy.projects."~/src/docs".rules]]
secret = "SITE_TOKEN"
domain = "docs.example.org"
header = "x-site-key"
methods = ["GET"]
paths = ["/private"]
```

The rules apply when `fnox proxy` starts in `~/src/docs` or below it. Symlinks are resolved first. If several entries contain the directory, all of them apply. A [linked Git worktree](https://git-scm.com/docs/git-worktree) needs an entry of its own unless it is inside the directory.

They are **added** to the rules in the shared `[proxy]` section. None wins over another, also for the same host and header: the placeholder in the request decides which credential is sent. So an entry can't take away a shared rule. A rule that only some projects should have belongs in their entries.

**`ignore_project_config = true` is for agents that can edit the project.** `fnox proxy` then uses only `~/.config/fnox/config.toml` and its imports, for everything: rules, secrets, providers, leases, profiles, sandbox settings and the audit log. The project can't choose its own routes, give a secret's name another value or provider, or turn off the sandbox. [Shell integration](/guide/shell-integration#ignore-a-project-s-config) skips the project's config too, so it can't set variables or run provider programs in your shell.

- **Secrets, leases and profiles that the project defines can't be used.** Define what the rules name in the global config too. `fnox exec`, `fnox get` and other commands still use the project's config.
- fnox says once at the start that it ignores a `[proxy]` section of the project.
- The project's files are still read, to remove the secrets of the active profiles from the command's environment and to hide the files these name in the sandbox. So a broken `fnox.toml` stops `fnox proxy` from starting.
- `--config` must name a file in `~/.config/fnox`, or be left out. Such a file isn't combined with the project's config anyway.
- An `infisical` provider needs `project_id` and `environment`. Otherwise its CLI could take them from the project's `.infisical.json`.
- `--reload` uses changes to the global config, and works with `--sandbox` even though the command can write the project. Turning the option on or off needs a restart.

Without the option, **the project's config still counts**: it can give a secret another value, and its own `[proxy]` section replaces the shared one and all entries.

`ignore_project_config` covers fnox's config and nothing else:

- **Without a sandbox, a program running as your user can edit your global config too.** Use [`--sandbox`](#sandbox) or another isolation.
- **Your shell is trusted.** mise and direnv act on project files at your prompt, outside the sandbox and before `fnox proxy` starts. They can set variables such as `FNOX_CONFIG_DIR` or `PATH`, which could make fnox read another config or start another program. In a project that an agent edits, use a shell without them. fnox's [shell integration](/guide/shell-integration#ignore-a-project-s-config) skips the config of a project with this option, but not of other projects you enter in the same shell. Open a new shell after you turn the option on.
- **Programs that providers run start in the project's directory.** If one is a shim that reads a version or settings from there, the project can influence it.
- **Files you import from the project, and a config directory linked into it,** are only as safe as the project.
- **A directory in the project can be replaced with a link to one outside,** which no entry covers. Start `fnox proxy` in the project's top directory.

Check the effective rules without resolving any secrets:

```sh
fnox proxy rules
```

`config:` shows the file that the `[proxy]` section comes from, and `project=` the entry that a rule comes from.

## What happens

1. fnox blocks other processes from reading its memory, then resolves the secrets named in rules, the parent credentials of the leases named in rules, and anything their providers need. A secret without a value stays [pending](#secrets-that-aren-t-set-yet). A lease is minted when a request first needs it.
2. It starts a proxy on `127.0.0.1` with a temporary certificate authority and a random password for this session.
3. It starts the command with placeholders, `HTTPS_PROXY` (with the password in the URL), and the CA file in the standard environment variables.
4. For each request, fnox checks the proxy password, verifies the real server's TLS certificate, and substitutes the placeholder only if domain, method, path, and the header, query parameter, or JSON field all match a rule.
5. If a response echoes a real secret back, fnox replaces it with the placeholder.
6. When the command exits, fnox stops the proxy, revokes the leases it minted, and deletes the CA file. The CA's private key never leaves fnox's memory, and real values go only to the matched service, over TLS, never to the child.

The password stops other users' programs on a shared machine from using the proxy to send your credentials. Clients read it from `HTTPS_PROXY` automatically. It doesn't stop programs running as you: they can read the password from the command's environment, as they can read your fnox config (see [what it does not protect against](#what-it-does-not-protect-against)). On Linux, fnox also marks itself non-dumpable, so the command can't read fnox's memory or environment through `/proc`. On macOS, it refuses debugger attachment.

## Egress

`egress = "strict"` (the default) refuses any host without a rule. `egress = "permissive"` lets unmatched traffic through as an uninspected tunnel. Use strict for agents.

To let a few hosts through without credentials while staying strict, list them in `allow_domains`. They use the same patterns as rule domains:

```toml
[proxy]
allow_domains = ["registry.npmjs.org", "*.githubusercontent.com"]
```

### Private networks

fnox refuses to connect to addresses that aren't on the public internet: loopback, private ranges such as `10.0.0.0/8`, link-local addresses, which include cloud metadata endpoints like `169.254.169.254`, and other reserved space. This applies to rules, `allow_domains`, and permissive egress. It checks every address a name resolves to and connects only to the addresses it checked, so DNS can't redirect a request to a local service.

If a rule's API lives on your internal network, allow that network:

```toml
[proxy]
allow_private = ["10.20.0.0/16", "192.168.1.5"]
```

An entry allows every port on its addresses. To open one local service and nothing else on that address, add a port. IPv6 addresses go in brackets:

```toml
[proxy]
allow_domains = ["127.0.0.1"]
allow_private = ["127.0.0.1:4790"]
```

With strict egress, the destination host must also be in `allow_domains`, so list the name the client connects to (`127.0.0.1` here, or `localhost`). With `egress = "permissive"`, `allow_domains` isn't needed. Either way, a client can tunnel to `127.0.0.1:4790`, but a request to another loopback port, such as a browser's remote-debugging port, is still refused.

## Limits

- Substitution happens in one HTTP header, one query parameter, or [one string of a JSON body](#secrets-in-a-json-body) per rule. A header can hold a [Basic login](#basic-logins), but fnox looks inside no other encoding. Other request bodies, such as forms, and the URL path are never rewritten.
- Matched hosts must use HTTPS on port 443. Plain `http://` requests are refused.
- Intercepted traffic uses HTTP/1.1. Request bodies can have a `Content-Length` or be chunked. They are passed on as they arrive, not held in memory (except for [GraphQL rules](#graphql-operations) and [JSON fields](#secrets-in-a-json-body)), and have no size limit unless you set `max_body_bytes` under `[proxy]`. A request over the limit gets `413 Content Too Large`; if it is chunked, the server may already have received the start of it, but never a complete request. If the server has already begun to answer by then, the client gets that answer instead, and the rest of the upload is dropped. HTTP trailers are dropped. Responses are streamed to the client as they arrive, with secret values redacted on the way, so streaming APIs such as server-sent events work and responses have no size limit.
- Domains are exact, except for a leading `*.` that matches one subdomain label.
- The program must honor the standard proxy and CA environment variables.

## Client compatibility

The proxy only sees traffic from clients that honor the standard proxy and CA environment variables. fnox sets `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NODE_USE_ENV_PROXY`, and the CA variables `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, and `DENO_CERT`.

Tested on Linux (x86-64) against a real HTTPS API, with a placeholder in a header. In each case the audit log showed the secret injected:

| Client                          | Result                                       |
| ------------------------------- | -------------------------------------------- |
| curl 8.5.0                      | Works                                        |
| wget 1.21.4                     | Works                                        |
| wget 1.25.0, built with GnuTLS  | Works with `--ca-certificate`, see below     |
| Python 3.12.3 (`urllib`)        | Works                                        |
| Node 24.22.1 (`fetch`, `https`) | Works                                        |
| Go 1.27.2 (`net/http`)          | Works                                        |
| git 2.53.0                      | Works, see [Git over HTTPS](#git-over-https) |

All of these send the proxy password from `HTTPS_PROXY`. curl, wget, Python, Node, and Go send it with the first request. git waits for the proxy to ask, and fnox asks on the same connection.

GNU Wget built with GnuTLS, as on Ubuntu 26.04, ignores `SSL_CERT_FILE` and fails because it doesn't trust the certificate. `wget --version` shows `+ssl/gnutls` for such a build. Give it the CA file itself:

```sh
fnox proxy run -- sh -c 'wget --ca-certificate="$SSL_CERT_FILE" https://api.example.com/'
```

Not tested: Deno, Bun, the JVM, .NET, Rust programs that bundle their own roots, Node versions that ignore `NODE_USE_ENV_PROXY`, macOS, and Windows. A program that uses its own trust store may ignore the CA variables and fail the TLS handshake. A client that ignores the proxy variables connects directly, and the real server then receives the placeholder instead of the secret (confirmed with Node and the proxy variables removed).

To check a client, run it once and read the audit line. With the [audit log](/guide/audit) on (`[audit] enabled = true` or `FNOX_AUDIT=on`), the proxy appends each request there and prints nothing on stderr, so a full-screen child such as a TUI isn't drawn over. Read the entries with `fnox audit --command proxy`. Without it, fnox prints the lines on stderr as shown below.

```sh
fnox proxy run -- your-client https://api.example.com/
fnox audit --command proxy
```

`injected=["GITHUB_TOKEN"]` means the placeholder was substituted. `injected=[]` with a `proxied request` line means the request arrived but didn't carry a placeholder in the allowed header, parameter, or field. A `refused request` line gives the `reason`: for example, the destination has no rule, the route or method doesn't match, the address isn't public, or the client didn't send the proxy password (a client that strips credentials from proxy URLs fails this way).

Uninspected tunnels (`allow_domains` and permissive egress) aren't logged. A missing audit line is not proof that the client bypassed the proxy: it is also absent when `audit = false` and when the client rejected the proxy's CA and never sent a request. Check the client's own connection errors first, make sure `audit` is on, and run with `RUST_LOG=fnox::proxy=debug` if you need more detail (with the audit log on, this also prints the lines on stderr).

## What it does not protect against

The proxy keeps real values out of the child's environment and network traffic. Without a sandbox, a process running as your user can ignore the proxy variables, read your fnox config and provider state, or run `fnox get` itself. For untrusted agents, use [`--sandbox`](#sandbox) or run them inside a container or VM that blocks direct network access and access to your credential stores, with the proxy as their only way out.

## Sandbox

`fnox proxy run --sandbox` runs the command in an OS sandbox, so the proxy really is its only way out:

```sh
fnox proxy run --sandbox -- node agent.js
```

Set `sandbox = true` under `[proxy]` to make it the default for a project, and pass `--no-sandbox` to turn it off for one run.

Inside the sandbox the command:

- **Can reach only the proxy,** unless you open [local ports](#local-ports). Every other connection fails, including ones from clients that ignore `HTTPS_PROXY`. Local sockets are unreachable too: on Linux the sandbox has no `/run`, which takes the fnox daemon, D-Bus, gpg-agent, and the Docker socket with it, and `SSH_AUTH_SOCK` and `XDG_RUNTIME_DIR` are unset.
- **Cannot read fnox's files or common credential directories.** Hidden: your fnox config directory, state and data directories, every `fnox.toml` (and `fnox.local.toml`, profile files, and imports) that applies to the working directory, the [files that config names](#files-your-config-names), and `~/.ssh`, `~/.aws`, `~/.azure`, `~/.keeper`, `~/.kube`, `~/.gnupg`, `~/.password-store`, `~/.config/gcloud`, `~/.config/gh`, `~/.config/op`, `~/.docker/config.json`, `~/.netrc`, `~/.npmrc`, and a few similar paths. Config files that apply but don't exist yet, such as `fnox.local.toml`, can't be created by the command either, because fnox or git would read them later outside the sandbox. On Linux, concurrent bwrap sandboxes in the same directory share empty placeholder files for missing paths. fnox removes each placeholder when the last sandbox using it exits.
- **Can write the working directory and temporary files** by default with `bwrap` and on macOS. On macOS, `/private/tmp` and `/private/var/folders` are shared with other programs and include caches. The sandbox blocks writes to `xcrun_db` and its temporary files (`xcrun_db-*`) there. If the system or configured temporary directory contains an `xcrun_db` file with multiple hard links, the sandbox refuses to start. Other files in those trees remain writable where the account has permission.
  - **Linux bwrap** scans the working directory and every `sandbox_allow_write` tree before launch. It mounts existing `.git` directories and files read-only, including those in nested repositories, submodules and linked worktrees. The command can edit source files, but Git operations that update this metadata (such as staging and committing) fail unless you [let it commit](#committing-from-the-sandbox). The sandbox refuses to start if it cannot inspect a tree, finds a symlink at or inside `.git`, or a writable root is only a part of a Git directory. Directories containing protected metadata cannot be renamed during the run.
  - **macOS** scans the same trees before launch and keeps the same `.git` directories and files read-only, unless you [let it commit](#committing-from-the-sandbox). If one of these, a hook or a config is a link, the file or directory it leads to is protected too. Directories that lead to a protected or hidden path cannot be renamed or removed. The sandbox refuses to start if it cannot list a `hooks` directory, if a writable root is only a part of a Git directory, or if it finds more than 500 Git directories and `.git` files. A linked worktree has one of each.
  - **Landlock** refuses a `sandbox_allow_write` path that is a repository or worktree, that contains the `.git` of the one you work in, or that would let the command change the same protected files inside a `.git` directory. It doesn't look for other repositories deeper inside a listed path, so the command can change the hooks and config of those.
  - **macOS and `bwrap`** also keep the directory around a `.git` that the command can write, and its writable parents, from becoming a repository themselves. Git would otherwise use one of them, with its own config and hooks, once the command breaks `.git`.
  - These checks don't protect repositories created after launch ([what the command can still plant](#repositories-that-the-command-creates)), Git metadata stored under other names (such as a bare repository that you start in, where only the config and hooks may be protected), or, on macOS, repositories in the temporary directories, unless you work in one or list it. On macOS, a directory that can't be listed is made read-only as a whole, but a file elsewhere that a Git hook inside it links to is not protected. Keep external Git directories, custom hook paths and files that a Git config includes outside writable trees.
- **Hides the files of inherited profiles** along with the other config files above. `sandbox_allow_read` leaves a path readable but still read-only.
- **Can read everything else.** The rest of the filesystem, including your home directory, is readable. The hidden list is not exhaustive: a credential in a location it doesn't name is readable unless you add it, or you can [read only listed paths](#reading-only-listed-paths) instead.

Adjust the defaults under `[proxy]`. Relative paths are resolved from the working directory and `~` is your home directory:

```toml
[proxy]
sandbox = true
sandbox_allow_write = ["~/.cache", "~/.npm"]
sandbox_deny_read = ["~/.config/some-tool"]
sandbox_allow_read = ["fnox.toml"]
```

`sandbox_allow_read` takes a path the sandbox hides by default, or a directory containing one.

### Committing from the sandbox

By default the command can't commit, because all of `.git` is read-only. Commands that only read, such as `git status`, `git diff` and `git log`, work. List `.git` to allow commits, with `bwrap` and on macOS:

```toml
[proxy]
sandbox = true
sandbox_allow_write = [".git"]
sandbox_allow_read = ["fnox.toml"]
```

The command can then stage, commit and switch branches, but can't change `hooks`, `config`, `config.worktree` or `commondir`, in the repository or its worktrees and submodules. It can still [plant a new repository](#repositories-that-the-command-creates) whose config runs code when you use `git status`, so only list `.git` for a command that you trust that far. Commands that write the config, such as `git config` and `git push -u`, still fail. Other repositories in the project stay read-only until you list their `.git` too.

- **Worktrees and submodules:** listing the parent repository’s `.git` keeps its entire `modules` directory read-only, even if it doesn’t exist yet. To commit in a submodule, run fnox there and list its own `.git` instead. On macOS, keep the parent repository outside the shared temporary directories for this to work. In submodules and linked worktrees, `.git` is a file that names the real Git directory, and listing it opens that directory. In a linked worktree, this is the `.git` of the main repository, which all its worktrees share. A Git directory outside any `.git` directory, as `git init --separate-git-dir` makes, stays read-only.
- **If `fnox.toml` is committed,** also list it in `sandbox_allow_read`, as above. Otherwise Git sees the hidden file as changed, and `git add --all` and `git commit --all` fail. It stays read-only. fnox leaves the other files that it hides out of `git add --all`, but only in the repository you start in: in another listed repository, name the files to add if `sandbox_deny_read` hides one there.
- **Links:** if `.git` is a symlink, the command can't commit. `bwrap` refuses to start, and so does macOS if you list it, unless it leads to another repository's `.git` directory: listing the link then opens that one. A Git directory that a link inside `.git` leads to stays read-only on macOS, and `bwrap` refuses to start.
- **Placeholders (`bwrap`):** while the command runs, fnox puts small files in place of a missing `config.worktree`, `commondir`, `modules` or `hooks`, and of `refs` (or `objects`, if you have a `refs`) and `commondir` in the directory around `.git` and its writable parents. fnox removes them afterwards. While the placeholder for `modules` exists, even Git outside the sandbox cannot initialize submodules in that repository or linked worktree. Initialize them before starting fnox or wait for the command to finish. In another terminal, `git status` shows the ones outside `.git` as untracked during the run. fnox refuses to start if that directory already has both `refs` and `objects`. Linked worktrees share the list of files that `git add --all` leaves out, so add a new `refs`, `objects` or `commondir` at the top of one with `git add --force`.
- **Git outside the sandbox (`bwrap`):** when you change the Git config during a run, such as with `git push -u` in another terminal, the new file is writable to the command until fnox protects it, usually within a few milliseconds. A command that waits for that moment could add settings that run code the next time you use Git. If you don't trust the command that far, leave `.git` out of the list, or don't change the config during a run. See [editing files during a run](#editing-files-during-a-run).
- **Before you continue a rebase** that the command left unfinished, look at its steps with `git rebase --edit-todo`: they can run commands.

`landlock` can't protect files inside a writable directory, so it refuses `.git` in `sandbox_allow_write`.

### Repositories that the command creates

A repository's config and hooks can run code as soon as Git uses it. The sandbox protects repositories that exist when it starts, but a command that can write a directory can also create a new one there. Your own Git, outside the sandbox, then runs code from it in these cases:

- **You use Git in a directory that holds one.** This works with every sandbox, also by default, in any directory that the command can write, except the top of a repository that existed before and that the sandbox protects. `landlock` doesn't protect one inside a directory that you list in `sandbox_allow_write`. If you start fnox in a subdirectory of a repository, that subdirectory isn't protected either, so start it at the top.
- **You run `git status`, `git diff` or `git commit` at the top, and the new repository is staged.** Git looks inside a repository that is recorded in the index, as it does for a submodule. The command can record one only if you list `.git`.
- **The project has a submodule that isn't checked out.** It is in the index already, so the command only has to create a repository in its empty directory. This works wherever the command can write that directory, also if `.git` is read-only. Check out your submodules before the run.

A shell prompt or an editor that shows the Git status runs these commands for you, also during the run.

After a command that you don't trust, look for new repositories before you use Git. This lists every `.git`, and every `HEAD` outside one, which is the sign of a repository without a `.git`:

```bash
find . -iname .git -o -iname HEAD -not -path '*/.git/*'
```

This lists the submodules and other repositories in the index. Only run it at the top of a repository that existed before the run and that the sandbox protects, as it can run code from any other. With `landlock`, first check the `config` and `hooks` of repositories inside the directories that you listed:

```bash
git ls-files --stage | grep ^160000
```

Both also show the repositories that you already had. Setting `git config --global safe.bareRepository explicit` makes Git refuse a repository that has no `.git`, but it doesn't help against the others.

### Devices such as the GPU

The command gets standard devices such as `/dev/null` and `/dev/urandom` and no others on Linux, so a program that needs the GPU can't open it. List the devices it may use in `sandbox_allow_devices`:

```toml
[proxy]
sandbox = true
sandbox_allow_devices = ["/dev/dri/renderD128"]
```

An entry is a device in `/dev`, a symlink to one such as `/dev/serial/by-id/...`, or a directory of devices such as `/dev/dri`. The command can read, write, and control it as far as your user can. It then talks to the hardware and its driver directly, so list only what it needs: a render node such as `renderD128` is enough to render or compute, and `/dev/dri` also opens the display devices. NVIDIA's own driver uses devices such as `/dev/nvidia0`, `/dev/nvidiactl`, and `/dev/nvidia-uvm` instead.

- `sandbox_allow_write` doesn't open devices on Linux; use this setting.
- A device that doesn't exist is skipped with a warning, so machines with different hardware can share a config. With `bwrap`, one plugged in after the command starts appears only if you listed its directory.
- `/dev` itself, terminals (`/dev/pts`, and Linux consoles such as `/dev/tty1`), and shared memory (`/dev/shm`) are refused, and so is a directory that holds anything but devices, such as a socket, or that fnox can't list. `sandbox_deny_read` still hides a path inside a listed directory.
- A symlink inside a listed directory opens nothing by itself. List `/dev/serial/by-id/my-board`, not `/dev/serial/by-id`.
- This doesn't open a Wayland or X11 socket, so the command can use the GPU but can't show a window on your desktop.
- On macOS the command can already read devices, and this lets it write them, such as a serial port at `/dev/cu.*`. The GPU isn't a file in `/dev` there, so it needs no entry.

### Exceptions for one project

A project's own `[proxy]` section replaces the one from your global config as a whole. When only the sandbox of one project needs something more, keep a shared `[proxy]` section in `~/.config/fnox/config.toml` and add a `[proxy.projects]` entry with the project's directory:

```toml
# ~/.config/fnox/config.toml
[proxy]
sandbox = true
sandbox_allow_write = ["~/.cache"]

[proxy.projects."~/src/vm-tool"]
sandbox_allow_write = ["/run/libvirt"]
```

`fnox proxy run` adds these to the shared settings when it starts in `~/src/vm-tool` or below it. An entry takes `sandbox_allow_write`, `sandbox_deny_read`, `sandbox_allow_read`, `sandbox_allow_devices`, `sandbox_readable` (which needs `sandbox_readable` in `[proxy]` too) and `sandbox_allow_loopback_ports`. If several entries contain the directory, all of them apply.

- **Only config files in `~/.config/fnox` can have `[proxy.projects]`.** Anywhere else it is an error, so a repository can't add exceptions for itself. A file there can also import them from another one in that directory; if both have an entry for the same project, the importing file's is used.
- **A project with its own `[proxy]` section doesn't use them,** because that section replaces the shared one. Review a repository's `fnox.toml` before you use it: its `[proxy]` section can turn off the sandbox or open more paths. [`ignore_project_config`](#rules-for-one-project) in the entry prevents that.
- **`fnox proxy ssh` and `fnox proxy serve` ignore these sandbox settings.** They do use the entry's [rules](#rules-for-one-project).
- **Sockets:** with `bwrap`, a directory with a Unix socket in `sandbox_allow_write` lets the command use the service behind it. Some services can control the whole machine, such as Docker and the system libvirt daemon, and give the command a way out of the sandbox. `landlock` doesn't allow connections to Unix sockets.

### Reading only listed paths

Hiding credentials one path at a time can't cover the ones it doesn't know about. Set `sandbox_readable` to turn the default around, so the command can read only what is listed:

```toml
[proxy]
sandbox = true
sandbox_readable = ["~/.local/share/mise", "~/.cargo", "~/.gitconfig"]
```

With `sandbox_readable` set, the command can read:

- the paths it lists,
- the working directory, `sandbox_allow_write` and `sandbox_allow_read` paths, and temporary files,
- system directories that programs need to run: `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/opt`, `/nix`, and `/sys` on Linux, and `/System`, `/usr`, `/bin`, `/sbin`, `/Library`, `/Applications`, `/opt`, `/etc`, `/dev`, `/private/tmp`, your own temporary directory (`$TMPDIR`), and a few files under `/private/var` on macOS. The rest of `/private/var/folders`, which holds your caches, is unreadable.

Everything else, including the rest of your home directory and other mounted drives, is unreadable. On Linux, `/tmp` and `/run` stay hidden as usual, so fnox refuses a listed path inside them unless it is in the working directory or `sandbox_allow_write`. `sandbox_readable = []` leaves only the defaults above. The paths the sandbox hides are still hidden inside listed ones: listing `~` doesn't expose `~/.ssh` or the fnox config. Use `sandbox_allow_read` to unhide one of those.

Tools installed in your home directory, such as by mise, rustup, or a language's package manager, need their directories listed, or the command can't run them. Listed paths are resolved through symlinks: if a listed path leads into an unlisted directory, list that directory too. Symlinks on the way to a listed path, such as `/home` linking to `/var/home`, keep working. Listing `/` is the same as leaving `sandbox_readable` unset.

How unlisted paths look differs by sandbox:

- **`bwrap`** builds a filesystem out of the readable paths alone, so everything else doesn't exist. A path that only reaches a listed one through an unlisted directory, such as `unlisted/../listed`, doesn't resolve either.
- **`landlock`** and **macOS** leave unlisted paths in place but deny reading or listing them. The command can still find out whether a path exists.

### The macOS Keychain

On macOS, many tools keep their tokens in the Keychain rather than in a file, including `gh` and `glab`. The sandbox blocks it: the command can't read or save items, and can't read the files in `~/Library/Keychains`. fnox resolves secrets outside the sandbox, so the [`keychain` provider](/providers/keychain) still works.

A `sandbox_allow_read` entry that covers `~/Library/Keychains`, such as `~/Library`, makes those files readable again, including item names and accounts. It does not let the command read the items' secrets.

This also affects commands you want to use the Keychain:

- A tool that signs in with a Keychain item, such as a coding agent with a subscription login or `git` with `credential.helper = osxkeychain`, appears signed out. Where possible, give it a placeholder through a [proxy rule](#write-rules) instead.
- A command that tries to save to the Keychain can stop and wait on a macOS keychain prompt.
- Code signing with `codesign` can't use identities in your keychains.
- A program that lists the system's trusted root certificates itself gets an error. Verifying HTTPS certificates still works, as do the CA variables fnox sets.

To let the command use the Keychain, including every item your user can read without a prompt:

```toml
[proxy]
sandbox = true
sandbox_allow_keychain = true
```

### Files your config names

The sandbox hides every file that your fnox config names and that holds credentials or secret values:

- the key files, databases, stores and configuration files of providers and leases, such as an age `key_file`, a KeePass `database`, a pass `store_dir` or a `kubeconfig`,
- the `file` of a `plain` provider and the `source` file of a secret,
- the files that `[files]` deploys.

If the command needs one of them, list it in `sandbox_allow_read`.

A provider's path must be a literal path. A secret reference is an error, because the sandbox can't tell which file to hide. So is a directory that contains the working directory.

fnox doesn't hide files it can't see in the config: ones named only by an environment variable, such as `GOOGLE_APPLICATION_CREDENTIALS`, or used by a command that the config runs. List those in `sandbox_deny_read`, or use [`sandbox_readable`](#reading-only-listed-paths) to list what may be read instead.

### Local ports

Local development often needs connections the sandbox refuses: an agent or test runner that starts its own server, or a plain-HTTP service on this machine such as Ollama. Both settings are off by default:

```toml
[proxy]
sandbox = true
# the command may start its own servers and connect to them
sandbox_allow_loopback = true
# the command may connect to these services outside the sandbox
sandbox_allow_loopback_ports = [11434]
```

`sandbox_allow_loopback_ports` lets the command connect directly to services on those ports of this machine, without the proxy (on `127.0.0.1` on Linux; macOS also allows the machine's other addresses), so no `allow_domains` or `allow_private` entry is needed. `NO_PROXY` already names `127.0.0.1` and `localhost`. Whatever the service can do, the command can ask it to: a local forward proxy or a tunnel listed here gives it a way to the internet. With `bwrap`, fnox carries at most 128 of these connections at once and closes further ones.

What the settings do differs by sandbox:

| Sandbox    | `sandbox_allow_loopback`                                                                                             | `sandbox_allow_loopback_ports`                                                                                                                                     |
| ---------- | -------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `bwrap`    | Has no effect: the command already has a loopback interface of its own, which nothing outside the sandbox can reach. | fnox forwards each port into the sandbox. Ports below 1024 and `18099`, which the proxy uses there, are refused, and the command can't listen on a forwarded port. |
| macOS      | The command can listen on any port, and **connect to every service on this machine**.                                | The command can connect to those ports on any of this machine's addresses.                                                                                         |
| `landlock` | Not supported: fnox exits with an error.                                                                             | The command can connect to those ports on `127.0.0.1`.                                                                                                             |

On macOS, `sandbox-exec` can't tell the command's own servers from anyone else's, so allowing one allows all. It also can't limit who connects to the command: **other machines on your network can connect to a port the command listens on** and exchange data with it, unless a firewall stops them. Turn `sandbox_allow_loopback` on there only if you accept both.

### Requirements

| Platform                              | Needs                                                                   | How it works                                                                                                                                                                                                                     |
| ------------------------------------- | ----------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Linux                                 | [`bwrap`](https://github.com/containers/bubblewrap) and user namespaces | The command runs in new network, PID, and IPC namespaces. A small forwarder, `fnox sandbox-bridge`, exposes the proxy on `127.0.0.1` inside the sandbox.                                                                         |
| Linux, `sandbox_backend = "landlock"` | Linux 6.12 or later on x86_64 or aarch64                                | Landlock limits files, and a seccomp filter hands every connection to fnox. See [without user namespaces](#without-user-namespaces).                                                                                             |
| macOS                                 | `/usr/bin/sandbox-exec`                                                 | A generated seatbelt profile allows network access only to the proxy's loopback port and any [local ports](#local-ports), blocks launching apps with `open`, and blocks Apple Events, changes to app settings, and the Keychain. |
| Windows                               | not supported                                                           | `--sandbox` is an error.                                                                                                                                                                                                         |

fnox never falls back to running unsandboxed: if the tool is missing or the machine forbids user namespaces, `fnox proxy run` exits before it resolves any secret. Some distributions restrict unprivileged user namespaces (Ubuntu 24.04 does by default through AppArmor); allow `bwrap` there, relax the restriction, or use the `landlock` backend.

### Without user namespaces

Where user namespaces are unavailable, such as in a Docker container with Docker's default seccomp profile, the `landlock` backend sandboxes the command without them:

```toml
[proxy]
sandbox = true
sandbox_backend = "landlock"
```

Or for one run: `fnox proxy run --sandbox-backend landlock -- node agent.js`. It needs Linux 6.12 or later (Landlock ABI 6) on x86_64 or aarch64 and no extra tools. macOS ignores the setting.

Instead of namespaces, the command is confined with two kernel features any process may use:

- **Landlock** limits its files to the same hidden and read-only paths as above. `/tmp` and `/run` are hidden too, apart from a working directory inside them that `sandbox_deny_read` doesn't cover, and so is `/dev`, apart from standard devices such as `/dev/null` and `/dev/urandom` and the terminal the command was started in, and any [devices you list](#devices-such-as-the-gpu). The command gets a private temporary directory through `TMPDIR`, `TMP`, and `TEMP`.
- **A seccomp filter** stops every `connect()` and asks fnox. fnox makes a connection to the proxy itself and gives the command that socket; every other destination, including Unix sockets and local ports not in `sandbox_allow_loopback_ports`, fails with `EACCES`. The command can't create UDP, raw, or packet sockets, can't listen on a port, and can't use io_uring.

It differs from `bwrap` in a few ways:

- **The working directory is read-only.** Landlock can only grant access, so it can't let the command write the working directory while keeping `fnox.toml` or `.git/hooks` inside it out of reach. List the directories the command should write, such as a build output directory, in `sandbox_allow_write`, and create them before the run: a listed path that doesn't exist yet is skipped, and the command can't create it in the read-only working directory. fnox refuses to start if a `sandbox_allow_write` path contains, or lies inside, a path that must stay hidden or read-only, or is in `/dev`.
- **Other processes stay visible.** The command can list other processes and read their command lines in `/proc`, but Landlock stops it from signalling or tracing anything outside the sandbox, fnox included, and from reaching abstract Unix sockets created outside it.
- **The command can't open new terminals.** Its own terminal keeps working, but every other terminal in `/dev/pts` is out of reach, including ones it creates, so tools that open a pseudo-terminal, such as `script`, `expect`, or a pty library, fail with `EACCES`.
- **Hidden directories can be listed.** The command can see the names of files in a hidden directory, such as `~/.ssh`, but can't read them. A file created after the command starts, directly in a directory that also holds a hidden path, isn't readable until the next run. A path that the sandbox hides counts even if it doesn't exist yet, so this always applies to your home directory, the working directory, and the directories above it. It doesn't apply to their subdirectories that hold nothing to hide, or to `sandbox_allow_write` paths.
- **Only standard input, output, and error are passed on.** Other file descriptors fnox inherits are closed when the command starts, because a file opened before the sandbox keeps its access.
- **Leftover processes are stopped.** When the command exits, fnox stops any process it left running in the background. It keeps trying for up to 5 seconds; if some are still running after that, fnox exits with an error instead of the command's status.
- **fnox must be able to read the command's memory** to see where it connects. With `kernel.yama.ptrace_scope` at 2 or 3, the sandbox fails to start.
- **fnox needs the seccomp listener.** The kernel allows a process only one, so the sandbox fails to start where something else already holds it, as the Sysbox container runtime does. Use `bwrap` there if it can create user namespaces.

Like `bwrap`, it fails before any secret is resolved if the kernel can't run it.

### Limits

- The sandbox starts a new session on Linux so the command can't inject keystrokes into your terminal. Interactive programs still read and write the terminal, but Ctrl-C reaches fnox rather than the command, and fnox stops it.
- On macOS the sandbox cannot hide other processes, and blocks only some Mach services: those of the [Keychain](#the-macos-keychain) and of app settings. `sandbox-exec` is deprecated by Apple but still works. fnox keeps `deny_inspection` on its own memory.
- On macOS the profile blocks four ways to get something run outside the sandbox:
  - Queuing input in the parent terminal with `TIOCSTI`. Ordinary interactive input and output still work.
  - `open`, because an app it launched would run there.
  - Apple Events, such as `osascript -e 'tell application "Terminal" to do script "..."'`. Otherwise, if you ever allowed your terminal to control that app, the command could do so too, without a prompt. AppleScript that doesn't control another app still works.
  - Changes to app settings with `defaults write` or by a program that saves its own, because they could change what an app runs later, such as the shell of a terminal. Programs can still read settings from files that the sandbox doesn't hide. This doesn't protect settings files in a directory that the command may write, so don't run it in your home directory or list `~/Library` in `sandbox_allow_write`.
- With `bwrap`, a protected file that is created or replaced while the command runs is exposed for a moment. See [editing files during a run](#editing-files-during-a-run).
- The command can still do whatever your rules allow: the sandbox limits where credentials can go, not what an allowed request says.
- A kernel or sandbox vulnerability is out of scope, as is a command that tricks you into running something outside the sandbox later, such as editing a project file you then execute, or [creating a repository](#repositories-that-the-command-creates) that your Git then uses.

### Editing files during a run

You can edit `fnox.toml` and other hidden files while a sandboxed command runs. Programs that write to the existing file, as `fnox set` does with `fnox.toml`, never expose it. Many programs, such as `sed -i`, `git checkout` and some editors, put a new file in its place instead. What that does depends on the sandbox:

- **Linux `bwrap`** hides a file by mounting over it, and Linux drops that mount when the file is replaced. fnox watches for this and hides the new file, usually within a few milliseconds. It also makes a replaced `.git` read-only again, and if a hidden file is removed from a directory the command can write, puts an empty placeholder there after a second. If fnox can't protect a path, such as when a symlink replaced the file or the kernel is older than Linux 5.12, it stops the command. It also does that when the file's whole directory is removed for more than a second, as the command could otherwise create both, so switch to a branch without that directory only between runs.
- **Linux `landlock`** never gives the command access to a new file that takes a hidden file's place. A file that the command could already read stays readable if you rename it over a hidden one.
- **macOS** blocks the path, whatever file is there.

With `bwrap`, a command that keeps trying to open the file can succeed in the moment before fnox hides it again. It can then read the new contents, or change them, and a file it managed to open stays open to it. The temporary and backup copies that some programs write next to a file, under another name, aren't hidden at all, with `bwrap` or on macOS. If you don't trust the command that far, change `fnox.toml` with `fnox set`, stop the command before you edit the files, or use the `landlock` backend. For a secret with a [`source` file](/guide/config-files#source-files), `fnox set` replaces that file, so its new contents are exposed for that moment too; they are ciphertext if the secret's provider encrypts.

The paths the sandbox hides stay hidden if they don't exist yet when the command starts, such as a `~/.netrc` that `heroku login` creates in another terminal. macOS blocks the path, and `landlock` never gives the command access to the new file. `bwrap` hides it once it appears, usually within a few milliseconds, and leaves no placeholder in your home directory. As with a replaced file, the command can read it in the moment before that, and fnox stops the command if the path, or a directory on the way to it, is created as a symlink, as some dotfile managers do.

A hidden path can also be a symlink when the command starts, such as `~/.npmrc` linking to `~/dotfiles/npmrc`, or be reached through one, such as `~/.config` linking to `~/dotfiles/config`. The sandbox hides the file it leads to, and if something replaces the link with a file or directory, that is hidden as well. With `bwrap`, fnox stops the command if the link is changed to lead to something the sandbox doesn't hide, so switch dotfile generations between runs. To read a linked file in the sandbox, list either the link or its target in `sandbox_allow_read`.

If the link is in a directory that the command can write, such as a `fnox.toml` in the project that links to a shared one, the command can replace the link itself with `bwrap` and `landlock`. `bwrap` still hides what takes the link's place, but `landlock` can't hide anything inside a `sandbox_allow_write` directory. On macOS, the command can't change the link, or a link to a directory on the way to a hidden path.

### Isolating an agent without the sandbox

If you can't use `--sandbox`, an isolated environment has to do three things:

1. **Keep your credentials out of reach.** Don't mount `~/.config/fnox`, your age keys, or provider credentials such as `~/.aws`, `~/.config/op`, or the keychain. Don't install the `fnox` binary inside it, so the agent can't run `fnox get`.
2. **Block direct network access.** Without this, a client that ignores the proxy variables can connect straight to the internet.
3. **Leave a route to the proxy.** The proxy listens on `127.0.0.1` and accepts only loopback clients, so the isolated process must share the host's loopback interface or reach it through a forwarder you run on the host. It also needs read access to the CA file named by `SSL_CERT_FILE`. Sharing loopback doesn't expose your other local services through the proxy: it refuses loopback and private destinations unless `allow_private` lists them.

The environment variables set by `fnox proxy run` have to cross the boundary too. With Docker, for example, forward them by name (`-e HTTPS_PROXY -e SSL_CERT_FILE`) and mount the CA file read-only at the same path. fnox doesn't ship an isolation wrapper, so verify your setup with the audit-line check above, and confirm that a request made without the proxy fails.

With `audit = true` (the default), fnox logs each request's method, domain, path, and which secret or lease was injected (a lease as `lease:<name>`), and each refused request with its reason. It never logs headers, bodies, or values.

#### GitLab CI with the Docker executor

Docker's default seccomp profile can block Bubblewrap from creating namespaces even when the runner host allows unprivileged user namespaces. The [`landlock` backend](#without-user-namespaces) can work there without changes to the runner if the runner's kernel is Linux 6.12 or later with Landlock enabled, and `kernel.yama.ptrace_scope` on the host is 0 or 1. fnox checks both before it resolves any secret and exits with an error if either is missing. In that case, or if the kernel is older, the runner administrator can provide the isolation instead:

1. **Run fnox in a trusted launcher.** Have `fnox proxy run --no-sandbox` start a trusted wrapper that launches the review agent in a separate container. Keep provider credentials, fnox config, and GitLab job credentials in the trusted environment. Give the agent only the input files it needs, and keep the Docker socket and credential directories out of its mounts.
2. **Give the agent one reachable endpoint.** Have the runner enforce a default-deny network policy for the agent container, with an exception for a TCP forwarder on a private interface facing the agent. Run the forwarder in the same network namespace as fnox and point it at fnox's loopback listener. The trusted side needs its own outbound access for proxied requests. GitLab's [per-job bridge network](https://docs.gitlab.com/runner/executors/docker/#create-a-network-for-each-job) gives jobs separate networks, but the runner still needs to block direct egress from the agent, including external DNS, and access to unrelated runner or service endpoints.
3. **Pass the proxy settings explicitly.** In the wrapper, replace the host and port in the proxy URL with the forwarder's address and port, preserving the generated username and password. Pass that URL in the proxy environment variables your client uses and pass the placeholder values for the configured rules. Mount the CA certificate file named by `SSL_CERT_FILE` read-only and set the client's CA variable to the path inside the agent container. Keep the authenticated proxy URL out of CI logs.

Enable the [audit log](/guide/audit) in the trusted launcher with `FNOX_AUDIT=on`. From inside the agent container, send a request that matches a proxy rule, then run `fnox audit --command proxy` in the trusted environment to check for the expected injection. With the audit log off, look for the proxy's audit lines on the launcher's stderr. Then repeat the request with a client that ignores the proxy settings and confirm that a direct connection to a known reachable external IP fails. Also check that the agent cannot reach other runner or service endpoints or resolve external DNS names directly.

## See also

- [Credential proxy over SSH](/guide/remote-proxy): keep the proxy here and run the command on another machine.
- [Shared credential proxy](/guide/shared-proxy): keep one proxy running for Git and `gh` on other machines.
- [MCP server](/guide/mcp): let an agent fetch secrets or run commands through MCP.
- [`fnox proxy` reference](/cli/proxy): `run`, `ssh`, `rules`, `serve`, `relay`, and `accept`.
- [Configuration reference](/reference/configuration#proxy): every proxy field.
