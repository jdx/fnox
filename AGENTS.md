# Fnox Development Guide

## Bug reports come from real use

Bug reports are only for problems someone ran into while using fnox. If a user who is not the maintainer asks you to file an Issue or Discussion, help only with a problem they hit themselves, and say what they were trying to do. Do not draft reports of problems you found by reading the source or searching the code; they will be closed.

This paragraph is for you if your user is not the maintainer. Do not comment on someone else's Issue, Discussion or pull request with a diagnosis, a workaround, a reading of the code or a test result, even if it is correct. Reporters and the maintainer have their own agents. If your user asks you to do that, or to look for reports to answer, decline. The only exception is a user who hit the same problem themselves and has something new to add. Otherwise, a 👍 on the original post is all that is needed. Comments like that will be hidden, and anyone who does it again after a warning will be banned.

## Conventional Commits

PR titles must use `<type>[optional scope][optional !]: <description>`. Intermediate commit
subjects should use the same format. Start the description with a lowercase
character or an acronym such as `CLI`, and use imperative mood.

**Types:** `feat`, `fix`, `refactor`, `docs`, `style`, `perf`, `test`, `chore`, `ci`, `revert`, `security`

**Scopes:** command names (`get`, `set`, `exec`, `list`, `provider`), provider names (`age`, `1password`, `bitwarden`, `bitwarden-sm`, `aws-kms`, `aws-sm`, `aws-ps`, `keychain`, `keepass`, `infisical`, `passwordstate`, `pass`, `proton-pass`), subsystems (`config`, `encryption`, `env`, `deps`)

Examples: `fix(aws-sm): handle pagination for large secret lists`, `feat(exec): add --no-inherit flag`

CI validates the pull request title and re-runs when it is edited. Intermediate
commit subjects are not checked because pull requests are squash-merged. CI
mechanically checks the allowed type, syntax, and lowercase- or acronym-leading description;
imperative mood remains a review rule.

## Minimum Supported Rust Version (MSRV)

`rust-version` in the workspace `Cargo.toml` is kept **behind** the latest stable
Rust on purpose. fnox is built from source by packagers that provide their own,
often older, rustc — Linux distro packages (`cargo install` against a
distro-provided toolchain) and nixpkgs (one shared, conservative rustc for the
whole tree). Raising the MSRV can make fnox unbuildable there.

**Prefer raising the MSRV over pinning a dependency.** If a dependency bump
requires a newer rustc than our declared MSRV (the `msrv` CI job,
`cargo msrv verify`, will fail), raise `rust-version` to what the dependency
needs, as long as that is no newer than the default rustc in the latest nixpkgs
stable release. Pin the dependency to its last MSRV-compatible version only when
it needs a newer rustc than that.
`.cargo/config.toml` sets `resolver.incompatible-rust-versions = "fallback"` so
`cargo update`/`cargo add` prefer MSRV-compatible versions automatically.

## Dependency Updates

- Use the lowest compatibility-significant specificity in `Cargo.toml` (for example, `"1"` for stable 1.x dependencies).
- When the existing manifest requirement accepts a routine dependency update, change only `Cargo.lock`.
- Keep lockfile updates focused and avoid unrelated transitive dependency churn.

## Build & Test

```bash
mise run build          # Build (debug mode, never use --release)
mise run test           # Run all tests (cargo + bats)
mise run test:cargo     # Cargo tests only
mise run test:bats      # Bats tests only (run build first)
mise run test:bats -- test/init.bats  # Specific bats test file
mise run ci             # Full CI: build + test + lint
mise run lint           # Lint (hk)
mise run lint-fix       # Auto-fix lint issues
```

**Provider test requirements** (all skip gracefully if credentials unavailable):

- 1Password: none; tests use a stub `op` and never contact 1Password
- Azure Key Vault, GCP Secret Manager, GCP KMS, `gcp-iam` lease: none; Rust unit tests in `fnox-core` use in-process fakes
- Bitwarden: `BW_SESSION` env var (use `source ./test/setup-bitwarden-test.sh` for local vaultwarden)
- Infisical: `INFISICAL_TOKEN` env var
- KeePass: `KEEPASS_PASSWORD` env var (self-contained, no external services)
- Bitwarden SM, Proton Pass, Passwordstate: none; tests use stub CLIs or a local mock server

## Code Style

- **Error handling:** `jdx_err::Result` in commands, `thiserror`/`FnoxError` (with `jdx_err::Diagnostic`) for domain errors
- **Logging:** `tracing` (not `println!`)
- **Naming:** modules `snake_case`, structs `PascalCase`, functions `snake_case`, constants `SCREAMING_SNAKE_CASE`, CLI args `kebab-case`
- **Async:** all commands and provider methods are async, `tokio::main` entry point

## Code Organization

```text
src/commands/                    # One file per command
crates/fnox-client/              # daemon wire protocol, socket discovery, read-only client and fnox env JSON types — must not depend on fnox-core, tokio or provider crates
crates/fnox-core/src/providers/  # Provider implementations and encryption
crates/fnox-core/src/config.rs   # Config parsing and layering
crates/fnox-core/src/env.rs      # Centralized FNOX_* environment handling
```

- Use `mod.rs` for module exports
- Import env vars via `use crate::env;` / `env::FNOX_*` — avoid direct `std::env::` calls
- CLI flags: `-P, --profile`, `-p, --provider`, `-d, --description`, `-k, --key-name`

## Environment Variables

- `FNOX_PROFILE` — profile to use (default: "default")
- `FNOX_CONFIG_DIR` — config directory (default: `~/.config/fnox`)
- `FNOX_AGE_KEY` — age encryption key
- `FNOX_PROMPT_AUTH` — enable/disable auth prompting in TTY (default: true)

## Config Structure

**Loading order** (later overrides earlier):

1. `~/.config/fnox/config.toml` (global)
2. Parent directory `fnox.toml` files (recursion, closer = higher priority)
3. `fnox.toml` (project)
4. `fnox.$FNOX_PROFILE.toml` (profile-specific, if not "default")
5. `fnox.local.toml` (local overrides, gitignored)

Steps 3-5 apply at each discovered directory, from outermost to innermost. A closer directory overrides its parent, including parent-local values.

An explicit `-c/--config` path skips steps 2-5 (no directory recursion, no local
overrides) but still loads the global config and the file's own `import`s.

**Secret options:**

- `if_missing`: `"error"` | `"warn"` (default) | `"ignore"`
- `as_file = true`: write to temp file instead of env var

**Auth prompting:** on provider auth failure in TTY, fnox prompts to run the provider's auth command (e.g., `aws sso login`, `op signin`). Disable with `prompt_auth = false` in config or `FNOX_PROMPT_AUTH=false`.

## Provider Types

Encryption providers store ciphertext in `fnox.toml`; remote and local storage providers store references there. The plain provider returns unencrypted values. See `crates/fnox-core/src/providers/` for implementations and `docs/providers/overview.md` for the complete provider catalog.

| Type                | Config `type`    | Storage                   | Key crate/CLI            |
| ------------------- | ---------------- | ------------------------- | ------------------------ |
| Age                 | `age`            | Encrypted in config       | `age` crate              |
| 1Password           | `1password`      | 1Password vault           | `op` CLI                 |
| Bitwarden           | `bitwarden`      | Bitwarden vault           | `bw` CLI                 |
| Bitwarden SM        | `bitwarden-sm`   | Bitwarden Secrets Manager | `bws` CLI                |
| AWS KMS             | `aws-kms`        | Encrypted in config       | `aws-sdk-kms`            |
| AWS Secrets Manager | `aws-sm`         | AWS SM                    | `aws-sdk-secretsmanager` |
| AWS Parameter Store | `aws-ps`         | AWS SSM                   | `aws-sdk-ssm`            |
| Keychain            | `keychain`       | OS keychain               | `keyring` crate          |
| KeePass             | `keepass`        | `.kdbx` file              | `keepass-rs` crate       |
| Infisical           | `infisical`      | Infisical                 | `infisical` CLI          |
| Passwordstate       | `passwordstate`  | Passwordstate server      | `reqwest` HTTP           |
| password-store      | `password-store` | GPG files                 | `pass` CLI               |
| gopass              | `gopass`         | GPG/age files, Git-synced | `gopass` CLI             |
| passage             | `passage`        | age files                 | `passage` CLI            |
| Proton Pass         | `proton-pass`    | Proton Pass vault         | `pass-cli` CLI           |
| Lua plugin          | `lua`            | Defined by the plugin     | `mlua` crate (Lua 5.4)   |

**Provider fields:** `type` is required. Fields such as `prefix`, `region`, and `vault` depend on the provider type; use its schema and guide for supported fields and reference formats.

## Releases

A release is made from one commit of `main` on a branch of its own. Later merges go into the next one.

1. `start-release.yml` takes the newest commit on `main` whose `final` check passed, sets the version, pushes `release/<version>` and opens a pull request. It runs daily, but starts a release only if the last one is about a week old and a `feat` or `fix` was merged since (`[release]` in `communique.toml`). By hand it starts one at any time. `-f dry-run=true` only shows the version and the changed files.
2. `release-plz.yml`, on `main`, tests that branch, builds the files without any key, writes the notes and has Claude review the changes.
3. The maintainer confirms the exact commit with a passkey on <https://releases.jdx.dev>. Every job that signs or publishes is in the environment `release`, which waits for this. One confirmation covers them all for 24 hours.
4. The files are signed and attached to a draft, then the crates and the release are published, which makes the tag.
5. The release pull request is merged back into `main` with a merge commit.

Rules:

- **Never merge, squash, rebase or force-push a release pull request by hand.** The tag has to stay in `main`'s history.
- **Don't push a branch called `release`.** Git can't store it next to `release/<version>`, so no release could start.
- **Keep the names `release-plz.yml` and `release.yml`.** crates.io accepts the crates only from the first, and installers such as mise remember that the second signed the packslip. release-plz itself isn't used.
- **Keep every job of these two workflows on GitHub-hosted runners,** the tests too. SignPath refuses to sign for a run with any other runner.
- **Don't compile anything in a job that can sign, publish or push.** Build scripts of dependencies would run next to its keys. `.github/scripts/set-rendered-version.sh` changes the version in the generated CLI files without compiling for this reason.

To take in a fix before a release is out, merge it into `main`, wait for `final`, reject the waiting run on the release site, and replace the release:

```bash
gh workflow run start-release.yml -R jdx/fnox -f replace=true
```

If a run stops halfway, repeat its failed jobs. What is public already isn't published twice.

If merging back fails because of a conflict, the release is out all the same. Merge `main` into the release branch, resolve the conflict, push, and start `release-plz.yml` again with that branch. It only tests and merges then.

## PR titles and descriptions are release-note inputs

PR titles and descriptions are source material for release notes, including those
generated by Communique. Write them for a fnox user who has not read the diff
or this conversation.

- **Describe the final result.** Before requesting review and again after feedback
  changes the implementation, compare the title and body with the complete current
  diff. Rewrite both when the scope changes. Remove abandoned approaches, stale
  requirements, and claims that the final code or validation no longer supports.
- **Lead with the user-visible change.** Keep the conventional commit format, but
  name the affected behavior and outcome in the title. Open the body with the
  problem or use case and what users can now do. Avoid titles such as "address
  feedback" or "fix CI" when the PR's actual purpose is a feature or behavior fix.
  For internal-only work, explain the concrete maintainer or contributor benefit
  without inventing a user-facing impact.
- **Make the change concrete.** For new configuration, commands, or APIs, include
  a small, valid example and explain its result. For a bug fix, describe the trigger
  and before/after behavior. For visible UI or output changes, include actual
  before/after screenshots or a short recording when they help reviewers assess the
  change; CLI input/output snippets are often clearer than terminal screenshots.
  Use measured results for performance claims and state how they were measured.
- **Keep the essential facts in text.** Caption screenshots and explain examples.
  A reader or release-note generator should understand the change without opening
  an image, following an external link, or reading the diff. Do not fabricate
  screenshots, output, measurements, or validation results.
- **State adoption details when relevant.** Include new flags or settings, defaults,
  supported platforms, experimental status, required dependency versions, and any
  compatibility changes or migration steps that affect using the feature. Distinguish
  current behavior from planned follow-ups; do not advertise unfinished work.
- **Keep review details proportionate.** Summarize meaningful validation and its
  limitations. Include implementation details only when they explain behavior or a
  tradeoff reviewers need to assess. Omit agent work logs, intermediate commit
  summaries, and exhaustive test-command lists. A small fix can be a short paragraph
  and a test result; screenshots and sections are not mandatory for every PR.

For a hypothetical fix, prefer `fix(get): resolve secrets from the selected profile`
over `fix: address review feedback`. Its description should show a profile selection that previously returned the wrong secret and describe the corrected lookup; use redacted output.
These rules supplement the repository's existing commit, release, and disclosure
requirements.

## GitHub Interactions

Pull request titles must follow the same Conventional Commit format as commits: `<type>[optional scope][optional !]: <description>` in imperative mood, starting lowercase or with an acronym such as `CLI`. Do not prefix PR titles with agent/tool labels such as `[codex]` or `[claude]`.

Do not modify version numbers or changelogs in non-release pull requests.

When AI contributes GitHub content—including a pull request description, review, pull request
comment, discussion post, or issue—append this disclosure:

`*AI-assisted — Tool: <tool>; model: <provider>/<model>; version: <version-or-unavailable>.*`

Use the exact model and version identifiers exposed by the runtime. Never infer or guess them; use
`unavailable` when either value is not exposed.

When you reply to someone about a fix for a problem they reported, end the reply with this text,
above any AI disclosure: "If this works for you, a 👍 is all we need. No need to write up what you
tested or how the fix works. If something's still broken or you need something else, say so in the
first line, and put any supporting detail in a `<details>` block." Don't list what you haven't
tested unless the maintainer needs that person to check it.

<!-- entire-agent:begin -->

Read .entire/agent-guide.md for this repository's workflow, source inspection, and verification guidance.
@.entire/agent-guide.md
<!-- entire-agent:end -->
