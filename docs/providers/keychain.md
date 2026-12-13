---
description: "Store secrets in the macOS Keychain, Windows Credential Manager, or Linux Secret Service, and use one to hold an age identity."
---

# OS keychain

The `keychain` provider stores values in your operating system's credential store. `fnox.toml` holds only the entry name; `fnox set` writes the value to the keychain.

|                     |                                                                                |
| ------------------- | ------------------------------------------------------------------------------ |
| Config type         | `keychain`                                                                     |
| Storage             | Local store                                                                    |
| Writes (`fnox set`) | Yes                                                                            |
| Requires            | macOS Keychain, Windows Credential Manager, or a Linux Secret Service on D-Bus |

On Linux, fnox talks to the Secret Service API directly over D-Bus, so you need a Secret Service implementation such as GNOME Keyring or KWallet running. No libsecret packages are required. macOS and Windows need no setup.

## Quick start

```toml
[providers.keychain]
type = "keychain"
service = "fnox"
```

```sh
fnox set GITHUB_TOKEN --provider keychain
fnox provider test keychain
fnox exec -- ./release.sh
```

On macOS, enable Touch ID protection for this provider with `touch_id = true`:

```toml
[providers.keychain]
type = "keychain"
service = "fnox"
touch_id = true
```

Protected items use a separate `service.touch-id` Keychain service. For each read, Fnox shows the invoking command, project path, and secret name in its approval window, then asks macOS to verify Touch ID. Long values are shortened: **Details** shows up to 80 characters of each, its copy buttons give the full command and project path, and the secret name stays shortened. The same authentication context authorizes the read.

When the item is read in order to resolve other secrets, **Details** also names them under **Needed for**. With an [age identity stored in the Keychain](/providers/age), for example, the secret shown is the identity entry and **Needed for** is the secret being decrypted:

```toml
[providers.age]
type = "age"
recipients = ["age1..."]
identity = { provider = "keychain", value = "age-key" }
```

The same applies when the item supplies something another secret's provider needs, such as a `FNOX_BW_SESSION` stored here: **Needed for** names the secrets being read with that session, followed by `FNOX_BW_SESSION` itself. If `fnox get` goes through the [daemon](/guide/daemon), the row can still name only the session.

Secrets encrypted together with a shared batch key, or stored with the same ciphertext, are opened by one read, so they are listed together. **Needed for** shows up to 320 characters; its copy button gives the longer list, which counts rather than names whatever exceeds 16 KiB. Like the command and project, the names come from the calling process and are marked unverified. This needs both the CLI and `Fnox.app` to be new enough; with an older one of either, the row is not shown. Canceling or failing authentication blocks access; there is no password fallback. Touch ID is macOS-only and prompts for every protected read.

The Homebrew formula and `cargo install` builds cannot use `touch_id = true`: they do not install `Fnox.app`, and the official helper does not work with a binary signed by anyone else. Use a release `fnox` with the helper described below.

Building fnox from source on macOS requires Node.js 22.18.0 or later (Node.js 23 requires 23.6.0 or later) and the macOS 26 SDK (Xcode 26+) to generate and compile the approval UI. Node.js 26 LTS is recommended as the current LTS release, but is not a strict requirement. The CLI and its Touch ID helper must be signed by the same Apple Developer ID team and use the same signing identifier. The helper uses `dev.jdx.fnox` by default; its identifier must also be the CLI's code-signing identifier. For a different explicit App ID, set `FNOX_TOUCH_ID_HELPER_IDENTIFIER` to that identifier when building the CLI and packaging the helper, and pass the same value to `codesign --identifier` when signing the CLI binary.

Apple's Data Protection Keychain requires a code-signing entitlement authorized by a provisioning profile inside an app-like bundle. A bare command-line executable cannot use biometric-protected Keychain items. Install the matching `Fnox.app` helper in `/Applications` or beside the CLI; Fnox runs the protected Keychain operation through that signed app executable. Official macOS releases publish the helper as a separate `fnox-touch-id-<target>.zip` asset; extract it and keep `Fnox.app` beside the CLI or move it to `/Applications`. Releases up to and including v1.50.0 did not include the helper, so `touch_id` does not work with those official binaries. Source builds need the same kind of profile and signing identity.

To create a helper for a source build, use Apple's Developer portal to create an explicit App ID and a Developer ID provisioning profile that authorizes its Keychain access group. Then package the compiled executable with that profile and your Developer ID Application identity:

```sh
.github/scripts/package-touch-id-app.sh \
  target/release/fnox \
  /path/to/Fnox.provisionprofile \
  "Developer ID Application: Your Name (TEAMID)" \
  target
```

Move `target/Fnox.app` to `/Applications` or leave it beside the `fnox` CLI. Without the provisioned helper, Touch ID operations fail with an Apple missing-entitlement error.

`fnox set` stores the entry under the secret's name and records that name in `fnox.toml`:

```toml
[secrets]
GITHUB_TOKEN = { provider = "keychain", value = "GITHUB_TOKEN" }
```

Use `--key-name` to choose a different entry name.

## Authentication

Access belongs to the current OS user and requires an unlocked credential store. macOS may show an access prompt for each keychain item. fnox reads entries one at a time so those prompts never overlap.

The provider needs a desktop session or an unlocked Secret Service, which CI runners and containers usually lack. Prefer [age](/providers/age) or a cloud provider there. You can provision one yourself; fnox's own Linux CI runs `gnome-keyring-daemon --unlock --components=secrets --daemonize`, but that means keeping the unlock password in CI. For `touch_id = true`, `fnox provider test` creates a temporary protected item, asks you to approve a read in Fnox's approval window, and removes the item after validation. This verifies actual protected Keychain access, not just biometric availability.

### Prompts after upgrading on macOS

::: warning
Homebrew and `cargo install` builds are ad-hoc signed, so macOS asks you to approve every keychain item again after each upgrade. Install with [mise](/guide/installation#mise-recommended) or a GitHub release binary to avoid this.
:::

macOS keeps a list of trusted applications on each keychain item and identifies each one by its code signature. "Always Allow" adds the app that is reading the item to that list. An ad-hoc signature is a hash of that exact build, so after an upgrade the new binary is not on the list and macOS prompts again, once per secret. With [shell integration](/guide/shell-integration) that can mean a dialog on every prompt until you approve them all.

Release binaries are signed with a stable Developer ID, so approvals survive upgrades. After switching, choose **Always Allow** once for each item; plain **Allow** only covers that read. This only concerns the approvals above: with `touch_id = true`, every protected read still asks for Touch ID, whichever build you run.

## Configuration

| Field      | Required | Default | Description                                                                                            |
| ---------- | -------- | ------- | ------------------------------------------------------------------------------------------------------ |
| `service`  | Yes      | None    | Service name for every entry; isolates fnox's entries from other applications.                         |
| `prefix`   | No       | None    | String prepended to each entry name. With `prefix = "myapp/"`, `api-key` is stored as `myapp/api-key`. |
| `touch_id` | No       | `false` | On macOS, require Touch ID for protected Keychain items.                                               |

`service` and `prefix` accept `{ secret = "NAME" }`. Every provider also accepts [`auth_command` and `daemon_cache`](/reference/configuration#provider-configuration).

## Reference formats

| `value`                            | Keychain entry read                        |
| ---------------------------------- | ------------------------------------------ |
| `api-key`                          | Service `service`, account `api-key`       |
| `api-key` with `prefix = "myapp/"` | Service `service`, account `myapp/api-key` |

The entry holds the value as a single string. On macOS it appears in Keychain Access under the service name; on Windows, in Credential Manager under Windows Credentials.

## Hold an age identity

The keychain works best for a few bootstrap secrets rather than every value. Store one age private key in the keychain and encrypt the rest with [age](/providers/age), so a project with many secrets touches the keychain once:

```toml
[providers.keychain]
type = "keychain"
service = "fnox"

[providers.age]
type = "age"
recipients = ["age1..."]
identity = { provider = "keychain", value = "age-key" }

[secrets]
DATABASE_URL = { provider = "age", value = "YWdl..." } # ciphertext, abbreviated
API_KEY = { provider = "age", value = "YWdl..." }      # ciphertext, abbreviated
```

To store the identity, run the command below and paste the `AGE-SECRET-KEY-1...` line from your key file at the hidden prompt:

```sh
fnox set AGE_IDENTITY --provider keychain --key-name age-key
```

Then delete the `AGE_IDENTITY` entry from `[secrets]`, or add `env = false` to it, so `fnox exec` does not export the private key to your commands. Losing the keychain item is recoverable from any machine that holds the same age identity.

Other good candidates are tokens that unlock remote providers, such as a 1Password service account token.

## Troubleshooting

### No OS keyring backend is available

On Linux, no Secret Service is reachable. Start one (for example `gnome-keyring-daemon --start --components=secrets`), and check that `DBUS_SESSION_BUS_ADDRESS` is set in the fnox process.

### Keychain is locked or access is denied

Unlock the login keychain or Secret Service collection, then accept the access prompt. `fnox provider test keychain` writes and reads an entry named `__fnox_test__` under the provider's `service` and `prefix`, then attempts to delete it. An existing entry with that name is overwritten, and if the delete fails the test value stays behind, so don't store anything under that name.

### Entry not found

The entry does not exist under this `service` (and `prefix`). Check the service and account name in Keychain Access, Credential Manager, or Seahorse, or store it again with `fnox set`.

## See also

- [age](/providers/age): encrypt the bulk of your secrets with a keychain-held identity.
- [Configuration files](/guide/config-files): keep machine-specific providers in `fnox.local.toml`.
- [1Password](/providers/1password): a shared password manager for teams.
