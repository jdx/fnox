---
description: "Encrypt secrets into fnox.toml with age recipients, SSH keys, or age plugins. Choose a decryption identity and share access with a team."
---

# age

The `age` provider encrypts values into `fnox.toml` with [age](https://age-encryption.org). Anyone with a matching identity (an age key, a supported SSH private key, or an age plugin identity) can decrypt them, offline and without a cloud account. `fnox set` writes new ciphertext.

|                     |                                                                 |
| ------------------- | --------------------------------------------------------------- |
| Config type         | `age`                                                           |
| Storage             | Encrypted in config                                             |
| Writes (`fnox set`) | Yes                                                             |
| Requires            | An age identity; `age-plugin-*` on `PATH` for plugin recipients |

## Quick start

The [quick start](/guide/quick-start) walks through a complete first setup. In short, generate a key with the age CLI and print its public recipient:

```sh
mkdir -p ~/.config/fnox
age-keygen -o ~/.config/fnox/age.txt
age-keygen -y ~/.config/fnox/age.txt
```

Add the recipient (it starts with `age1`) to `fnox.toml`. age 1.4 and later generate [post-quantum keys](#post-quantum-keys) by default, so the recipient starts with `age1pq1` and is about 2,000 characters long:

```toml
[providers.age]
type = "age"
recipients = ["age1..."]
```

Store a value through the hidden prompt, then use it:

```sh
fnox set DATABASE_URL --provider age
fnox provider test age
fnox exec -- npm start
```

`recipients` takes public keys only. Never paste a private key (`AGE-SECRET-KEY-...`) into it.

## Post-quantum keys

fnox supports age's hybrid ML-KEM-768 + X25519 keys: recipients that start with `age1pq1` and identities that start with `AGE-SECRET-KEY-PQ-1`. They need no plugin. `age-keygen` creates them by default from age 1.4; on age 1.3, pass `-pq`.

age does not allow post-quantum recipients to share a ciphertext with classic `age1...` X25519 or SSH recipients. If a provider's `recipients` include either, every key you add to it must be classic too:

```sh
age-keygen -pq=false -o ~/.config/fnox/age.txt
```

To move a provider to post-quantum keys:

1. Upgrade fnox everywhere that decrypts, including CI, to a version with post-quantum support. Older versions reject an identity file that holds a post-quantum key, even if the old key is still in it.
2. Everyone who decrypts, including CI, creates a post-quantum key and adds it to the identity fnox decrypts with on their machine, keeping the old one. The [lookup order](#set-decryption-key) determines which identity that is, and a selected [named identity](#multiple-identities) replaces the provider's `key_file`.

   For an unencrypted age identity file, append the new key to that file. The command shows the default path; replace it with yours:

   ```sh
   (echo; age-keygen -pq) >> ~/.config/fnox/age.txt
   ```

   Never append to a [passphrase-protected identity](#passphrase-protected-identity): the new key would sit outside the encryption. Decrypt it, add the key and encrypt the result again, replacing `identity.age` with your file's path:

   ```sh
   (
     old=$(age -d identity.age) &&
       new=$(age-keygen -pq) &&
       printf '%s\n' "$old" "$new" | age -p -o identity.new.age &&
       mv identity.new.age identity.age
   )
   ```

   If you supply the identity through `FNOX_AGE_KEY` or a provider reference (`identity`, or a named identity), update that value to hold both keys, one per line. An SSH private key can't hold a second key: create the post-quantum key in a separate file, and point fnox at it once you have the re-encrypted config.

3. Replace every entry in `recipients` with the matching `age1pq1...` public key.
4. Run `fnox reencrypt -p age` for the default profile, and `fnox reencrypt -P <profile> -p age` for each other profile that has age secrets. Then commit the changed config files.

Re-encrypting does not change ciphertext already in git history. Rotate any secret that must stay confidential against someone who has that history.

## Decryption identity {#set-decryption-key}

Encryption needs only the public recipients. To decrypt, fnox uses the first identity it finds, in this order:

1. `FNOX_AGE_KEY` (inline identity contents).
2. The provider's `identity` reference.
3. The provider's `key_file`.
4. The key-file setting (`FNOX_AGE_KEY_FILE` or the deprecated `--age-key-file` flag).
5. `age.txt` in the fnox configuration directory (`~/.config/fnox/age.txt` by default; see [`FNOX_CONFIG_DIR`](/reference/environment#fnox-config-dir)).

An exported `FNOX_AGE_KEY` overrides every provider-specific setting. `FNOX_AGE_KEY_FILE` is the opposite: it only applies when nothing above it is set, so a provider's `key_file` or `identity` wins over it. To try another key against a configured provider, use `FNOX_AGE_KEY` or a [named identity](#multiple-identities).

### Local development

Keep your key at the default path, or point the provider at it with `key_file`. To decrypt with an SSH key instead, set the key-file path:

```sh
export FNOX_AGE_KEY_FILE=~/.ssh/id_ed25519
```

### CI

Generate a dedicated key for CI, add its public recipient to `recipients`, run `fnox reencrypt -p age`, and store the private key in your CI secret store as `FNOX_AGE_KEY`:

```yaml
- name: Run tests with secrets
  env:
    FNOX_AGE_KEY: ${{ secrets.FNOX_AGE_KEY }}
  run: fnox exec -- npm test
```

See [CI/CD](/guide/ci) for non-interactive runs and pull requests from forks.

## Configuration

| Field              | Required | Default | Description                                                                                                                      |
| ------------------ | -------- | ------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `recipients`       | Yes      | None    | Keys to encrypt to (`age1...`, `ssh-ed25519`/`ssh-rsa` or plugin recipients), as an array or a [named table](#named-recipients). |
| `key_file`         | No       | None    | Path to an identity file: an age key, SSH private key, or plugin identity. Accepts `{ secret = "NAME" }`.                        |
| `identity`         | No       | None    | A `{ provider = "...", value = "..." }` reference that resolves to the identity contents through another provider.               |
| `identities`       | No       | None    | Table of named identity file paths or `identity`-style references; see [multiple identities](#multiple-identities).              |
| `default_identity` | No       | None    | Name from `identities` to decrypt with. `FNOX_AGE_IDENTITY` overrides it.                                                        |

`recipients` may be omitted from an entry with [`merge = true`](/guide/config-files#merge-providers), which takes them from another config file. That way a project can commit the recipients while each developer keeps `identity` in their global config.

Relative `key_file` paths are resolved from the config file that declares the provider. Paths beginning with `~` expand to your home directory, and absolute paths are used unchanged.

### Passphrase-protected identity

`key_file` can point to an identity encrypted with a passphrase, binary or armored. fnox detects it and prompts for the passphrase when it decrypts a secret. Encrypting needs only the public recipient, so it never prompts.

```sh
age-keygen | age -p -o identity.age
```

```toml
[providers.age]
type = "age"
recipients = ["age1..."]
key_file = "./identity.age"
```

The passphrase is asked for once per file in a single fnox run. fnox needs a terminal to ask: without one it fails, so decrypt the identity ahead of time and pass it in `FNOX_AGE_KEY`. The daemon does not cache the passphrase.

Every provider also accepts [`auth_command` and `daemon_cache`](/reference/configuration#provider-configuration).

Store the identity in another provider, such as the [OS keychain](/providers/keychain), so it never sits in a file:

```toml
[providers.keychain]
type = "keychain"
service = "fnox"

[providers.age]
type = "age"
recipients = ["age1..."]
identity = { provider = "keychain", value = "age-key" }
```

The `identity` reference cannot point at the age provider that uses it.

## How values are stored

`fnox set` encrypts the value to every recipient and stores the base64-encoded age file as the secret's `value`:

```toml
[secrets]
DATABASE_URL = { provider = "age", value = "YWdlLWVuY3J5cHRpb24ub3Jn..." } # ciphertext, abbreviated
```

The ciphertext is safe to commit. Typing a plaintext string into `value` by hand does not encrypt it; let `fnox set` generate the ciphertext.

`fnox reencrypt` and `fnox sync` encrypt each group of secrets with one shared key, which is itself encrypted to the recipients. Values in this form start with `fnox-age-batch-v1:`. Resolving them through `fnox exec` unlocks the shared key once, so a hardware-backed identity asks for one approval instead of one per secret. To consolidate separately encrypted values, including secrets added with `fnox set`, run:

```sh
fnox reencrypt --provider age
```

The command uses the provider's current recipients and preserves each secret's source file and profile. Decrypting the existing values during re-encryption can still require multiple hardware approvals. Key or `--filter` arguments consolidate only the selected secrets.

## SSH keys

Use an existing SSH public key as a recipient and the matching private key to decrypt. Supported key types are `ssh-ed25519` and `ssh-rsa`.

```toml
[providers.age]
type = "age"
recipients = [
  "ssh-ed25519 AAAAC3Nza... alice@example.com",
  "ssh-rsa AAAAB3Nza... bob@example.com",
]
```

Point fnox at the private key with `key_file` or `FNOX_AGE_KEY_FILE`.

::: warning Password-protected SSH keys
Password-protected SSH keys are not supported by this integration. Generate a dedicated age identity or use a supported age plugin instead of removing the passphrase from your SSH key.
:::

## Plugin support

Age plugins add hardware-backed and alternative identities, such as [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey) (YubiKey PIV) or [age-plugin-se](https://github.com/remko/age-plugin-se) (Apple Secure Enclave). fnox works with any [age plugin](https://github.com/FiloSottile/awesome-age#plugins): it runs the matching `age-plugin-<name>` binary from your `PATH` to encrypt and decrypt.

Plugin recipients usually carry the plugin name in their prefix (`age1yubikey1...`), though not always; current age-plugin-tpm releases produce `age1tag1...` recipients, for example.

```toml
[providers.age]
type = "age"
recipients = ["age1yubikey1..."]
key_file = "~/.config/fnox/yubikey-identity.txt"
```

Within one command, fnox decrypts each ciphertext once, so a PIN or touch prompt is not repeated when several secrets or providers share a value. Refer to each plugin's documentation for setup. [Syncing secrets locally](/guide/sync) has walkthroughs for Secure Enclave, YubiKey, TPM, and FIDO2 plugins.

## Multiple identities {#multiple-identities}

When one config is shared by machines that hold different keys, such as a separate YubiKey on each computer, name each identity file and choose one per machine:

```toml
[providers.age]
type = "age"
recipients = ["age1yubikey1...", "age1yubikey1...", "age1..."]
default_identity = "yk1"

[providers.age.identities]
yk1 = "~/.config/fnox/yk1-identity.txt"
yk2 = "~/.config/fnox/yk2-identity.txt"
recovery = "~/.config/fnox/recovery.txt"
```

Secrets are encrypted to every recipient, and each machine decrypts with the identity it selects. On a machine that uses the second YubiKey, set `FNOX_AGE_IDENTITY=yk2` in your shell configuration; it overrides `default_identity`. Naming an identity that is not in `identities` is an error. Paths resolve like `key_file`.

`FNOX_AGE_IDENTITY` applies to every age provider in the config, so each age provider that has secrets to read must define that name. To check that a spare key (such as `recovery`) decrypts a secret, set it for one command:

```sh
env -u FNOX_AGE_KEY -u FNOX_FORWARD_SOCK FNOX_AGE_IDENTITY=recovery fnox --no-daemon get MY_SECRET
```

`env -u FNOX_AGE_KEY` matters because an exported `FNOX_AGE_KEY` outranks a named identity, so the check would never use `recovery`. `-u FNOX_FORWARD_SOCK` stops a forwarded secret from being answered by the forwarding host. Use an age-encrypted secret without a `sync` cache and without a `default`: a secret with a sync cache resolves through its sync provider and never reads the age source, and a `default` lets `get` succeed even when decryption fails. Also pick a name that no active [lease](/guide/leases) produces, since `get` checks leases first and can return a cached lease value.

The daemon includes `FNOX_AGE_IDENTITY` in its cache key, so a value cached under another identity is not returned. A repeat read with the same identity can return a cached value without decrypting it, which is why the check above uses `--no-daemon`.

An entry can also be a `{ provider = "...", value = "..." }` reference, resolved like the [`identity` field](#configuration). This lets each machine unlock its age identity with its own [FIDO2](/providers/fido2) key, without PIV slots or age plugins:

```toml
[providers.fido2-yk1]
type = "fido2"
credential_id = "a1b2c3..."
salt = "d4e5f6..."
rp_id = "fnox.yk1"

[providers.fido2-yk2]
type = "fido2"
credential_id = "f6e5d4..."
salt = "c3b2a1..."
rp_id = "fnox.yk2"

[providers.age.identities]
yk1 = { provider = "fido2-yk1", value = "..." } # age identity encrypted by fido2-yk1
yk2 = { provider = "fido2-yk2", value = "..." }
recovery = "~/.config/fnox/recovery.age"
```

Only the selected entry is resolved, so a machine never touches the other YubiKeys. As with `identity`, an entry cannot point at the age provider that declares it.

A selected identity replaces `key_file`. `FNOX_AGE_KEY` still takes precedence over it, and the provider's `identity` reference is not used while a named identity is selected.

## Named recipients {#named-recipients}

`recipients` can also be a table that names each public key, which documents whose key it is without TOML comments:

```toml
[providers.age]
type = "age"

[providers.age.recipients]
desktop = "age1..."
laptop = "age1..."
recovery = "age1..."
```

Secrets are encrypted to every key in the table. The names are labels only: fnox does not use them to select anything, and renaming one does not require `fnox reencrypt`. The array form keeps working.

## Team workflow

Encrypt each secret to every teammate's public key. Anyone whose recipient was included can decrypt with their own private key.

1. Each person shares their public recipient:

   ```sh
   age-keygen -y ~/.config/fnox/age.txt   # age key
   cat ~/.ssh/id_ed25519.pub              # SSH key
   ```

2. List every recipient on the provider, named after whose key it is:

   ```toml
   [providers.age]
   type = "age"

   [providers.age.recipients]
   alice = "ssh-ed25519 AAAAC3Nza..."
   bob = "ssh-ed25519 AAAAC3Nza..."
   ci = "age1..."
   ```

3. Encrypt secrets with `fnox set KEY --provider age` and commit `fnox.toml`.

Each teammate decrypts with an identity from the [selection order](#set-decryption-key) above. See [Teams](/guide/teams) for onboarding and offboarding across providers.

### Adding a new team member

Adding a recipient does not update existing ciphertext. After adding the new public key to `recipients`, re-encrypt:

```sh
fnox reencrypt -p age --dry-run   # preview
fnox reencrypt -p age
```

`reencrypt` works on the selected profile. Repeat it for each profile that has age secrets, with `-f` to skip the confirmation:

```sh
fnox reencrypt -p age -P staging -f
fnox reencrypt -p age -P production -f
```

Commit the updated `fnox.toml`. The new member can decrypt after pulling.

### Removing a team member

Remove their recipient and run `fnox reencrypt` for each affected profile. Re-encryption cannot revoke access to old ciphertext in git history; rotate the underlying secret if that person's access must end.

## Troubleshooting

### `no identity matched any of the recipients`

Your identity does not match any recipient the value was encrypted to. Compare your public key with the provider's `recipients`, then ask a teammate who can decrypt to add you and run `fnox reencrypt`:

```sh
age-keygen -y ~/.config/fnox/age.txt
grep -A5 recipients fnox.toml
```

### Identity file not found

No identity was found in the [selection order](#set-decryption-key). Set `FNOX_AGE_KEY`, `key_file`, or `FNOX_AGE_KEY_FILE`, or create `age.txt` in the fnox configuration directory, and check that the file is readable.

### SSH key not working

Check that the key type is `ssh-ed25519` or `ssh-rsa`, that the path points at the private key (not the `.pub` file), and that the key is not password-protected.

### Age plugin not found

Plugin recipients and identities need the `age-plugin-<name>` binary on `PATH`. Run `which age-plugin-yubikey` (or the plugin you use) in the same shell as fnox.

## See also

- [Quick start](/guide/quick-start): create a key and store your first secret.
- [Teams](/guide/teams): onboard and offboard people across providers.
- [Syncing secrets locally](/guide/sync): cache remote secrets under a personal age key.
- [`fnox reencrypt`](/cli/reencrypt): re-encrypt after recipient changes.
