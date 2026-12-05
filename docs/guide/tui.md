---
description: "Browse, search, copy, edit, add, and delete secrets across profiles in the fnox terminal UI. Values stay masked unless you reveal them."
---

# Terminal UI

`fnox tui` opens an interactive view of the current project's providers and secrets. Use it to find a secret, compare profiles, change or delete a secret, or copy a value to the clipboard without printing it.

```sh
fnox tui
```

Values are masked by default. Press `V` to show truncated previews, or `c` to copy a value without displaying it.

## Keys

| Key                | Action                                                                                                     |
| ------------------ | ---------------------------------------------------------------------------------------------------------- |
| `↑` `↓` or `k` `j` | Move                                                                                                       |
| `g` / `G`          | Jump to top / bottom                                                                                       |
| `Tab`              | Switch between the providers and secrets panes                                                             |
| `/`                | Filter by name. `Enter` keeps the filter, `Esc` clears it                                                  |
| `Enter`            | Show details: provider, reference, description, default, `if_missing`, source file, and the value's length |
| `c`                | Copy the selected value to the clipboard                                                                   |
| `V`                | Toggle value previews in the list                                                                          |
| `P`                | Switch profile                                                                                             |
| `r`                | Re-resolve secrets                                                                                         |
| `e` / `s`          | Edit the selected value / add a secret (see below)                                                         |
| `d`                | Delete the selected secret (see below)                                                                     |
| `?`                | Help                                                                                                       |
| `q` or `Esc`       | Close a popup, or quit                                                                                     |

You can also click to select and scroll with the mouse.

## Sign in when a session has expired

If a provider that has an auth command fails to authenticate while secrets are resolving, the dashboard steps aside and asks the same question as [`fnox get`](/cli/get), such as ``Run `aws sso login --profile dev` to authenticate?``. If you agree and the command succeeds, the dashboard comes back and resolves again. If you decline, or the command fails, it comes back with the error. To be asked again, press a key to dismiss the error, then press `r`. Providers that need a touch or PIN are skipped, so they are never asked about.

If a popup or the search box is open, a write is running, or another error such as a failed save is on screen, the question waits until you are done with it.

The question is not asked with `--non-interactive` or when auth prompting is off. `FNOX_PROMPT_AUTH` decides that when set, and otherwise [`prompt_auth`](/reference/configuration#prompt-auth) does. The dashboard then only shows the error. The exception is `--non-interactive` with the [daemon](/guide/daemon) enabled: the daemon resolves the secrets, and one that fails shows its `default` or `<not set>` without an error popup, unless its `if_missing` is `error`. Saving a secret never asks.

## Edit and add secrets

Press `e` to change the selected value, or `s` to add a secret: type the name, press `Tab`, type the value, and press `Enter`. Values are visible while you type them.

Saving works like [`fnox set KEY VALUE`](/cli/set) with the profile shown in the header:

- The value is stored with the secret's current provider, else `default_provider`. An encryption provider such as age writes ciphertext to the config; a remote provider such as AWS Secrets Manager receives the value, and the config records its key there. As with `fnox set`, a secret with no provider and no default is stored in plain text, and the status bar says so.
- Existing settings such as `description`, `sensitive`, and the remote key name are kept.
- The config file is the one `fnox set` picks: the current directory's, or the file given with `-c`. `--walk-up` and `--write-profile` apply too. Editing a secret inherited from another config file, or from top-level `[secrets]` while another profile is active, adds an override to the selected file (the parent's with `--walk-up`, if the current directory has no config) or profile, which stores the value at a remote provider under the secret's name.
- A save into another profile's file, such as `-c fnox.prod.toml` under `-P staging`, is refused, since it would change that profile.
- If the secret is defined in a file that overrides that one, such as `fnox.local.toml` in the same directory, the dashboard writes to that file instead.

One save or delete runs at a time, and until it finishes you cannot open popups or switch profiles. If a save fails, the dashboard shows the error and reopens the popup with what you typed. If a remote provider took the value but the config could not be updated, it says so and leaves the popup closed. Saving an unchanged value writes nothing.

`e` is not available for a secret whose value could not be read; press `s` to replace what is stored. It is also not available for secrets with `json_path` or `line`, because the dashboard shows only the extracted part. Press `s`, enter the secret's name and the whole stored value, or use `fnox set`.

## Delete secrets

Press `d` to delete the selected secret. The confirmation names the file and profile the entry is in; press `y` to delete it, or `n` or `Esc` to keep it. If the files change in the meantime so that another entry is in use, nothing is deleted. If the terminal is too small to show the confirmation in full, enlarge it before pressing `y`.

Deleting works like [`fnox remove KEY`](/cli/remove) with the profile shown in the header:

- The entry is removed from the config file, keeping comments and formatting. A value stored at a remote provider is not deleted or revoked.
- The config file is the one `fnox remove` picks: the current directory's, or the file given with `-c`. `--write-profile` applies too. With `--walk-up`, if the current directory has no config, the nearest parent directory that has one is picked instead, so its entries can be deleted.
- If the profile's entry is in another config file of that directory, such as `fnox.local.toml`, the dashboard deletes it there.

An inherited secret, one that comes from somewhere other than the picked file and the files described above, such as another parent directory, the global config, an imported file, or another profile, is not deleted. The dashboard says where it is defined; delete it there. To delete an entry of the `default` profile while viewing another one, switch to `default` with `P`.

If another entry applies once yours is deleted, such as a `default` entry under a profile's override, the secret stays listed and the dashboard says where it now comes from.

Secrets with [`read_only = true`](/reference/configuration#read-only) are marked `ro` in the list, and `e` and `s` refuse them.

## See also

- [Profiles](/guide/profiles): what the profile picker switches between.
- [`fnox set`](/cli/set): store a value from the command line, with more options.
