---
description: "Read secrets on a remote host from the password manager and keys on your own machine, over an SSH forwarded socket, without copying a token or cache to the remote."
---

# Forwarding over SSH

`fnox forward serve` lets a host you SSH into read secrets that are resolved on your own machine, much as `ssh -A` lets it use your SSH keys. Your password manager, keys, and approval prompts stay local. The remote needs no provider CLI, token, or synced copy. Linux, macOS, FreeBSD, and OpenBSD only.

## List what may be forwarded

Use the same config on both hosts, usually the project's `fnox.toml`:

```toml
[forward]
secrets = ["GITHUB_TOKEN"]

[providers.op]
type = "1password"
vault = "Engineering"

[secrets]
GITHUB_TOKEN = { provider = "op", value = "GitHub/token" }
```

Nothing is forwarded unless it is listed. Each side reads the list for itself:

- the serving host answers only for the names in **its** list;
- the remote asks the serving host for the names in **its** list, and resolves every other secret itself.

The remote's config must still declare its providers, as a shared config does, even though forwarded secrets don't use them there.

A listed secret needs a `value` (or a synced copy) on the remote. Secrets that only have a `default` or come from the environment stay local, and [lease](/guide/leases) credentials are not forwarded.

## Connect

On your machine, in the project directory:

```sh
fnox forward serve
```

It prints the socket it listens on and keeps running until you stop it. In another terminal, forward that socket to a path on the remote, then point fnox at it there:

```sh
ssh -R /home/me/.fnox-forward.sock:/path/printed/by/serve devbox
```

```sh
# on devbox
export FNOX_FORWARD_SOCK=/home/me/.fnox-forward.sock
fnox exec -- ./deploy
```

Both paths in `-R` must be absolute. sshd leaves the remote socket file behind when the connection ends, and refuses to replace it on the next one unless its config has:

```text
# /etc/ssh/sshd_config on the remote
StreamLocalBindUnlink yes
```

Without that setting, delete the file on the remote before reconnecting.

To make it the default for one host, in `~/.ssh/config` on your machine:

```text
Host devbox
  RemoteForward /home/me/.fnox-forward.sock /path/printed/by/serve
```

Use `fnox forward serve --socket PATH` to choose the local path yourself. Put it in a directory only you can write to.

## What happens on each read

The remote sends the secret names. The serving host resolves them with the config and profile `forward serve` started with, prints the names in its terminal, and returns the values. Provider prompts, such as 1Password approval or a YubiKey PIN, appear on your machine.

The serving host's definition of a name wins: the remote's `provider`, `value`, and `json_path` for a forwarded secret are not used. Run `forward serve` from the project, and with the profile, whose values you mean to share. Restart it after changing `[forward]`.

When the serving host can't be reached or refuses a name, the secret fails like any [provider error](/guide/missing-secrets) from its own provider would, and a `default` is used if it has one. A provider setting that names a forwarded secret, such as `token = { secret = "VAULT_TOKEN" }`, reads it from the serving host too.

[`fnox sync`](/guide/sync) and `fnox reencrypt` never use forwarding. They read from the secret's own provider, so run them on a host that has it.

## Security

While the socket is forwarded, any process on the remote running as you (and root there) can read every listed secret, as with `ssh -A`. So:

- list only what the remote needs, and forward only to hosts you trust;
- stop `forward serve` when you are done.

The remote can send names and nothing else. It cannot choose a directory, config, profile, or environment on your machine, store anything, or read a name that is not listed.

`forward serve` does not use the [daemon](/guide/daemon): each request is resolved from the providers, so one that asks for approval asks every time. A [synced copy](/guide/sync) on your machine avoids repeat vault calls. The remote never puts forwarded values in a daemon, and holds them only as any read does, so `as_file` secrets become temporary files.

With [auditing](/guide/audit) on, your machine records these reads with the command `forward`.

::: danger Don't forward the daemon socket
The [daemon](/guide/daemon) socket is only for your own machine. Its clients choose the working directory, config, and environment the daemon resolves with, and can write to its cache. Forward only the `forward serve` socket.
:::

## See also

- [`fnox forward` reference](/cli/forward)
- [Configuration reference](/reference/configuration#forward)
