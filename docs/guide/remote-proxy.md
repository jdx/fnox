---
description: "Run a build or an agent on another machine over SSH while its credentials stay on yours: fnox keeps the credential proxy here and sandboxes the command there."
---

# Credential proxy over SSH

`fnox proxy ssh` runs a command on another machine and keeps the [credential proxy](/guide/proxy) on this one. The command there gets placeholders. Its HTTPS requests come back through the SSH connection to the proxy here, which checks them against your rules and adds the real credentials.

```sh
fnox proxy ssh buildbox --dir src/app -- cargo build
```

Use it when a build machine, or an agent working on one, needs to call an API or fetch private packages, but should not hold the credentials for them.

## Set it up

On your machine, write [proxy rules](/guide/proxy#write-rules) as for `fnox proxy run`:

```toml
[providers.op]
type = "1password"

[secrets]
GITHUB_TOKEN = { provider = "op", value = "GitHub/build-token", env = false }

[proxy]
allow_domains = ["index.crates.io", "static.crates.io"]

[[proxy.rules]]
secret = "GITHUB_TOKEN"
domain = "api.github.com"
methods = ["GET"]
paths = ["/repos/example/**"]
```

The other machine needs:

- **An SSH server you can log in to** with your usual `ssh` setup, which allows forwarding (`AllowStreamLocalForwarding`, on by default).
- **fnox,** the same version as yours. It needs no config, provider, or key there. If `ssh` doesn't find it, which is common for tools installed in your home directory, pass its path: `--remote-fnox '~/.local/bin/fnox'`.
- **The sandbox:** `bwrap` on Linux, or Linux 6.12 with `--sandbox-backend landlock`. macOS has what it needs. See [requirements](/guide/proxy#requirements).

Both machines must run Linux or macOS. Copy your files there first; fnox doesn't.

## Run a command

```sh
fnox proxy ssh buildbox --dir src/app -- cargo build
```

- **`buildbox`** is anything `ssh` accepts, such as a `Host` from `~/.ssh/config` or `me@buildbox`. Pass more options with `-o`, as in `-o Port=2222`.
- **`--dir`** is the directory on the other machine to run in. A relative path starts at your home directory there. The command can write to it, so choose the project and not your home directory. With `--sandbox-backend landlock` it is read-only, so a build can't create `target` there: create the output directory first and list it in `sandbox_allow_write`, as described [for that backend](/guide/proxy#without-user-namespaces).
- **The command** runs as given, without a shell. To use shell syntax, write `-- sh -c 'cargo build && cargo test'`.

Standard input, output, and error work as with `ssh`, and fnox exits with the command's exit status. The command gets no terminal, so full-screen programs don't work.

Each request is logged on your machine, on standard error or in the [audit log](/guide/audit).

## The sandbox

The command always runs in the [sandbox](/guide/proxy#sandbox), whether or not `[proxy]` sets `sandbox = true`. The forwarded proxy is its only way out. If the other machine can't provide the sandbox, fnox prints why and the command does not run.

The `sandbox_*` settings of your config apply on the other machine. `~` and relative paths are resolved there, and `sandbox_allow_loopback_ports` opens ports of that machine. For example, to let Cargo keep its download cache:

```toml
[proxy]
sandbox_allow_write = ["~/.cargo/registry"]
```

Check `sandbox_allow_loopback` before you run on a Mac. With `bwrap`, the default on Linux, it has no effect. On a Mac it lets the command **connect to every service on that machine**, and other machines on its network can connect to ports the command opens. See [local ports](/guide/proxy#local-ports).

If the other machine has a fnox config of its own, the command doesn't get the variables that config names, such as its secrets, and the sandbox hides its files and the [files it names](/guide/proxy#files-your-config-names), such as a provider's `key_file`. A credential file that only an environment variable there names stays readable, although the command doesn't get the variable. This covers every profile there, whichever one you use here. The exception is a profile whose only file is in another user's directory that you can't list. A config there that can't be read is an error, because fnox can't tell what to hide. A `sandbox_allow_read` path in your config is readable there even if it is one of those files.

`--no-sandbox` runs the command without it. The command still gets only placeholders, but it can use the other machine's network directly and read your files there.

## When something stops

| What happens                                 | Result                                                                                                                                                                                                 |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| The command ends                             | Processes it left running are stopped. fnox removes the session's files there, revokes the leases it minted, and exits with the command's status.                                                      |
| You press Ctrl-C, or fnox here is killed     | The command and its processes are stopped at once.                                                                                                                                                     |
| The network drops, or this machine sleeps    | The other machine stops the command after 5 seconds without an answer. fnox here gives up after about 6 seconds and exits with an error.                                                               |
| fnox on the other machine is killed outright | With `bwrap`, the command ends with it. With other sandboxes it can keep running, but without the proxy. The session's directory in `/tmp`, which holds the CA certificate and a socket, stays behind. |

On macOS, and with `--no-sandbox` there, a process that has moved to its own session and whose parent has exited isn't found and keeps running, without the proxy. fnox doesn't wait for it.

If fnox can't stop a process it did find, or can't check for them, it prints an error and exits with status 1, whatever the command's own status was.

If fnox here is killed outright, it can't revoke its leases. Use `fnox lease revoke` for those; see [leases](/guide/proxy#short-lived-credentials-from-a-lease).

## What the other machine gets

fnox sends these through the encrypted SSH connection, never on a command line:

- the placeholders and the names of their variables,
- the address and password of the proxy for this session,
- the public certificate of the proxy's certificate authority,
- the command, its directory, the sandbox settings, and the names of the active profiles.

The certificate and the forwarded socket are kept in a directory that only your user can enter, and removed when the command ends. The password and placeholders are only in memory, in the environment of the command.

Not sent: real values, your rules, your provider settings, and the names of other secrets. SSH agent forwarding is turned off for the connection, even if your SSH config enables it.

## What it does not protect against

**The other machine can use your credentials while the command runs, but it can't learn them.** The real value never leaves your machine except to the service a rule names. But these can make any request your rules allow, for as long as the session lasts:

- the command itself, and any code it runs, such as a build script,
- root on the other machine,
- anyone who gets the session's password, including programs running there as your user, which can read it from the command's environment.

They also see the responses to those requests. So write rules for only the domains, methods, and paths the command needs, and prefer a [short-lived lease](/guide/proxy#short-lived-credentials-from-a-lease) or a narrow token. The sandbox limits the command. It doesn't protect against root there, or against other programs.

Except with `bwrap`, the command reaches the proxy through a local port on the other machine, which its other users can connect to as well. Without the password they get nothing from it, but they can keep it busy and so stall the command's requests.

The proxy connects from your machine. A host in `allow_domains` or [`allow_private`](/guide/proxy#private-networks) is reached from your network, not from the other machine's.

### What isn't covered

The [limits](/guide/proxy#limits) of the credential proxy apply. In particular, these need the real credential on the other machine, so they don't work through it:

- **Git over SSH.** SSH remotes need your key. Use HTTPS instead: a token works with [the rule and credential helper](/guide/proxy#git-over-https) for `fnox proxy run`, set with `git -c` as shown there. The helper runs on the other machine, so it needs `gh`. Your own `GIT_CONFIG_*` variables aren't passed to the other machine. Public repositories need only their host in `allow_domains`.
- **Commit signing** with GPG or SSH keys.
- **AWS requests,** which are signed with the secret key instead of carrying it.
- **Credentials in a request body,** such as an OAuth token request.
- **Windows,** on either side: fnox has no sandbox there.

`fnox mcp` run by the command doesn't reach your machine: its tools can return real values, so the proxy doesn't serve them over SSH.

All traffic, including public downloads from `allow_domains`, goes through your machine. Large downloads are limited by its connection.

## How it works

1. fnox here resolves the secrets and starts the proxy on a private Unix socket.
2. It runs `ssh` with a remote forward (`-R`) from a socket on the other machine to the proxy, and starts `fnox proxy-remote` there.
3. That process reads the session from standard input, checks the sandbox, and connects to the proxy. Only then does it start the command.
4. The proxy sends a beat over that connection every second. When the connection closes or the beats stop, `fnox proxy-remote` stops the command.

fnox opens its own SSH connection even if you use `ControlMaster`, because a shared one would keep the forward after the command ends. If your SSH config has a `RemoteForward` or `LocalForward` for the host that can't be set up, for example because another session holds the port, the command doesn't start.

## See also

- [Credential proxy](/guide/proxy): rules, leases, and the sandbox.
- [Shared credential proxy](/guide/shared-proxy): keep one proxy running for every session on another machine.
- [Forwarding over SSH](/guide/forwarding): let a machine you trust read chosen secrets.
- [`fnox proxy ssh` reference](/cli/proxy/ssh)
