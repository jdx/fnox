---
description: "Fill secrets into a config file template you can commit with fnox render, and write the result to a file or stdout."
---

# Config templates

Some programs read their secrets only from a config file, and most of that file is not secret. Keep the file in git as a template that names its secrets, and let `fnox render` fill them in. This is `app.yaml.tmpl`:

```text
environment: {{ fnox.profile }}
database:
  host: db.example.com
  password: {{ DB_PASSWORD | json_encode }}
```

```sh
fnox render app.yaml.tmpl -o app.yaml
```

`app.yaml` is then:

```yaml
environment: default
database:
  host: db.example.com
  password: "example-password"
```

Add `app.yaml` to `.gitignore`: it holds real values. Without `-o`, the result goes to stdout, and `-` reads the template from stdin:

```sh
fnox render secret.yaml.tmpl | kubectl apply -f -
```

If the program can read environment variables, [`fnox exec`](/guide/running-commands) avoids the file altogether. For a file that is secret as a whole, such as `~/.kube/config`, use [secret files](/guide/files).

## Syntax

A template is a [Tera](https://keats.github.io/tera/docs/) template, the same engine as [templates in `fnox.toml`](/reference/configuration#templates).

| Write                                           | Result                                                      |
| ----------------------------------------------- | ----------------------------------------------------------- |
| <code v-pre>{{ NAME }}</code>                   | The value of the secret `NAME`, exactly as stored           |
| <code v-pre>{{ NAME \| json_encode }}</code>    | The value as a quoted JSON string, which is also valid YAML |
| <code v-pre>{{ fnox.profile }}</code>           | The highest-priority selected profile                       |
| <code v-pre>{{ fnox.profiles }}</code>          | Every selected profile as a list, lowest priority first     |
| <code v-pre>{% raw %}{{ x }}{% endraw %}</code> | Literal braces                                              |

fnox does not know the format of the file, so it does not quote or escape anything by itself. Use `json_encode` in JSON and YAML, where a quote, a backslash, or a line break in a value would otherwise break the file or change its meaning.

Everything outside the delimiters is kept as written, including `${VAR}`. A secret's value is never read as a template.

Use `-P` to render for another [profile](/guide/profiles), and `if` for parts that belong to one of them:

```text
{% if fnox.profile == "prod" %}
replica: {{ REPLICA_URL }}
{% endif %}
```

## Which secrets are read

Only the secrets the template names are resolved, plus any that they [refer to](/reference/configuration#templates). Their `env` setting does not matter, and an `as_file` secret is filled in as its value, not as a path. To see the names without resolving anything:

```sh
fnox render app.yaml.tmpl --dry-run
```

A secret can be named only if its name is letters, digits, and underscores and does not start with a digit. `fnox` itself is taken by the profile, and Tera keeps names that start with `__tera_` for itself. Credentials that a [lease](/guide/leases) creates are not available.

## Missing secrets

Every secret the template names must be configured and have a value. Otherwise `fnox render` fails, prints nothing to stdout, and leaves the output file as it was. If a provider failed, the error gives the reason; for a secret with `if_missing = "ignore"`, add `--if-missing warn` to see it. A missing value is an error even if the secret has [`if_missing`](/guide/missing-secrets) set to `warn` or `ignore`, and for names in an `if` branch that is not taken. A secret counts as named even where the template gives its name another value with `set`. For an optional value, give the secret a `default` in `fnox.toml`.

## The output file

`--output` replaces an existing file without asking:

- On macOS and Linux, the file has mode `0600`, whatever the old file or your umask allowed. On Windows, fnox does not restrict it: a new file inherits the permissions its folder sets for files in it, which can differ from who can open the folder. Check those first, or check the file with `icacls`.
- It is written next to the target and renamed into place, so a failure never leaves half a file. A symlink at that path is replaced, not followed.
- A file that already has the right content is not rewritten. On macOS and Linux access for other users is still removed, also through any hard link to it; on Windows it keeps the permissions it has, so check them.
- The template itself is refused as the output, also through a link or when you redirect it into stdin (`<`). On Windows, a hard link to the template or a template on stdin is not recognized.
- A directory, pipe, or device is refused. To print the result, leave out `--output`.

`fnox render` does not delete the file. Remove it when you no longer need it, and render again after a secret changes.

## See also

- [`fnox render`](/cli/render)
- [`fnox export`](/guide/import-export#export), for a file that holds nothing but secrets
