#!/usr/bin/env bash
# Runs tak over tak.toml: `mise run perf` and `mise run perf:record` call this,
# and pass their arguments on to `tak run`.
#
# The hook-env, get and exec benchmarks run in a copy of test/perf, made here
# outside the repository: fnox walks every parent directory for config, and in
# a checkout that walk would reach the repository's own fnox.toml and its
# secrets.
#
# The `hook-env` benchmark measures what the shell hook does at a prompt where
# nothing changed. That path needs the session the previous prompt left in
# __FNOX_SESSION, and the session holds the fixture's path and mtimes and a hash
# of the FNOX_* variables, so it cannot be written into tak.toml. It is made
# here instead, by running the hook once with the environment tak.toml gives
# the benchmark, and handed to tak as PERF_HOOK_SESSION.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
fnox="$root/target/release/fnox"
tmp="${TMPDIR:-/tmp}"
# A fixed-length name, so the paths fnox hashes cost the same every run.
fixture="$(mktemp -d "${tmp%/}/fnox-perf.XXXXXX")"
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/project" "$fixture/home" "$fixture/config"
cp "$root/test/perf/fnox.toml" "$root/test/perf/identity.txt" "$fixture/project/"

# Nothing of the person running this may reach fnox: FNOX_AGE_KEY or
# FNOX_AGE_IDENTITY would replace the fixture's key, and any FNOX_* variable
# changes the hash the session records. The session of a shell that has fnox
# activated would make the first hook clean up that shell's secret files, and
# RUST_LOG turns off the exit hook-env takes before startup, so `hook-env`
# would measure startup. Cleared here, so tak inherits it too.
unset RUST_LOG __FNOX_SESSION
while IFS= read -r name; do
  unset "$name"
done < <(compgen -e | grep '^FNOX_' || true)

# Must match the `env` of the fixture benchmarks in tak.toml, or the session
# below records a different hash of the FNOX_* variables and `hook-env`
# measures a full reload instead of the prompt it is meant to measure.
export PERF_FIXTURE="$fixture"
bench_env=(HOME="$fixture/home" FNOX_CONFIG_DIR="$fixture/config")

# Evaluated as the bash hook would, in a subshell, so the value is unquoted
# exactly as the shell would unquote it.
session="$(
  cd "$fixture/project"
  eval "$(env "${bench_env[@]}" "$fnox" hook-env -s bash 2>/dev/null)"
  printf '%s' "${__FNOX_SESSION:-}"
)"
if [ -z "$session" ]; then
  echo "perf: fnox hook-env printed no session in $fixture/project" >&2
  exit 1
fi

# With the session in place nothing has changed, so the hook prints nothing.
# Anything else means the benchmark would measure the wrong path.
unchanged="$(cd "$fixture/project" &&
  env "${bench_env[@]}" __FNOX_SESSION="$session" "$fnox" hook-env -s bash 2>&1)"
if [ -n "$unchanged" ]; then
  echo "perf: fnox hook-env reloaded with an unchanged session:" >&2
  echo "$unchanged" >&2
  exit 1
fi

export PERF_HOOK_SESSION="$session"
cd "$root"
tak run "$@"
