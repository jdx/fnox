#!/usr/bin/env bats

setup() {
	load 'test_helper/common_setup'
	_common_setup
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"
}

teardown() {
	"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
	"$FNOX_BIN" --profile dev daemon stop >/dev/null 2>&1 || true
	"$FNOX_BIN" --profile staging daemon stop >/dev/null 2>&1 || true
	"$FNOX_BIN" --profile staging --no-defaults daemon stop >/dev/null 2>&1 || true
	_common_teardown
}

daemon_config() {
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.plain]
type = "plain"

[secrets]
FOO = { provider = "plain", value = "bar" }
FILE_SECRET = { provider = "plain", value = "file-value", as_file = true }
HIDDEN = { provider = "plain", value = "hidden-value", env = false }
EOF
}

@test "daemon auto-starts for enabled get and caches value" {
	daemon_config

	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "bar"

	run "$FNOX_BIN" daemon status
	assert_success
	assert_output --partial "fnox daemon running"
	assert_output --partial "cached_entries: 1"
}

@test "daemon status --verbose lists entries with TTL timers and no values" {
	daemon_config
	cat >>fnox.toml <<'EOF'
SHORT = { provider = "plain", value = "short-value", cache_ttl = "5m", max_cache_ttl = "15m" }
EOF

	run "$FNOX_BIN" get SHORT
	assert_success
	assert_output "short-value"
	run "$FNOX_BIN" get FOO
	assert_success

	run "$FNOX_BIN" daemon status --verbose
	assert_success
	assert_output --partial "IDLE LEFT"
	assert_output --regexp "SHORT +default +get +[0-9]+s +[0-4]m +1?[0-4]m"
	assert_output --regexp "FOO +default +get +[0-9]+s +- +-"
	refute_output --partial "short-value"

	run "$FNOX_BIN" daemon status --json
	assert_success
	assert_output --partial "\"max_left_secs\""
	refute_output --partial "short-value"
}

@test "daemon cache entry expires after its max_cache_ttl and resolves again" {
	daemon_config
	awk '{ print } /^enabled = true/ { print "max_cache_ttl = \"2s\"" }' fnox.toml >fnox.toml.new && mv fnox.toml.new fnox.toml

	run "$FNOX_BIN" get FOO
	assert_success
	run "$FNOX_BIN" daemon status
	assert_output --partial "cached_entries: 1"

	sleep 3
	run "$FNOX_BIN" daemon status
	assert_success
	assert_output --partial "cached_entries: 0"

	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "bar"
}

@test "daemon survives deletion of its spawn directory" {
	daemon_config
	mkdir spawn request

	cd spawn
	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "bar"
	run "$FNOX_BIN" daemon status
	assert_success
	first_pid="$(printf '%s\n' "$output" | sed -n 's/^pid: //p')"

	cd ../request
	rmdir ../spawn
	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "bar"
	run "$FNOX_BIN" daemon status
	assert_success
	second_pid="$(printf '%s\n' "$output" | sed -n 's/^pid: //p')"
	assert_equal "$second_pid" "$first_pid"
}

@test "daemon resolves cache misses in the foreground client" {
	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/pass" <<'EOF'
#!/bin/sh
printf '%s\n' "$PPID" >>"$PASS_PPID_FILE"
printf 'foreground-value\n'
EOF
	chmod +x "$TEST_TEMP_DIR/bin/pass"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export PASS_PPID_FILE="$TEST_TEMP_DIR/pass-pids"

	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.pass]
type = "password-store"

[secrets]
FOO = { provider = "pass", value = "foo" }
EOF

	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "foreground-value"

	run "$FNOX_BIN" daemon status
	assert_success
	daemon_pid="$(printf '%s\n' "$output" | sed -n 's/^pid: //p')"
	[ "$(cat "$PASS_PPID_FILE")" != "$daemon_pid" ]

	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "foreground-value"
	assert_equal "$(wc -l <"$PASS_PPID_FILE" | tr -d ' ')" "1"
}

@test "daemon cache hits satisfy provider dependencies without exposing unrelated secrets" {
	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/op" <<'EOF'
#!/bin/sh
if [ -z "${OP_SERVICE_ACCOUNT_TOKEN:-}" ]; then
	echo "not signed in" >&2
	exit 1
fi
if [ -n "${HIDDEN:-}" ]; then
	echo "unrelated hidden secret leaked" >&2
	exit 1
fi
printf 'remote-value'
EOF
	chmod +x "$TEST_TEMP_DIR/bin/op"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"

	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.bootstrap]
type = "plain"

[providers.op]
type = "1password"
vault = "test"

[secrets]
OP_SERVICE_ACCOUNT_TOKEN = { provider = "bootstrap", value = "token-from-provider" }
REMOTE = { provider = "op", value = "item/password", daemon_cache = false }
HIDDEN = { default = "${REMOTE}", env = false }
EOF

	# The first resolution caches the provider credential and hidden interpolation,
	# but not REMOTE.
	run env -u OP_SERVICE_ACCOUNT_TOKEN "$FNOX_BIN" exec -- sh -c 'printf "%s\n" "$REMOTE"'
	assert_success
	assert_output "remote-value"

	# Only the cached credential, not the unrelated hidden secret, may be exposed
	# while resolving the REMOTE cache miss.
	run env -u OP_SERVICE_ACCOUNT_TOKEN "$FNOX_BIN" exec -- sh -c 'printf "%s\n" "$REMOTE"'
	assert_success
	assert_output "remote-value"
}

@test "daemon clear removes cached entries" {
	daemon_config

	run "$FNOX_BIN" get FOO
	assert_success

	run "$FNOX_BIN" daemon clear
	assert_success

	run "$FNOX_BIN" daemon status
	assert_success
	assert_output --partial "cached_entries: 0"
}

@test "daemon clear removes cached entries for all profiles" {
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.plain]
type = "plain"

[secrets]
FOO = { provider = "plain", value = "default" }

[profiles.dev.secrets]
FOO = { provider = "plain", value = "dev" }
EOF

	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "default"

	run "$FNOX_BIN" --profile dev get FOO
	assert_success
	assert_output "dev"

	run "$FNOX_BIN" daemon status
	assert_success
	assert_output --partial "cached_entries: 1"

	run "$FNOX_BIN" --profile dev daemon status
	assert_success
	assert_output --partial "cached_entries: 1"

	run "$FNOX_BIN" daemon clear
	assert_success

	run "$FNOX_BIN" daemon status
	assert_success
	assert_output --partial "cached_entries: 0"

	run "$FNOX_BIN" --profile dev daemon status
	assert_success
	assert_output --partial "cached_entries: 0"

	run "$FNOX_BIN" --profile dev daemon stop
	assert_success
}

rotating_config() {
	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/pass" <<'EOF'
#!/bin/sh
cat "$PASS_VALUES_DIR/$2"
EOF
	chmod +x "$TEST_TEMP_DIR/bin/pass"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export PASS_VALUES_DIR="$TEST_TEMP_DIR/values"
	mkdir -p "$PASS_VALUES_DIR"
	echo "old-token" >"$PASS_VALUES_DIR/token"
	echo "old-other" >"$PASS_VALUES_DIR/other"

	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.pass]
type = "password-store"

[secrets]
TOKEN = { provider = "pass", value = "token" }
OTHER = { provider = "pass", value = "other" }
EOF
}

print_both() {
	"$FNOX_BIN" exec "$@" -- sh -c 'printf "%s %s\n" "$TOKEN" "$OTHER"'
}

rotate_both() {
	echo "new-token" >"$PASS_VALUES_DIR/token"
	echo "new-other" >"$PASS_VALUES_DIR/other"
}

@test "daemon clear with keys evicts only those secrets" {
	rotating_config

	run print_both
	assert_success
	assert_output "old-token old-other"

	rotate_both

	run "$FNOX_BIN" daemon clear TOKEN
	assert_success
	assert_output "fnox daemon cache cleared for TOKEN"

	run "$FNOX_BIN" daemon status
	assert_success
	assert_output --partial "cached_entries: 1"

	# TOKEN is re-resolved; OTHER is still served from the cache.
	run print_both
	assert_success
	assert_output "new-token old-other"
}

@test "get --refresh re-resolves one secret and caches the new value" {
	rotating_config

	run "$FNOX_BIN" get TOKEN
	assert_success
	assert_output "old-token"

	rotate_both

	run "$FNOX_BIN" get TOKEN
	assert_success
	assert_output "old-token"

	run "$FNOX_BIN" get --refresh TOKEN
	assert_success
	assert_output "new-token"

	# The refreshed value is cached again, so a later rotation is not seen yet.
	echo "newer-token" >"$PASS_VALUES_DIR/token"
	run "$FNOX_BIN" get TOKEN
	assert_success
	assert_output "new-token"
}

@test "exec --refresh re-resolves only the named secrets" {
	rotating_config

	run print_both
	assert_success
	assert_output "old-token old-other"

	rotate_both

	run print_both --refresh TOKEN
	assert_success
	assert_output "new-token old-other"

	run print_both --refresh TOKEN --refresh OTHER
	assert_success
	assert_output "new-token new-other"
}

age_daemon_config() {
	local provider_options="$1"
	local plaintext="${2:-age-value}"
	local keygen_output public_key
	keygen_output=$(age-keygen -o key.txt 2>&1)
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)

	cat >fnox.toml <<EOF
root = true

[daemon]
enabled = true

[providers.age]
type = "age"
recipients = ["$public_key"]
key_file = "key.txt"
$provider_options

[secrets]
EOF

	run "$FNOX_BIN" --no-daemon set MY_SECRET "$plaintext" --provider age
	assert_success
}

inline_age_daemon_config() {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi
	unset FNOX_AGE_KEY FNOX_AGE_IDENTITY
	age_daemon_config "" "${1:-age-value}"
	# Keep the synthetic identity outside the provider's file search paths.
	sed -i.bak '/^key_file = /d' fnox.toml
}

@test "daemon hook uses an age key supplied after a missing-key request" {
	inline_age_daemon_config
	run "$FNOX_BIN" hook-env -s zsh
	assert_success
	refute_output --partial "export MY_SECRET="

	export FNOX_AGE_KEY
	FNOX_AGE_KEY=$(cat key.txt)
	run "$FNOX_BIN" --no-daemon hook-env -s zsh
	assert_success
	assert_output --partial "export MY_SECRET=age-value"
	run "$FNOX_BIN" hook-env -s zsh
	assert_success
	assert_output --partial "export MY_SECRET=age-value"

	run "$FNOX_BIN" daemon clear
	assert_success
	# Inline keys must also bypass named-identity selection on later requests.
	export FNOX_AGE_IDENTITY=unknown
	run "$FNOX_BIN" hook-env -s zsh
	assert_success
	assert_output --partial "export MY_SECRET=age-value"
}

@test "daemon hook uses a replacement age key from the calling shell" {
	inline_age_daemon_config
	export FNOX_AGE_KEY
	FNOX_AGE_KEY=$(cat key.txt)
	run "$FNOX_BIN" hook-env -s zsh
	assert_success
	assert_output --partial "export MY_SECRET=age-value"

	mv key.txt first-key.txt
	inline_age_daemon_config "replacement-value"
	FNOX_AGE_KEY=$(cat key.txt)
	export FNOX_AGE_KEY
	run "$FNOX_BIN" --no-daemon hook-env -s zsh
	assert_success
	assert_output --partial "export MY_SECRET=replacement-value"
	run "$FNOX_BIN" hook-env -s zsh
	assert_success
	assert_output --partial "export MY_SECRET=replacement-value"
}

@test "daemon hook stops using an age key removed from the calling shell" {
	inline_age_daemon_config
	export FNOX_AGE_KEY
	FNOX_AGE_KEY=$(cat key.txt)
	run "$FNOX_BIN" hook-env -s zsh
	assert_success
	assert_output --partial "export MY_SECRET=age-value"

	unset FNOX_AGE_KEY
	run "$FNOX_BIN" --no-daemon hook-env -s zsh
	assert_success
	refute_output --partial "export MY_SECRET="
	run "$FNOX_BIN" hook-env -s zsh
	assert_success
	refute_output --partial "export MY_SECRET="
}

@test "daemon does not keep age plaintext when provider disables daemon cache" {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi
	age_daemon_config "daemon_cache = false"

	run "$FNOX_BIN" --non-interactive get MY_SECRET
	assert_success
	assert_output "age-value"

	rm key.txt

	run "$FNOX_BIN" --non-interactive get MY_SECRET
	refute_output --partial "age-value"
}

@test "daemon clear drops age plaintext resolved by the daemon" {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi
	age_daemon_config ""

	run "$FNOX_BIN" --non-interactive get MY_SECRET
	assert_success
	assert_output "age-value"

	rm key.txt
	run "$FNOX_BIN" daemon clear
	assert_success

	run "$FNOX_BIN" --non-interactive get MY_SECRET
	refute_output --partial "age-value"
}

@test "no-daemon bypass does not start daemon" {
	daemon_config

	run "$FNOX_BIN" --no-daemon get FOO
	assert_success
	assert_output "bar"

	run "$FNOX_BIN" daemon status
	assert_success
	assert_output "fnox daemon not running"
}

@test "FNOX_DAEMON=off bypasses daemon" {
	daemon_config

	run env FNOX_DAEMON=off "$FNOX_BIN" get FOO
	assert_success
	assert_output "bar"

	run "$FNOX_BIN" daemon status
	assert_success
	assert_output "fnox daemon not running"
}

@test "hook-env excludes env false secrets with daemon enabled" {
	daemon_config

	run "$FNOX_BIN" hook-env -s bash
	assert_success
	assert_output --partial "export FOO=bar"
	refute_output --partial "HIDDEN"
}

@test "daemon loads profile-specific config files" {
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.plain]
type = "plain"

[secrets]
FOO = { provider = "plain", value = "base" }
EOF

	cat >fnox.staging.toml <<'EOF'
[secrets]
FOO = { provider = "plain", value = "staging" }
STAGING_ONLY = { provider = "plain", value = "yes" }
EOF

	run "$FNOX_BIN" --profile staging get STAGING_ONLY
	assert_success
	assert_output "yes"

	run "$FNOX_BIN" --profile staging get FOO
	assert_success
	assert_output "staging"
}

@test "daemon honors no-defaults for profile secrets" {
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.plain]
type = "plain"

[secrets]
BASE_ONLY = { provider = "plain", value = "base" }

[profiles.staging.secrets]
PROFILE_ONLY = { provider = "plain", value = "profile" }
EOF

	run "$FNOX_BIN" --profile staging --no-defaults get PROFILE_ONLY
	assert_success
	assert_output "profile"

	run "$FNOX_BIN" --profile staging --no-defaults get BASE_ONLY
	assert_failure
	assert_output --partial "Secret 'BASE_ONLY' not found"
}

@test "daemon client tolerates a non-UTF-8 environment variable" {
	daemon_config

	run env NON_UTF8="$(printf '\377')" "$FNOX_BIN" get FOO
	assert_success
	assert_output "bar"

	# The command still gets the variable byte for byte.
	run env NON_UTF8="$(printf '\377')" "$FNOX_BIN" exec -- sh -c 'printf "%s:" "$FOO"; printf %s "$NON_UTF8" | od -An -tx1 | tr -d " \t\n"'
	assert_success
	assert_output "bar:ff"
}

@test "daemon started with a non-UTF-8 environment variable serves requests" {
	daemon_config

	run env NON_UTF8="$(printf '\377')" "$FNOX_BIN" daemon start
	assert_success

	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "bar"

	run env NON_UTF8="$(printf '\377')" "$FNOX_BIN" get FOO
	assert_success
	assert_output "bar"
}

@test "hook-env tolerates a non-UTF-8 environment variable" {
	daemon_config

	run env NON_UTF8="$(printf '\377')" "$FNOX_BIN" hook-env -s bash
	assert_success
	assert_output --partial "export FOO=bar"

	run env NON_UTF8="$(printf '\377')" FNOX_DAEMON=off "$FNOX_BIN" hook-env -s bash
	assert_success
	assert_output --partial "export FOO=bar"
}

counting_pass_provider() {
	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/pass" <<'EOF2'
#!/bin/sh
printf 'called\n' >>"$PASS_CALLS_FILE"
printf 'foreground-value\n'
EOF2
	chmod +x "$TEST_TEMP_DIR/bin/pass"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export PASS_CALLS_FILE="$TEST_TEMP_DIR/pass-calls"
}

@test "daemon cache hits when a top-level env is set" {
	counting_pass_provider

	cat >fnox.toml <<'EOF2'
root = true
env = "exec"

[daemon]
enabled = true

[providers.pass]
type = "password-store"

[secrets]
FOO = { provider = "pass", value = "foo" }
EOF2

	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "foreground-value"

	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "foreground-value"

	# The second get is served from the daemon cache, not the provider
	assert_equal "$(wc -l <"$PASS_CALLS_FILE" | tr -d ' ')" "1"
}

@test "user-scoped daemon shares a warmed value across read commands and missing-value flags" {
	counting_pass_provider
	mkdir -p "$HOME/.config/fnox"
	cat >"$HOME/.config/fnox/config.toml" <<'EOF'
[daemon]
share_across_commands = true
socket_scope = "user"
EOF
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.pass]
type = "password-store"

[secrets]
FOO = { provider = "pass", value = "foo" }
EOF

	"$FNOX_BIN" --if-missing error export --all >/dev/null
	run "$FNOX_BIN" daemon status
	assert_success
	assert_output --partial "cached_entries: 1"
	local pid
	pid="$(printf '%s\n' "$output" | sed -n 's/^pid: //p')"
	[ -n "$pid" ]

	run "$FNOX_BIN" --if-missing error get FOO
	assert_success
	assert_output "foreground-value"
	run "$FNOX_BIN" --if-missing error --non-interactive exec -- sh -c 'test "$FOO" = foreground-value'
	assert_success
	run "$FNOX_BIN" --if-missing error daemon status
	assert_success
	assert_line "pid: $pid"
	assert_line "cached_entries: 1"
	assert_equal "$(wc -l <"$PASS_CALLS_FILE" | tr -d ' ')" "1"

	run "$FNOX_BIN" --if-missing error check --all
	assert_success
	assert_equal "$(wc -l <"$PASS_CALLS_FILE" | tr -d ' ')" "2"
}

@test "a value warmed with --if-missing error serves laxer reads, and misses say why" {
	counting_pass_provider
	mkdir -p "$HOME/.config/fnox"
	cat >"$HOME/.config/fnox/config.toml" <<'EOF'
[daemon]
share_across_commands = true
socket_scope = "user"
EOF
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.pass]
type = "password-store"

[secrets]
FOO = { provider = "pass", value = "foo" }
EOF

	"$FNOX_BIN" --if-missing error export --all >/dev/null
	run "$FNOX_BIN" get FOO
	assert_success
	assert_output "foreground-value"
	run "$FNOX_BIN" --if-missing warn get FOO
	assert_success
	run env FNOX_IF_MISSING=ignore "$FNOX_BIN" get FOO
	assert_success
	assert_equal "$(wc -l <"$PASS_CALLS_FILE" | tr -d ' ')" "1"

	run "$FNOX_BIN" daemon status --verbose
	assert_success
	assert_line --regexp '^KEY +PROFILE +PURPOSE +AGE +IDLE LEFT +MAX LEFT +IF MISSING +CWD$'
	assert_line --regexp "^FOO .* error +$(pwd -P)\$"

	# A laxer entry does not serve a stricter read
	"$FNOX_BIN" daemon clear
	"$FNOX_BIN" get FOO >/dev/null
	run "$FNOX_BIN" --verbose --if-missing error get FOO
	assert_success
	assert_output --partial "cache miss for FOO: if_missing differs (entry=default, request=error)"
	assert_equal "$(wc -l <"$PASS_CALLS_FILE" | tr -d ' ')" "3"
}

@test "user-scoped daemon isolates profile, no-defaults, and relative age key contexts" {
	counting_pass_provider
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true
socket_scope = "user"

[providers.pass]
type = "password-store"

[secrets]
FOO = { provider = "pass", value = "foo" }

[profiles.dev.secrets]
FOO = { provider = "pass", value = "foo" }
EOF
	local config="$PWD/fnox.toml"
	mkdir -p one two

	(cd one && "$FNOX_BIN" -c "$config" --age-key-file age.txt get FOO >/dev/null)
	(cd two && "$FNOX_BIN" -c "$config" --age-key-file age.txt get FOO >/dev/null)
	run "$FNOX_BIN" --profile dev --age-key-file one/age.txt get FOO
	assert_success
	run "$FNOX_BIN" --profile dev --no-defaults --age-key-file one/age.txt get FOO
	assert_success

	run "$FNOX_BIN" daemon status
	assert_success
	assert_line "cached_entries: 4"
	assert_equal "$(wc -l <"$PASS_CALLS_FILE" | tr -d ' ')" "4"
}

@test "user-scoped daemon applies a stricter missing policy to dependencies of warmed values" {
	counting_pass_provider
	printf '#!/bin/sh\nexit 1\n' >"$TEST_TEMP_DIR/bin/pass"
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true
socket_scope = "user"

[providers.pass]
type = "password-store"

[secrets]
MISSING_USER = { provider = "pass", value = "missing" }
DEMO_URL = { default = "postgres://${MISSING_USER}@localhost/db" }
EOF

	run "$FNOX_BIN" --if-missing ignore get DEMO_URL
	assert_success
	assert_output "postgres://@localhost/db"
	run "$FNOX_BIN" --if-missing error get DEMO_URL
	assert_failure
	assert_output --partial "MISSING_USER"
}

@test "daemon status and stop check both scopes when configuration is broken" {
	cat >fnox.toml <<'EOF'
[daemon]
enabled = true
socket_scope = "user"
EOF
	"$FNOX_BIN" daemon start >/dev/null
	printf 'invalid = [\n' >fnox.toml

	run "$FNOX_BIN" daemon status
	assert_success
	assert_line "fnox daemon running"

	daemon_config
	"$FNOX_BIN" daemon start >/dev/null
	printf 'invalid = [\n' >fnox.toml

	run "$FNOX_BIN" daemon stop
	assert_success
	run "$FNOX_BIN" daemon status
	assert_success
	assert_output "fnox daemon not running"

	cat >fnox.toml <<'EOF'
[daemon]
enabled = true
socket_scope = "user"
EOF
	run "$FNOX_BIN" daemon status
	assert_success
	assert_output "fnox daemon not running"
}

@test "shared cache resolves relative provider paths from each caller's directory" {
	counting_pass_provider
	cat >"$TEST_TEMP_DIR/bin/pass" <<'EOF'
#!/bin/sh
cat "$PASSWORD_STORE_DIR/$2"
EOF
	export FNOX_PASSWORD_STORE_DIR=store
	mkdir -p one/store two/store
	printf 'first-directory\n' >one/store/demo
	printf 'second-directory\n' >two/store/demo
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true
share_across_commands = true
socket_scope = "user"

[providers.pass]
type = "password-store"

[secrets]
FOO = { provider = "pass", value = "demo" }
EOF
	local config="$PWD/fnox.toml"
	(cd one && "$FNOX_BIN" -c "$config" export --all >/dev/null)
	run bash -c 'cd "$1" && "$2" -c "$3" get FOO' _ two "$FNOX_BIN" "$config"
	assert_success
	assert_output "second-directory"
}

@test "daemon get fails on a provider error whatever if_missing" {
	cat >broken.lua <<'LUA'
return {
  get = function(ctx, ref) error("store is unreachable") end,
}
LUA
	cat >fnox.toml <<'EOF2'
root = true

[daemon]
enabled = true

[providers.broken]
type = "lua"
plugin = "./broken.lua"

[secrets]
IGNORED = { provider = "broken", value = "a", if_missing = "ignore" }
WARNED = { provider = "broken", value = "b", if_missing = "warn" }
FALLBACK = { provider = "broken", value = "c", default = "fallback", if_missing = "ignore" }
UNSET = { if_missing = "ignore" }
EOF2

	# Non-interactive reads are resolved by the daemon rather than the client
	for key in IGNORED WARNED; do
		run "$FNOX_BIN" --non-interactive get "$key"
		assert_failure
		assert_output --partial "unreachable"
	done

	run "$FNOX_BIN" --non-interactive get FALLBACK
	assert_success
	assert_output --partial "fallback"

	run "$FNOX_BIN" --non-interactive get UNSET
	assert_success
	assert_output ""

	# Reads of many secrets still apply if_missing
	run "$FNOX_BIN" --non-interactive exec -- sh -c 'echo "ran with $FALLBACK"'
	assert_success
	assert_output --partial "ran with fallback"

	run "$FNOX_BIN" daemon status
	assert_output --partial "fnox daemon running"
}

@test "daemon logs in to Infisical again when the client credentials change" {
	mkdir -p bin
	cat >bin/infisical <<'SH'
#!/bin/sh
if [ "$1" = login ]; then
	echo "token-of-$INFISICAL_UNIVERSAL_AUTH_CLIENT_ID"
else
	printf '[{"secretKey":"REF","secretValue":"read-with-%s"}]\n' "$INFISICAL_TOKEN"
fi
SH
	chmod +x bin/infisical
	export PATH="$PWD/bin:$PATH"
	cat >fnox.toml <<'EOT'
root = true

[daemon]
enabled = true

[providers.infisical]
type = "infisical"

[secrets]
API_KEY = { provider = "infisical", value = "REF" }
EOT
	unset INFISICAL_TOKEN FNOX_INFISICAL_TOKEN FNOX_INFISICAL_CLIENT_ID FNOX_INFISICAL_CLIENT_SECRET
	export INFISICAL_CLIENT_SECRET=secret

	INFISICAL_CLIENT_ID=first run "$FNOX_BIN" --non-interactive get API_KEY
	assert_success
	assert_output "read-with-token-of-first"
	INFISICAL_CLIENT_ID=second run "$FNOX_BIN" --non-interactive get API_KEY
	assert_success
	assert_output "read-with-token-of-second"
}

@test "daemon logs in to Infisical again when an unset API URL becomes empty" {
	mkdir -p bin
	cat >bin/infisical <<'SH'
#!/bin/sh
if [ "$1" = login ]; then
	case "$*" in *--domain*) echo token-with-domain ;; *) echo token-without-domain ;; esac
else
	printf '[{"secretKey":"REF","secretValue":"read-with-%s"}]\n' "$INFISICAL_TOKEN"
fi
SH
	chmod +x bin/infisical
	export PATH="$PWD/bin:$PATH"
	cat >fnox.toml <<'EOT'
root = true

[daemon]
enabled = true

[providers.infisical]
type = "infisical"

[secrets]
API_KEY = { provider = "infisical", value = "REF" }
EOT
	unset INFISICAL_TOKEN FNOX_INFISICAL_TOKEN FNOX_INFISICAL_CLIENT_ID FNOX_INFISICAL_CLIENT_SECRET
	unset INFISICAL_API_URL FNOX_INFISICAL_API_URL
	export INFISICAL_CLIENT_ID=id INFISICAL_CLIENT_SECRET=secret

	run "$FNOX_BIN" --non-interactive get API_KEY
	assert_success
	assert_output "read-with-token-without-domain"
	INFISICAL_API_URL="" run "$FNOX_BIN" --non-interactive get API_KEY
	assert_success
	assert_output "read-with-token-with-domain"
}

@test "daemon does not serve a gopass entry read from another store" {
	mkdir -p bin
	cat >bin/gopass <<'SH'
#!/bin/sh
echo "from-$GOPASS_HOMEDIR"
SH
	chmod +x bin/gopass
	export PATH="$PWD/bin:$PATH"
	cat >fnox.toml <<'EOT'
root = true

[daemon]
enabled = true

[providers.gopass]
type = "gopass"

[secrets]
API_KEY = { provider = "gopass", value = "entry" }
EOT

	GOPASS_HOMEDIR=first run "$FNOX_BIN" --non-interactive get API_KEY
	assert_success
	assert_output "from-first"
	GOPASS_HOMEDIR=second run "$FNOX_BIN" --non-interactive get API_KEY
	assert_success
	assert_output "from-second"
}

@test "daemon does not cache a default that covered a failed read" {
	export FNOX_DAEMON_TEST_VALUE="$TEST_TEMP_DIR/value"
	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/pass" <<'EOF'
#!/usr/bin/env bash
cat "$FNOX_DAEMON_TEST_VALUE"
EOF
	chmod +x "$TEST_TEMP_DIR/bin/pass"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.pass]
type = "password-store"

[secrets]
WARNED = { provider = "pass", value = "warned", default = "backup" }
SILENT = { provider = "pass", value = "silent", default = "quiet", if_missing = "ignore" }
BUILT = { default = "url-${WARNED}" }
EOF

	# The read fails: there is no value file yet
	for interactive in "" --non-interactive; do
		run "$FNOX_BIN" $interactive export
		assert_success
		assert_output --partial "url-backup"
		assert_output --partial "quiet"
		run "$FNOX_BIN" daemon status --verbose
		assert_output --partial "cached_entries: 0"
	done
	run "$FNOX_BIN" get WARNED
	assert_output --partial "backup"
	run "$FNOX_BIN" daemon status --verbose
	assert_output --partial "cached_entries: 0"

	# Once it works again, nothing stale is served
	echo real >"$FNOX_DAEMON_TEST_VALUE"
	run "$FNOX_BIN" export
	assert_success
	assert_output --partial "url-real"
	run "$FNOX_BIN" daemon status --verbose
	assert_output --partial "cached_entries: 3"
}

# A `pass` that fails until there is a value file, and an `op` that always works
write_fallback_daemon_config() {
	export FNOX_DAEMON_TEST_VALUE="$TEST_TEMP_DIR/value"
	mkdir -p "$TEST_TEMP_DIR/bin"
	printf '#!/usr/bin/env bash\ncat "$FNOX_DAEMON_TEST_VALUE"\n' >"$TEST_TEMP_DIR/bin/pass"
	printf '#!/usr/bin/env bash\necho op-value\n' >"$TEST_TEMP_DIR/bin/op"
	chmod +x "$TEST_TEMP_DIR/bin/pass" "$TEST_TEMP_DIR/bin/op"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	unset OP_SERVICE_ACCOUNT_TOKEN FNOX_OP_SERVICE_ACCOUNT_TOKEN
	cat >fnox.toml <<CONFIG
root = true

[daemon]
enabled = true

[providers.pass]
type = "password-store"

[providers.op]
type = "1password"

[secrets]
$1
CONFIG
}

@test "daemon caches a value whose default mentions a fallback but was not used" {
	write_fallback_daemon_config 'WARNED = { provider = "pass", value = "warned", default = "backup" }
GOOD = { provider = "op", value = "op://vault/item/field", default = "${WARNED}" }'

	for interactive in "" --non-interactive; do
		run "$FNOX_BIN" $interactive export
		assert_success
		assert_output --partial "op-value"
		run "$FNOX_BIN" daemon status --verbose
		assert_output --partial "cached_entries: 1"
		assert_output --partial "GOOD"
		"$FNOX_BIN" daemon stop >/dev/null
	done
}

@test "daemon does not cache a value read with a provider token that was a default" {
	write_fallback_daemon_config 'OP_SERVICE_ACCOUNT_TOKEN = { provider = "pass", value = "token", default = "backup" }
OTHER = { provider = "op", value = "op://vault/item/field" }
BUILT = { default = "url-${OTHER}" }'

	for interactive in "" --non-interactive; do
		run "$FNOX_BIN" $interactive export
		assert_success
		assert_output --partial "url-op-value"
		run "$FNOX_BIN" daemon status --verbose
		assert_output --partial "cached_entries: 0"
		"$FNOX_BIN" daemon stop >/dev/null
	done
}

@test "daemon get retried with a default token does not serve it after recovery" {
	write_fallback_daemon_config 'OP_SERVICE_ACCOUNT_TOKEN = { provider = "pass", value = "token", default = "backup" }
OTHER = { provider = "op", value = "op://vault/item/field" }'
	printf '#!/bin/sh\n[ -n "$OP_SERVICE_ACCOUNT_TOKEN" ] || exit 1\necho "with-$OP_SERVICE_ACCOUNT_TOKEN"\n' >"$TEST_TEMP_DIR/bin/op"

	run --separate-stderr "$FNOX_BIN" --non-interactive get OTHER
	assert_success
	assert_output "with-backup"

	echo real >"$FNOX_DAEMON_TEST_VALUE"
	run --separate-stderr "$FNOX_BIN" --non-interactive get OTHER
	assert_success
	assert_output "with-real"
}

@test "daemon does not cache cycle members read with a default provider token" {
	write_fallback_daemon_config 'OP_SERVICE_ACCOUNT_TOKEN = { provider = "pass", value = "token", default = "backup" }
X = { provider = "op", value = "op://vault/item/x", default = "${Y}" }
Y = { provider = "op", value = "op://vault/item/y", default = "${X}" }'

	run "$FNOX_BIN" export
	assert_success
	assert_output --partial "op-value"
	run "$FNOX_BIN" daemon status --verbose
	assert_output --partial "cached_entries: 0"
}

@test "daemon caches a value read with a configured token, not the default one" {
	write_fallback_daemon_config 'OP_SERVICE_ACCOUNT_TOKEN = { provider = "pass", value = "token", default = "backup" }
OTHER = { provider = "op", value = "op://vault/item/field" }'
	awk '{ print } $0 == "type = \"1password\"" { print "token = \"configured\"" }' fnox.toml >fnox.new && mv fnox.new fnox.toml

	run "$FNOX_BIN" export
	assert_success
	run "$FNOX_BIN" daemon status --verbose
	assert_output --partial "cached_entries: 1"
	assert_output --partial "OTHER"
}

@test "daemon get does not cache a value read with a token the client took from a default" {
	write_fallback_daemon_config 'OP_SERVICE_ACCOUNT_TOKEN = { provider = "pass", value = "token", default = "backup" }
OTHER = { provider = "op", value = "op://vault/item/field" }'

	for interactive in "" --non-interactive; do
		run "$FNOX_BIN" $interactive get OTHER
		assert_success
		assert_output --partial "op-value"
		run "$FNOX_BIN" daemon status --verbose
		assert_output --partial "cached_entries: 0"
		"$FNOX_BIN" daemon stop >/dev/null
	done
}

@test "daemon does not cache a value whose provider token was read with a default token" {
	write_fallback_daemon_config 'OP_SERVICE_ACCOUNT_TOKEN = { provider = "pass", value = "token", default = "backup" }
BWS_ACCESS_TOKEN = { provider = "op", value = "op://vault/item/bws" }
OTHER = { provider = "op2", value = "op://vault/item/field" }'
	cat >>fnox.toml <<'CONFIG'

[providers.op2]
type = "1password"
token = { secret = "BWS_ACCESS_TOKEN" }
CONFIG

	run "$FNOX_BIN" --non-interactive get OTHER
	assert_success
	run "$FNOX_BIN" daemon status --verbose
	refute_output --partial "OTHER"
}

@test "daemon does not cache a value read with a loaded default token after the token recovers" {
	write_fallback_daemon_config 'OP_SERVICE_ACCOUNT_TOKEN = { provider = "pass", value = "token", default = "backup" }
OTHER = { provider = "op", value = "op://vault/item/field" }'
	printf '#!/bin/sh\necho "with-$OP_SERVICE_ACCOUNT_TOKEN"\n' >"$TEST_TEMP_DIR/bin/op"
	# The token's first read fails, and every later one succeeds
	printf '#!/bin/sh\nif [ -e "%s/failed" ]; then echo real; else touch "%s/failed"; exit 1; fi\n' \
		"$TEST_TEMP_DIR" "$TEST_TEMP_DIR" >"$TEST_TEMP_DIR/bin/pass"

	run env GITHUB_ACTIONS=true CI=true "$FNOX_BIN" --non-interactive ci-redact
	assert_success
	run "$FNOX_BIN" daemon status --verbose
	refute_output --partial "OTHER"
}
