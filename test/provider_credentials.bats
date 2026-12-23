#!/usr/bin/env bats
#
# A provider credential kept as a config secret, using a stand-in `bws` that
# accepts only the token "good-token".

setup() {
	load 'test_helper/common_setup'
	_common_setup
	unset BWS_ACCESS_TOKEN FNOX_BWS_ACCESS_TOKEN

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/bws" <<'BWS'
#!/usr/bin/env bash
if [ "$BWS_ACCESS_TOKEN" != "good-token" ]; then
	echo "[404 Not Found] Resource not found" >&2
	exit 1
fi
echo '[{"id":"1","key":"API_KEY","value":"api-value","note":""}]'
BWS
	chmod +x "$TEST_TEMP_DIR/bin/bws"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
}

teardown() {
	_common_teardown
}

# write_config TOKEN_ENTRY: a required Bitwarden secret and the given token entry
write_config() {
	cat >fnox.toml <<EOF
root = true
if_missing = "error"

[providers.bws]
type = "bitwarden-sm"
project_id = "test-project"

[providers.plain]
type = "plain"

[secrets]
$1
API_KEY = { provider = "bws", value = "API_KEY" }
EOF
}

token='FNOX_BWS_ACCESS_TOKEN = { provider = "plain", value = "good-token"'

@test "check loads a provider token kept as an env = false secret" {
	write_config "$token, env = false, if_missing = \"ignore\" }"

	assert_fnox_success check
}

@test "check loads a provider token kept as an ordinary secret" {
	write_config "$token }"

	assert_fnox_success check
}

@test "bare export loads an env = false token without exporting it" {
	write_config "$token, env = false }"

	assert_fnox_success export
	assert_output --partial "API_KEY=api-value"
	refute_output --partial "good-token"
}

@test "hook-env loads an env = false token without exporting it" {
	write_config "$token, env = false }"

	assert_fnox_success hook-env -s bash
	assert_output --partial "api-value"
	refute_output --partial "good-token"
}

@test "a configured token takes precedence over the environment" {
	write_config "$token, env = false }"
	export BWS_ACCESS_TOKEN="other-account-token"
	export FNOX_BWS_ACCESS_TOKEN="other-account-token"

	assert_fnox_success get API_KEY
	assert_output "api-value"
	assert_fnox_success check
	assert_fnox_success export
	assert_output --partial "API_KEY=api-value"
	assert_fnox_success exec -- printenv API_KEY
	assert_output "api-value"
}

@test "get falls back to the environment token when the configured one is unavailable" {
	write_config 'FNOX_BWS_ACCESS_TOKEN = { env = false, if_missing = "ignore" }'
	export BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success get API_KEY
	assert_output "api-value"
}

@test "get is silent when the environment stands in for an unreadable token" {
	write_config 'BWS_ACCESS_TOKEN = { provider = "age", value = "nope", env = false }'
	cat >>fnox.toml <<'TOML'

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]
TOML
	export FNOX_BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success get API_KEY
	assert_output "api-value"
}

@test "the daemon keeps the credentials that resolve when a required one does not" {
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"
	unset INFISICAL_TOKEN FNOX_INFISICAL_TOKEN
	# INFISICAL_TOKEN is required and cannot be decrypted
	write_config "$token, env = false }
INFISICAL_TOKEN = { provider = \"age\", value = \"nope\", env = false }
OTHER = { provider = \"inf\", value = \"OTHER\" }"
	cat >>fnox.toml <<'TOML'

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]

[providers.inf]
type = "infisical"

[daemon]
enabled = true
TOML

	# The daemon reads secrets itself only for a non-interactive caller
	run "$FNOX_BIN" --non-interactive check
	"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
	assert_failure
	assert_output --partial "INFISICAL_TOKEN"
	refute_output --partial "API_KEY"
}

@test "an unused fallback that cannot be read does not block export or hook-env" {
	cat >fnox.toml <<'TOML'
root = true

[providers.plain]
type = "plain"

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]

[secrets]
BACKUP = { provider = "age", value = "nope", env = false, if_missing = "error" }
API_KEY = { provider = "plain", value = "api-value", default = "${BACKUP}" }
TOML

	assert_fnox_success export
	assert_output --partial "API_KEY=api-value"
	assert_fnox_success hook-env -s bash
	assert_output --partial "api-value"
}

@test "ci-redact loads a configured provider token" {
	write_config "$token, env = false }"
	export CI=true GITHUB_ACTIONS=true
	export BWS_ACCESS_TOKEN="other-account-token"

	assert_fnox_success ci-redact
	assert_output --partial "::add-mask::api-value"
	assert_output --partial "::add-mask::good-token"
}

@test "ci-redact masks a provider token before reading other secrets" {
	cat >fnox.toml <<CONFIG
root = true

[providers.bws]
type = "bitwarden-sm"
project_id = "test-project"

[providers.plain]
type = "plain"

[secrets]
API_KEY = { provider = "bws", value = "API_KEY" }
FNOX_BWS_ACCESS_TOKEN = { provider = "plain", value = "good-token", env = false }
CONFIG
	export CI=true GITHUB_ACTIONS=true

	assert_fnox_success ci-redact
	assert_line --index 0 "::add-mask::good-token"
}

# write_age CONFIG_LINES: the Bitwarden secret, the given secrets, and an age
# provider whose values here cannot be decrypted
write_age() {
	write_config "$1"
	cat >>fnox.toml <<'TOML'

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]
TOML
}

@test "a token built from an unreadable secret does not replace the environment's" {
	write_age 'BASE = { provider = "age", value = "nope", env = false }
BWS_ACCESS_TOKEN = { default = "${BASE}", env = false }'
	export BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success get API_KEY
	assert_output "api-value"
}

@test "the daemon does not cache a token built from an unreadable secret" {
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"
	write_age 'BASE = { provider = "age", value = "nope", env = false }
BWS_ACCESS_TOKEN = { default = "${BASE}", env = false }'
	cat >>fnox.toml <<'TOML'

[daemon]
enabled = true
TOML
	export BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success --non-interactive get API_KEY
	run "$FNOX_BIN" --non-interactive get BWS_ACCESS_TOKEN
	"$FNOX_BIN" daemon stop
	assert_failure
}

@test "one token that cannot be post-processed does not discard the others" {
	write_config "$token, env = false }
INFISICAL_TOKEN = { provider = \"plain\", value = \"nope\", json_path = \"a\", env = false, if_missing = \"ignore\" }
OTHER = { provider = \"inf\", value = \"OTHER\", if_missing = \"ignore\" }"
	cat >>fnox.toml <<'TOML'

[providers.inf]
type = "infisical"
TOML

	assert_fnox_success export
	assert_output --partial "api-value"
}

@test "check --strict counts a token it could not load" {
	cat >fnox.toml <<'TOML'
root = true

[providers.op]
type = "1password"

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]

[secrets]
OP_SERVICE_ACCOUNT_TOKEN = { provider = "age", value = "nope", env = false, if_missing = "warn" }
API_KEY = { provider = "op", value = "op://vault/item/field", if_missing = "error" }
TOML
	printf '#!/usr/bin/env bash\necho api-value\n' >"$TEST_TEMP_DIR/bin/op"
	chmod +x "$TEST_TEMP_DIR/bin/op"
	unset OP_SERVICE_ACCOUNT_TOKEN FNOX_OP_SERVICE_ACCOUNT_TOKEN

	run "$FNOX_BIN" check --strict
	assert_failure
	assert_output --partial "OP_SERVICE_ACCOUNT_TOKEN"
	refute_output --partial "Configuration is healthy"
}

@test "hook-env exits early after loading a hidden token" {
	write_config "$token, env = false }"
	cat >"$TEST_TEMP_DIR/bin/bws" <<BWS
#!/usr/bin/env bash
echo call >>"$TEST_TEMP_DIR/bws.log"
echo '[{"id":"1","key":"API_KEY","value":"api-value","note":""}]'
BWS

	eval "$("$FNOX_BIN" hook-env -s bash)"
	"$FNOX_BIN" hook-env -s bash >/dev/null
	run grep -c call "$TEST_TEMP_DIR/bws.log"
	assert_output "1"
}

# Before trusting that `daemon status --verbose` lists nothing
assert_daemon_was_running() {
	assert_success
	assert_line "fnox daemon running"
}

# replace_token ENTRIES: swap the BWS_ACCESS_TOKEN line for ENTRIES.
# Not `sed -i`, whose arguments differ between GNU and BSD.
replace_token() {
	ENTRIES="$1" awk '/^BWS_ACCESS_TOKEN = / { print ENVIRON["ENTRIES"]; next } 1' fnox.toml >fnox.toml.new
	mv fnox.toml.new fnox.toml
}

# A token whose provider fails, so that its `default` supplies it
write_fallback_config() {
	write_config 'BWS_ACCESS_TOKEN = { provider = "age", value = "nope", default = "good-token", env = false, if_missing = "warn" }'
	cat >>fnox.toml <<'TOML'

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]
TOML
}

@test "export reports a token that fell back to its default" {
	write_fallback_config

	assert_fnox_success export
	assert_output --partial "api-value"
	assert_output --partial "Falling back to default value for secret 'BWS_ACCESS_TOKEN'"
}

@test "check --strict reports, without counting, a token that fell back to its default" {
	write_fallback_config

	local all
	for all in "" --all; do
		assert_fnox_success check --strict $all
		assert_output --partial "Falling back to default value for secret 'BWS_ACCESS_TOKEN'"
	done
}

@test "get reports a token that fell back to its default" {
	write_fallback_config

	assert_fnox_success get API_KEY
	assert_output --partial "api-value"
	assert_output --partial "Falling back to default value for secret 'BWS_ACCESS_TOKEN'"
}

@test "an environment variable does not hide a failed input of a token" {
	write_fallback_config
	replace_token 'BWS_ACCESS_TOKEN = { default = "${BASE}", env = false }
BASE = { provider = "age", value = "nope", env = false }'
	export BASE="unrelated" BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success export
	assert_output --partial "api-value"
	assert_output --partial "Error resolving secret 'BASE'"
}

@test "a fallback default does not build a token from an unreadable secret" {
	write_fallback_config
	replace_token 'BWS_ACCESS_TOKEN = { provider = "age", value = "nope", default = "pre-${BASE}", env = false, if_missing = "warn" }
BASE = { provider = "age", value = "nope", env = false }
FNOX_BWS_ACCESS_TOKEN = { default = "${BASE}", env = false }'
	export BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success export
	assert_output --partial "api-value"
}

@test "check --strict counts a token that cannot be post-processed" {
	cat >fnox.toml <<'TOML'
root = true

[providers.op]
type = "1password"

[providers.plain]
type = "plain"

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]

[secrets]
OP_SERVICE_ACCOUNT_TOKEN = { provider = "plain", value = "not json", json_path = "a", env = false, if_missing = "warn" }
API_KEY = { provider = "op", value = "op://vault/item/field", if_missing = "error" }
TOML
	printf '#!/usr/bin/env bash\necho api-value\n' >"$TEST_TEMP_DIR/bin/op"
	chmod +x "$TEST_TEMP_DIR/bin/op"
	unset OP_SERVICE_ACCOUNT_TOKEN FNOX_OP_SERVICE_ACCOUNT_TOKEN

	run "$FNOX_BIN" check --strict
	assert_failure
	assert_output --partial "OP_SERVICE_ACCOUNT_TOKEN"
	refute_output --partial "Configuration is healthy"
}

@test "a provider listing a name does not hide a failed input of that name" {
	write_fallback_config
	replace_token 'BWS_ACCESS_TOKEN = { default = "${OP_SERVICE_ACCOUNT_TOKEN}", env = false }
OP_SERVICE_ACCOUNT_TOKEN = { provider = "age", value = "nope", env = false }'
	printf '\n[providers.unused]\ntype = "1password"\n' >>fnox.toml
	export OP_SERVICE_ACCOUNT_TOKEN="unrelated" BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success export
	assert_output --partial "api-value"
	assert_output --partial "Error resolving secret 'OP_SERVICE_ACCOUNT_TOKEN'"
}

@test "a failure that a retry gets past is not reported as a fallback" {
	cat >fnox.toml <<'TOML'
root = true

[providers.bws]
type = "bitwarden-sm"
project_id = "test-project"

[providers.plain]
type = "plain"

[providers.op]
type = "1password"

[providers.inf]
type = "infisical"

[secrets]
BWS_ACCESS_TOKEN = { provider = "plain", value = "good-token", env = false }
OP_SERVICE_ACCOUNT_TOKEN = { provider = "bws", value = "API_KEY", default = "unused", env = false }
INFISICAL_TOKEN = { default = "${OP_SERVICE_ACCOUNT_TOKEN}", json_path = "a", env = false, if_missing = "warn" }
API_KEY = { provider = "op", value = "op://vault/item/field", if_missing = "ignore" }
OTHER = { provider = "inf", value = "OTHER", if_missing = "ignore" }
TOML
	# fails the first time it is called
	local bws="$TEST_TEMP_DIR/bin/bws"
	{
		head -n 1 "$bws"
		printf '%s\n' "[ -e '$TEST_TEMP_DIR/called' ] || { touch '$TEST_TEMP_DIR/called'; exit 1; }"
		tail -n +2 "$bws"
	} >"$bws.new"
	# Overwrite in place so that the stub stays executable
	cat "$bws.new" >"$bws"
	printf '#!/usr/bin/env bash\necho op-value\n' >"$TEST_TEMP_DIR/bin/op"
	chmod +x "$TEST_TEMP_DIR/bin/op"
	unset OP_SERVICE_ACCOUNT_TOKEN FNOX_OP_SERVICE_ACCOUNT_TOKEN INFISICAL_TOKEN FNOX_INFISICAL_TOKEN

	assert_fnox_success export
	assert_output --partial "INFISICAL_TOKEN"
	refute_output --partial "Falling back to default value for secret 'OP_SERVICE_ACCOUNT_TOKEN'"
}

@test "an optional secret between a token and an unreadable one is not read as empty" {
	write_fallback_config
	# the second token makes BASE part of the read
	replace_token 'BWS_ACCESS_TOKEN = { default = "x-${MID}", env = false }
MID = { provider = "age", value = "nope", default = "${BASE}", env = false, if_missing = "warn" }
BASE = { provider = "age", value = "nope", env = false, if_missing = "error" }
FNOX_BWS_ACCESS_TOKEN = { default = "${BASE}", env = false }'
	export BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success export
	assert_output --partial "api-value"
}

@test "an environment variable does not hide a failed input named by a template" {
	write_fallback_config
	replace_token "BWS_ACCESS_TOKEN = { default = \"\${B{{ 'ASE' }}}\", env = false }
BASE = { provider = \"age\", value = \"nope\", env = false }"
	export BASE="unrelated" BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success export
	assert_output --partial "Error resolving secret 'BASE'"
}

@test "an unused fallback does not make an ambient token count as failed" {
	write_config 'BWS_ACCESS_TOKEN = { provider = "plain", value = "good-token", default = "${OP_SERVICE_ACCOUNT_TOKEN}", env = false }
OP_SERVICE_ACCOUNT_TOKEN = { provider = "age", value = "nope", env = false, if_missing = "warn" }
OTHER = { provider = "op", value = "op://vault/item/field", if_missing = "error" }'
	cat >>fnox.toml <<'TOML'

[providers.op]
type = "1password"

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]
TOML
	printf '#!/usr/bin/env bash\necho op-value\n' >"$TEST_TEMP_DIR/bin/op"
	chmod +x "$TEST_TEMP_DIR/bin/op"
	export OP_SERVICE_ACCOUNT_TOKEN="ambient"

	assert_fnox_success check --strict
	refute_output --partial "OP_SERVICE_ACCOUNT_TOKEN"
}

# A 1Password token that cannot be read, named by the BWS token's `default`
write_input_config() {
	write_config "BWS_ACCESS_TOKEN = $1
OP_SERVICE_ACCOUNT_TOKEN = { provider = \"age\", value = \"nope\", env = false, if_missing = \"warn\" }
OTHER = { provider = \"op\", value = \"op://vault/item/field\", if_missing = \"error\" }"
	cat >>fnox.toml <<'TOML'

[providers.op]
type = "1password"

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]
TOML
	printf '#!/usr/bin/env bash\necho op-value\n' >"$TEST_TEMP_DIR/bin/op"
	chmod +x "$TEST_TEMP_DIR/bin/op"
	export OP_SERVICE_ACCOUNT_TOKEN="ambient"
}

@test "an ambient token does not hide a failed input of a fallback that was needed" {
	write_input_config '{ provider = "age", value = "nope", default = "good-token${OP_SERVICE_ACCOUNT_TOKEN}", env = false, if_missing = "warn" }'
	export BWS_ACCESS_TOKEN="good-token"

	assert_fnox_success export
	assert_output --partial "Error resolving secret 'OP_SERVICE_ACCOUNT_TOKEN'"
}

@test "the unused default of a forwarded token has no inputs" {
	write_input_config '{ value = "item", default = "${OP_SERVICE_ACCOUNT_TOKEN}", env = false }'
	printf '\n[forward]\nsecrets = ["BWS_ACCESS_TOKEN"]\n' >>fnox.toml
	mkdir laptop
	cat >laptop/fnox.toml <<'TOML'
root = true

[forward]
secrets = ["BWS_ACCESS_TOKEN"]

[providers.plain]
type = "plain"

[secrets]
BWS_ACCESS_TOKEN = { provider = "plain", value = "good-token" }
TOML
	local dir
	dir="$(mktemp -d /tmp/fnox-fwd.XXXXXX)"
	(cd laptop && exec "$FNOX_BIN" forward serve --socket "$dir/s" >"$TEST_TEMP_DIR/server.log" 2>&1 3>&-) &
	local server=$!
	for _ in $(seq 100); do
		[[ -S "$dir/s" ]] && break
		sleep 0.1
	done

	FNOX_FORWARD_SOCK="$dir/s" run "$FNOX_BIN" check --strict
	kill "$server"
	rm -rf "$dir"
	assert_success
	refute_output --partial "Error resolving secret"
}

@test "a silent fallback does not hide a failed input of a token" {
	write_input_config '{ provider = "missing", value = "item", default = "good-token${OP_SERVICE_ACCOUNT_TOKEN}", env = false, if_missing = "ignore" }'
	export OP_SERVICE_ACCOUNT_TOKEN="ambient-value"

	assert_fnox_success export
	assert_output --partial "api-value"
	assert_output --partial "Error resolving secret 'OP_SERVICE_ACCOUNT_TOKEN'"
}

@test "the daemon reports a failed input of a token's silent fallback" {
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"
	write_input_config '{ provider = "missing", value = "item", default = "good-token${OP_SERVICE_ACCOUNT_TOKEN}", env = false, if_missing = "ignore" }'
	printf '\n[daemon]\nenabled = true\n' >>fnox.toml

	# The daemon reads secrets itself only for a non-interactive caller
	run "$FNOX_BIN" --non-interactive export
	"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
	assert_success
	assert_output --partial "api-value"
	assert_output --partial "Error resolving secret 'OP_SERVICE_ACCOUNT_TOKEN'"
}

@test "the daemon cache does not hide a failed input of a token's fallback" {
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"
	write_input_config '{ provider = "age", value = "nope", default = "good-token${OP_SERVICE_ACCOUNT_TOKEN}", env = false, if_missing = "warn" }'
	printf '\n[daemon]\nenabled = true\n' >>fnox.toml

	# resolved by the daemon, then by the caller, which hands its values back
	local mode
	for mode in --non-interactive --no-color; do
		"$FNOX_BIN" "$mode" export >/dev/null 2>&1
		run "$FNOX_BIN" "$mode" export
		"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
		assert_success
		assert_output --partial "api-value"
		assert_output --partial "Error resolving secret 'OP_SERVICE_ACCOUNT_TOKEN'"
	done
}

# daemon_token_config ENTRY...: write_input_config with the daemon enabled
daemon_token_config() {
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"
	write_input_config "$1"
	printf '\n[daemon]\nenabled = true\n' >>fnox.toml
}

@test "a direct get does not cache a token built without a failed input" {
	daemon_token_config '{ default = "good-token${OP_SERVICE_ACCOUNT_TOKEN}", env = false }'

	local mode
	for mode in --non-interactive --no-color; do
		run "$FNOX_BIN" "$mode" get BWS_ACCESS_TOKEN
		assert_success
		run "$FNOX_BIN" daemon status --verbose
		"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
		assert_daemon_was_running
		refute_output --partial "BWS_ACCESS_TOKEN"
	done
}

@test "a token built on an incomplete fallback is not cached" {
	daemon_token_config '{ default = "${MID}", env = false }
MID = { default = "good-token${OP_SERVICE_ACCOUNT_TOKEN}", env = false }'

	local mode
	for mode in --non-interactive --no-color; do
		"$FNOX_BIN" "$mode" export >/dev/null 2>&1
		run "$FNOX_BIN" daemon status --verbose
		"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
		assert_daemon_was_running
		refute_output --partial "BWS_ACCESS_TOKEN"
		refute_output --partial "MID"
	done
}

@test "an unused default does not keep a token out of the daemon cache" {
	daemon_token_config '{ provider = "plain", value = "good-token", default = "${OP_SERVICE_ACCOUNT_TOKEN}", env = false }'

	local mode
	for mode in --non-interactive --no-color; do
		"$FNOX_BIN" "$mode" export >/dev/null 2>&1
		run "$FNOX_BIN" daemon status --verbose
		"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
		assert_output --partial "BWS_ACCESS_TOKEN"
	done
}

@test "check reports why a token that only has a default did not load" {
	write_config 'BWS_ACCESS_TOKEN = { default = "good-token", json_path = "field" }'

	run "$FNOX_BIN" check
	assert_output --partial "BWS_ACCESS_TOKEN"
}

@test "the daemon caches nothing from a batch in which a required token failed" {
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"
	write_config 'BWS_ACCESS_TOKEN = { provider = "age", value = "nope", env = false }
OP_SERVICE_ACCOUNT_TOKEN = { provider = "bws", value = "API_KEY", default = "unused", env = false }
OTHER = { provider = "op", value = "op://vault/item/field" }'
	cat >>fnox.toml <<'TOML'

[providers.op]
type = "1password"

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]

[daemon]
enabled = true
TOML
	printf '#!/usr/bin/env bash\necho op-value\n' >"$TEST_TEMP_DIR/bin/op"
	chmod +x "$TEST_TEMP_DIR/bin/op"
	unset OP_SERVICE_ACCOUNT_TOKEN FNOX_OP_SERVICE_ACCOUNT_TOKEN

	# The daemon resolves the first, and hands the second back to this process
	local mode
	for mode in --non-interactive --no-color; do
		"$FNOX_BIN" "$mode" export >/dev/null 2>&1 || true
		run "$FNOX_BIN" daemon status --verbose
		"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
		assert_daemon_was_running
		refute_output --partial "OP_SERVICE_ACCOUNT_TOKEN"
	done
}

@test "the daemon caches nothing from a batch in which a provider's settings failed" {
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"
	write_config 'BWS_ACCESS_TOKEN = { default = "good-token" }
OP_SERVICE_ACCOUNT_TOKEN = { provider = "bws", value = "API_KEY", env = false }
INFISICAL_TOKEN = { provider = "broken", value = "secret/token", if_missing = "ignore", env = false }
OTHER = { provider = "op", value = "op://vault/item/field" }
THIRD = { provider = "infisical", value = "NAME" }'
	cat >>fnox.toml <<'TOML'

[providers.op]
type = "1password"

[providers.infisical]
type = "infisical"

[providers.broken]
type = "vault"
address = "http://127.0.0.1:1"
token = { secret = "NO_SUCH_SECRET" }

[daemon]
enabled = true
TOML
	printf '#!/usr/bin/env bash\necho op-value\n' >"$TEST_TEMP_DIR/bin/op"
	chmod +x "$TEST_TEMP_DIR/bin/op"
	unset OP_SERVICE_ACCOUNT_TOKEN FNOX_OP_SERVICE_ACCOUNT_TOKEN

	"$FNOX_BIN" --non-interactive export >/dev/null 2>&1 || true
	run "$FNOX_BIN" daemon status --verbose
	"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
	assert_daemon_was_running
	refute_output --partial "OP_SERVICE_ACCOUNT_TOKEN"
}

@test "an ignored input whose provider settings failed is not read as empty" {
	write_config 'BWS_ACCESS_TOKEN = { default = "${BASE}" }
BASE = { provider = "broken", value = "secret/base", if_missing = "ignore", env = false }'
	cat >>fnox.toml <<'TOML'

[providers.broken]
type = "vault"
address = "http://127.0.0.1:1"
token = { secret = "NO_SUCH_SECRET" }
TOML
	export BWS_ACCESS_TOKEN=good-token

	assert_fnox_success get API_KEY
	assert_output --partial "api-value"
}
