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
