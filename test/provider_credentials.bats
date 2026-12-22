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
