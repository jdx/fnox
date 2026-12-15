#!/usr/bin/env bats

setup() {
	load 'test_helper/common_setup'
	_common_setup
}

teardown() {
	_common_teardown
}

@test "fnox set --env exec makes an exec-only secret in one command" {
	echo "root = true" >"${FNOX_CONFIG_FILE:-fnox.toml}"

	assert_fnox_success set API_TOKEN token-value --env exec
	run grep 'env = "exec"' "${FNOX_CONFIG_FILE:-fnox.toml}"
	assert_success
}

@test "fnox set records the remaining per-secret fields" {
	echo "root = true" >"${FNOX_CONFIG_FILE:-fnox.toml}"

	assert_fnox_success set CERT --as-file true --read-only true --daemon-cache false \
		--cache-ttl 5m --max-cache-ttl 1h --json-path nested.key </dev/null
	run cat "${FNOX_CONFIG_FILE:-fnox.toml}"
	assert_output --partial "as_file = true"
	assert_output --partial "read_only = true"
	assert_output --partial "daemon_cache = false"
	assert_output --partial 'cache_ttl = "5m"'
	assert_output --partial 'max_cache_ttl = "1h"'
	assert_output --partial 'json_path = "nested.key"'
}

@test "fnox set --line replaces a recorded json_path" {
	echo "root = true" >"${FNOX_CONFIG_FILE:-fnox.toml}"

	assert_fnox_success set LOGIN --json-path user </dev/null
	assert_fnox_success set LOGIN --line 2 </dev/null
	run cat "${FNOX_CONFIG_FILE:-fnox.toml}"
	assert_output --partial "line = 2"
	refute_output --partial "json_path"
}

@test "fnox set rejects --json-path with --line" {
	echo "root = true" >"${FNOX_CONFIG_FILE:-fnox.toml}"

	assert_fnox_failure set LOGIN --json-path user --line 2 </dev/null
}

@test "fnox set rejects a bad --cache-ttl and --line 0" {
	echo "root = true" >"${FNOX_CONFIG_FILE:-fnox.toml}"

	assert_fnox_failure set LOGIN --cache-ttl soon </dev/null
	assert_output --partial "--cache-ttl"
	assert_fnox_failure set LOGIN --line 0 </dev/null
}

@test "fnox set --dry-run shows the per-secret fields without writing them" {
	echo "root = true" >"${FNOX_CONFIG_FILE:-fnox.toml}"

	assert_fnox_success set API_TOKEN --env exec --line 2 --cache-ttl 5m --dry-run </dev/null
	assert_output --partial "env: \"exec\""
	assert_output --partial "line: 2"
	assert_output --partial "cache_ttl: 5m"
	run grep API_TOKEN "${FNOX_CONFIG_FILE:-fnox.toml}"
	assert_failure
}
