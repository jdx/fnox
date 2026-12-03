#!/usr/bin/env bats

setup() {
	load 'test_helper/common_setup'
	_common_setup
}

teardown() {
	_common_teardown
}

@test "fnox set reads piped stdin when --description is given" {
	cat >fnox.toml <<EOF
root = true
[providers.plain]
type = "plain"
[secrets]
EOF

	run bash -c "echo piped-value | '$FNOX_BIN' set A -p plain -d 'desc'"
	assert_success

	run "$FNOX_BIN" get A
	assert_success
	assert_output "piped-value"
	run grep 'description = "desc"' fnox.toml
	assert_success
}

@test "fnox set -d with empty stdin sets only metadata" {
	cat >fnox.toml <<EOF
root = true
[providers.plain]
type = "plain"
[secrets]
EOF

	run bash -c "'$FNOX_BIN' set A -d 'desc' </dev/null"
	assert_success
	run grep 'description = "desc"' fnox.toml
	assert_success
	run grep -E '^[[:space:]]*A[[:space:]]*=.*(value|default)[[:space:]]*=' fnox.toml
	assert_failure
}

@test "fnox set --default with empty stdin sets only metadata" {
	cat >fnox.toml <<EOF
root = true
[providers.plain]
type = "plain"
[secrets]
EOF

	run bash -c "'$FNOX_BIN' set A --default 'fallback' </dev/null"
	assert_success
	run grep 'default = "fallback"' fnox.toml
	assert_success
	run grep -E '^[[:space:]]*A[[:space:]]*=.*value[[:space:]]*=' fnox.toml
	assert_failure
}

@test "fnox set --if-missing with empty stdin sets only metadata" {
	cat >fnox.toml <<EOF
root = true
[providers.plain]
type = "plain"
[secrets]
EOF

	run bash -c "'$FNOX_BIN' set A --if-missing warn </dev/null"
	assert_success
	run grep 'if_missing = "warn"' fnox.toml
	assert_success
	run grep -E '^[[:space:]]*A[[:space:]]*=.*(value|default)[[:space:]]*=' fnox.toml
	assert_failure
}

@test "fnox set --sensitive=false records the setting without asking for a value" {
	cat >fnox.toml <<EOF2
root = true
[providers.plain]
type = "plain"
[secrets]
A = { provider = "plain", value = "info" }
EOF2

	run bash -c "'$FNOX_BIN' set A --sensitive=false </dev/null"
	assert_success
	run grep 'sensitive = false' fnox.toml
	assert_success
	run "$FNOX_BIN" get A
	assert_output "info"
}
