#!/usr/bin/env bats
#
# Tests for the three-state `env` mode (true / "exec" / false) and the
# top-level `env` default, which keeps secrets out of the interactive shell
# (e.g. away from AI coding agents) while still injecting them into
# `fnox exec` subprocesses.
#

setup() {
	load 'test_helper/common_setup'
	_common_setup

	# root = true stops config recursion into parent directories (the test
	# temp dir lives inside the fnox repo, which has its own fnox.toml)
	cat >fnox.toml <<'EOF'
root = true
env = "exec"

[providers.plain]
type = "plain"

[secrets]
SHELL_OK = { provider = "plain", value = "shell-value", env = true }
EXEC_ONLY = { provider = "plain", value = "exec-value" }
HIDDEN = { provider = "plain", value = "hidden-value", env = false }
EOF
}

teardown() {
	_common_teardown
}

@test "hook-env only injects env=true secrets under top-level env=exec" {
	run "$FNOX_BIN" hook-env -s bash
	assert_success
	assert_output --partial "shell-value"
	refute_output --partial "exec-value"
	refute_output --partial "hidden-value"
}

@test "exec injects inherited exec-mode secrets but not env=false" {
	run "$FNOX_BIN" exec -- sh -c 'echo "${SHELL_OK}:${EXEC_ONLY}:${HIDDEN:-unset}"'
	assert_success
	assert_output "shell-value:exec-value:unset"
}

@test "export excludes exec-only and hidden secrets by default" {
	run "$FNOX_BIN" export
	assert_success
	assert_output --partial "SHELL_OK=shell-value"
	refute_output --partial "exec-value"
	refute_output --partial "hidden-value"
}

@test "export --all includes every secret" {
	run "$FNOX_BIN" export --all
	assert_success
	assert_output --partial "SHELL_OK=shell-value"
	assert_output --partial "EXEC_ONLY=exec-value"
	assert_output --partial "HIDDEN=hidden-value"
}

@test "get retrieves secrets regardless of env mode" {
	run "$FNOX_BIN" get EXEC_ONLY
	assert_success
	assert_output "exec-value"

	run "$FNOX_BIN" get HIDDEN
	assert_success
	assert_output "hidden-value"
}

@test "per-secret env=exec works without a top-level default" {
	cat >fnox.toml <<'EOF'
root = true

[providers.plain]
type = "plain"

[secrets]
NORMAL = { provider = "plain", value = "normal-value" }
EXEC_ONLY = { provider = "plain", value = "exec-value", env = "exec" }
EOF

	run "$FNOX_BIN" hook-env -s bash
	assert_success
	assert_output --partial "normal-value"
	refute_output --partial "exec-value"

	run "$FNOX_BIN" exec -- sh -c 'echo "${NORMAL}:${EXEC_ONLY}"'
	assert_success
	assert_output "normal-value:exec-value"
}

@test "local override can flip the top-level env default" {
	# fnox.local.toml loads after fnox.toml, so its top-level env wins
	cat >fnox.local.toml <<'EOF'
env = true
EOF

	run "$FNOX_BIN" hook-env -s bash
	assert_success
	assert_output --partial "shell-value"
	assert_output --partial "exec-value"
	refute_output --partial "hidden-value"
}

@test "exec resolves env=false secrets only when an injected secret depends on them" {
	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/pass" <<'STUB'
#!/bin/sh
for last; do :; done
printf '%s\n' "$last" >>"$PASS_CALLS"
printf 'v-%s\n' "$last"
STUB
	chmod +x "$TEST_TEMP_DIR/bin/pass"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export PASS_CALLS="$TEST_TEMP_DIR/pass-calls"

	cat >fnox.toml <<'EOF'
root = true

[providers.pass]
type = "password-store"

[secrets]
UNUSED = { provider = "pass", value = "unused/path", env = false }
BASE_URL = { provider = "pass", value = "base/path", env = false }
APP_URL = { default = "${BASE_URL}/app" }
EOF

	run "$FNOX_BIN" exec -- sh -c 'echo "${APP_URL}:${BASE_URL:-unset}:${UNUSED:-unset}"'
	assert_success
	assert_output "v-base/path/app:unset:unset"
	run grep -c unused/path "$PASS_CALLS"
	assert_output 0
}

@test "a project env default does not loosen the global one for global secrets" {
	export FNOX_CONFIG_DIR="$TEST_TEMP_DIR/global-config"
	mkdir -p "$FNOX_CONFIG_DIR"
	cat >"$FNOX_CONFIG_DIR/config.toml" <<'EOF'
env = "exec"

[secrets]
GLOBAL_EXAMPLE = { default = "global-value" }
GLOBAL_OPEN = { default = "open-value", env = true }
EOF
	cat >fnox.toml <<'EOF'
root = true
env = true

[secrets]
PROJECT_EXAMPLE = { default = "project-value" }
EOF

	for args in "hook-env -s bash" "export" "-c ./fnox.toml export"; do
		# shellcheck disable=SC2086
		run "$FNOX_BIN" $args
		assert_success
		assert_output --partial "project-value"
		assert_output --partial "open-value"
		refute_output --partial "global-value"
	done

	run "$FNOX_BIN" exec -- sh -c 'echo "${GLOBAL_EXAMPLE}:${PROJECT_EXAMPLE}"'
	assert_success
	assert_output "global-value:project-value"
}

@test "fnox set on a global secret in a project keeps the global env limit" {
	export FNOX_CONFIG_DIR="$TEST_TEMP_DIR/global-config"
	mkdir -p "$FNOX_CONFIG_DIR"
	cat >"$FNOX_CONFIG_DIR/config.toml" <<'EOF'
env = "exec"

[providers.plain]
type = "plain"

[secrets]
GLOBAL_EXAMPLE = { provider = "plain", value = "global-value" }
EOF
	printf 'root = true\nenv = true\n' >fnox.toml

	run "$FNOX_BIN" set GLOBAL_EXAMPLE --description "for this project"
	assert_success
	run grep GLOBAL_EXAMPLE fnox.toml
	assert_success

	run "$FNOX_BIN" export
	assert_success
	refute_output --partial "global-value"
	run "$FNOX_BIN" exec -- printenv GLOBAL_EXAMPLE
	assert_success
	assert_output "global-value"
}

@test "fnox set on a global secret in a project with a default provider keeps the limit" {
	export FNOX_CONFIG_DIR="$TEST_TEMP_DIR/global-config"
	mkdir -p "$FNOX_CONFIG_DIR"
	cat >"$FNOX_CONFIG_DIR/config.toml" <<'EOF'
env = "exec"
default_provider = "plain"

[providers.plain]
type = "plain"

[secrets]
GLOBAL_EXAMPLE = { value = "global-value" }
EOF
	printf 'root = true\nenv = true\n' >fnox.toml

	run "$FNOX_BIN" set GLOBAL_EXAMPLE --description "for this project"
	assert_success
	run grep GLOBAL_EXAMPLE fnox.toml
	assert_success

	run "$FNOX_BIN" export
	assert_success
	refute_output --partial "global-value"
	run "$FNOX_BIN" exec -- printenv GLOBAL_EXAMPLE
	assert_success
	assert_output "global-value"
}

@test "fnox set --global names the project's default provider in the copy" {
	export FNOX_CONFIG_DIR="$TEST_TEMP_DIR/global-config"
	mkdir -p "$FNOX_CONFIG_DIR"
	cat >"$FNOX_CONFIG_DIR/config.toml" <<'EOF'
env = "exec"
default_provider = "global-plain"

[providers.global-plain]
type = "plain"

[providers.plain]
type = "plain"
EOF
	cat >fnox.toml <<'EOF'
root = true
default_provider = "plain"

[secrets]
TOKEN = { value = "token-value" }
EOF

	run "$FNOX_BIN" set TOKEN --global --description "copied"
	assert_success
	run grep -E '^TOKEN.*provider ?= ?"plain"' "$FNOX_CONFIG_DIR/config.toml"
	assert_success
}

@test "fnox set on a default-only global secret keeps the global env limit" {
	export FNOX_CONFIG_DIR="$TEST_TEMP_DIR/global-config"
	mkdir -p "$FNOX_CONFIG_DIR"
	cat >"$FNOX_CONFIG_DIR/config.toml" <<'EOF'
env = "exec"
default_provider = "plain"

[providers.plain]
type = "plain"

[secrets]
GLOBAL_EXAMPLE = { default = "global-value" }
EOF
	printf 'root = true\nenv = true\n' >fnox.toml

	run "$FNOX_BIN" set GLOBAL_EXAMPLE --description "for this project"
	assert_success
	run "$FNOX_BIN" export
	assert_success
	refute_output --partial "global-value"
}

@test "fnox set on a profile copy of a global secret keeps the global env limit" {
	export FNOX_CONFIG_DIR="$TEST_TEMP_DIR/global-config"
	mkdir -p "$FNOX_CONFIG_DIR" child
	cat >"$FNOX_CONFIG_DIR/config.toml" <<'EOF'
env = "exec"
default_provider = "plain"

[providers.plain]
type = "plain"

[secrets]
GLOBAL_EXAMPLE = { value = "global-value" }
EOF
	cat >fnox.toml <<'EOF'
root = true
env = true

[profiles.dev.secrets]
GLOBAL_EXAMPLE = { value = "global-value" }
EOF
	touch child/fnox.toml
	cd child

	run "$FNOX_BIN" -P dev set GLOBAL_EXAMPLE --description "child"
	assert_success
	run grep GLOBAL_EXAMPLE fnox.toml
	assert_success
	run "$FNOX_BIN" -P dev export
	assert_success
	refute_output --partial "global-value"
	run "$FNOX_BIN" -P dev exec -- printenv GLOBAL_EXAMPLE
	assert_success
	assert_output "global-value"
}
