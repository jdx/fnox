#!/usr/bin/env bats
#
# --timeout / FNOX_TIMEOUT: stop waiting on a provider that does not answer,
# such as `op` waiting for the 1Password app to approve a read.
#
# Uses a stub `op` on PATH that hangs for items named "hang".

setup() {
	load 'test_helper/common_setup'
	_common_setup
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/op" <<'STUB'
#!/usr/bin/env bash
ref="${@: -1}"
for arg in "$@"; do
	case "$arg" in op://*) ref="$arg" ;; esac
done
case "$ref" in
*/hang/*)
	echo $$ >>"$OP_STUB_PIDS"
	exec sleep 30
	;;
esac
printf 'fast-value'
STUB
	chmod +x "$TEST_TEMP_DIR/bin/op"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export OP_SERVICE_ACCOUNT_TOKEN=test-token
	export OP_STUB_PIDS="$TEST_TEMP_DIR/op-pids"

	cat >fnox.toml <<'EOF'
root = true

[providers.op]
type = "1password"
vault = "test"

[secrets]
FAST = { provider = "op", value = "fast" }
SLOW = { provider = "op", value = "hang", if_missing = "warn" }
EOF
}

teardown() {
	"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
	if [ -f "$OP_STUB_PIDS" ]; then
		xargs kill <"$OP_STUB_PIDS" >/dev/null 2>&1 || true
	fi
	_common_teardown
}

@test "get --timeout fails when the provider does not answer" {
	start=$SECONDS
	run "$FNOX_BIN" get SLOW --timeout 1s
	assert_failure
	assert_output --partial "provider 'op' did not answer within 1s"
	[ $((SECONDS - start)) -lt 10 ]
}

@test "FNOX_TIMEOUT sets the timeout" {
	start=$SECONDS
	FNOX_TIMEOUT=1 run "$FNOX_BIN" get SLOW
	assert_failure
	assert_output --partial "did not answer within 1s"
	[ $((SECONDS - start)) -lt 10 ]
}

@test "get --timeout does not affect a provider that answers" {
	run "$FNOX_BIN" get FAST --timeout 5s
	assert_success
	assert_output "fast-value"
}

@test "exec --timeout warns and runs the command without a timed-out secret" {
	cat >fnox.toml <<'EOF'
root = true

[providers.op]
type = "1password"
vault = "test"

[providers.plain]
type = "plain"

[secrets]
FAST = { provider = "plain", value = "fast-value" }
SLOW = { provider = "op", value = "hang", if_missing = "warn" }
EOF
	start=$SECONDS
	run "$FNOX_BIN" exec --timeout 1s -- sh -c 'echo "FAST=$FAST SLOW=${SLOW-unset}"'
	assert_success
	assert_output --partial "did not answer within 1s"
	assert_output --partial "FAST=fast-value SLOW=unset"
	[ $((SECONDS - start)) -lt 10 ]
}

@test "exec --timeout does not limit the command itself" {
	run "$FNOX_BIN" exec --timeout 1s --only FAST -- sh -c 'sleep 2; echo "$FAST"'
	assert_success
	assert_output "fast-value"
}

@test "export --timeout fails for a secret with if_missing = error" {
	run "$FNOX_BIN" --if-missing error export --timeout 1s
	assert_failure
	assert_output --partial "did not answer within 1s"
}

@test "--timeout rejects an invalid duration" {
	run "$FNOX_BIN" get FAST --timeout soon
	assert_failure
	assert_output --partial "--timeout"
}

@test "get --timeout bounds the wait for a non-interactive daemon read" {
	cat >>fnox.toml <<'EOF'

[daemon]
enabled = true
EOF
	start=$SECONDS
	run "$FNOX_BIN" --non-interactive get SLOW --timeout 2s
	assert_failure
	assert_output --partial "did not answer within 2s"
	[ $((SECONDS - start)) -lt 15 ]
}

@test "--timeout 0 overrides FNOX_TIMEOUT with no timeout" {
	FNOX_TIMEOUT=1 run "$FNOX_BIN" exec --timeout 0 --only FAST -- sh -c 'echo "$FAST"'
	assert_success
	assert_output "fast-value"
}
