#!/usr/bin/env bats
#
# --timeout / FNOX_TIMEOUT: stop waiting on a provider that does not answer,
# such as `op` waiting for the 1Password app to approve a read.
#
# Uses a stub `op` on PATH. Items named "hang" never answer, "slow" answers
# after two seconds, and "flaky" hangs only while $TEST_TEMP_DIR/hang exists.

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
# Like the real CLI, `op inject` reads its template before answering. A stub
# that exits without reading can close the pipe before fnox writes to it,
# and fnox then dies of SIGPIPE with no output.
if [ "$1" = inject ]; then
	cat >/dev/null
fi
case "$ref" in
*/hang/* | */flaky/*)
	if [ "${ref#*/flaky/}" = "$ref" ] || [ -f "$OP_STUB_HANG" ]; then
		echo $$ >>"$OP_STUB_PIDS"
		exec sleep 30
	fi
	;;
*/slow/*) sleep 2 ;;
esac
printf 'fast-value'
STUB
	chmod +x "$TEST_TEMP_DIR/bin/op"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export OP_SERVICE_ACCOUNT_TOKEN=test-token
	export OP_STUB_PIDS="$TEST_TEMP_DIR/op-pids"
	export OP_STUB_HANG="$TEST_TEMP_DIR/hang"

	cat >fnox.toml <<'EOF'
root = true

[providers.op]
type = "1password"
vault = "test"

[secrets]
FAST = { provider = "op", value = "fast" }
SLOW = { provider = "op", value = "hang", if_missing = "warn" }
LATE = { provider = "op", value = "slow" }
FLAKY = { provider = "op", value = "flaky", default = "fallback" }
EOF
}

daemon_on() {
	cat >>fnox.toml <<'EOF'

[daemon]
enabled = true
EOF
}

teardown() {
	# Hung reads first: a daemon serving one cannot stop until it ends.
	if [ -f "$OP_STUB_PIDS" ]; then
		xargs kill <"$OP_STUB_PIDS" >/dev/null 2>&1 || true
	fi
	if [ -n "${BUSY_PID:-}" ]; then
		kill "$BUSY_PID" >/dev/null 2>&1 || true
	fi
	"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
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

	run "$FNOX_BIN" get FAST --timeout 18446744073709551615s
	assert_failure
	assert_output --partial "timeout is too large"
}

@test "get --timeout bounds the wait for a non-interactive daemon read" {
	daemon_on
	start=$SECONDS
	run "$FNOX_BIN" --non-interactive get SLOW --timeout 2s
	assert_failure
	assert_output --partial "provider 'op' did not answer within 2s"
	[ $((SECONDS - start)) -lt 15 ]
}

@test "the daemon applies if_missing to a read that timed out" {
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.op]
type = "1password"
vault = "test"

[providers.plain]
type = "plain"

[secrets]
FAST = { provider = "plain", value = "fast-value" }
SLOW = { provider = "op", value = "hang", if_missing = "warn" }
EOF
	run "$FNOX_BIN" --non-interactive exec --timeout 1s -- sh -c 'echo "FAST=$FAST SLOW=${SLOW-unset}"'
	assert_success
	assert_output --partial "did not answer within 1s"
	assert_output --partial "FAST=fast-value SLOW=unset"
}

@test "a daemon that does not answer in time is bypassed with per-secret handling" {
	cat >fnox.toml <<'EOF'
root = true

[daemon]
enabled = true

[providers.op]
type = "1password"
vault = "test"

[providers.plain]
type = "plain"

[secrets]
FAST = { provider = "plain", value = "fast-value" }
SLOW = { provider = "op", value = "hang", if_missing = "warn" }
EOF
	# A read with no timeout keeps the daemon busy
	"$FNOX_BIN" --non-interactive get SLOW >/dev/null 2>&1 &
	BUSY_PID=$!
	for _ in $(seq 50); do
		[ -s "$OP_STUB_PIDS" ] && break
		sleep 0.2
	done
	[ -s "$OP_STUB_PIDS" ]

	start=$SECONDS
	run "$FNOX_BIN" --non-interactive exec --timeout 1s -- sh -c 'echo "FAST=$FAST SLOW=${SLOW-unset}"'
	assert_success
	assert_output --partial "the fnox daemon did not answer within 1s; resolving without it"
	assert_output --partial "FAST=fast-value SLOW=unset"
	[ $((SECONDS - start)) -lt 15 ]
}

@test "the daemon does not cache a default used because a read timed out" {
	daemon_on
	touch "$OP_STUB_HANG"
	run "$FNOX_BIN" --non-interactive get FLAKY --timeout 1s
	assert_success
	assert_output --partial "fallback"

	rm "$OP_STUB_HANG"
	run "$FNOX_BIN" --non-interactive get FLAKY --timeout 5s
	assert_success
	assert_output "fast-value"
}

@test "a foreground read does not cache a default used because it timed out" {
	daemon_on
	touch "$OP_STUB_HANG"
	run "$FNOX_BIN" get FLAKY --timeout 1s
	assert_success
	assert_output --partial "fallback"

	rm "$OP_STUB_HANG"
	run "$FNOX_BIN" get FLAKY --timeout 5s
	assert_success
	assert_output "fast-value"
}

@test "--timeout 0 overrides FNOX_TIMEOUT with no timeout" {
	FNOX_TIMEOUT=1 run "$FNOX_BIN" get LATE
	assert_failure
	assert_output --partial "did not answer within 1s"

	FNOX_TIMEOUT=1 run "$FNOX_BIN" get LATE --timeout 0
	assert_success
	assert_output "fast-value"
}

@test "a timed-out op read is stopped" {
	run "$FNOX_BIN" get SLOW --timeout 1s
	assert_failure
	pid=$(cat "$OP_STUB_PIDS")
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.2
	done
	run kill -0 "$pid"
	assert_failure
}

@test "get --timeout falls back to the secret's default" {
	touch "$OP_STUB_HANG"
	run "$FNOX_BIN" get FLAKY --timeout 1s
	assert_success
	assert_output --partial "fallback"
}
