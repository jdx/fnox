#!/usr/bin/env bats
#
# Bitwarden: one `bw` at a time
#
# Every `bw` command rewrites its data.json, and one that starts during another's
# write can empty the file and log the user out. The stub `bw` here fails when a
# second one runs on the same data directory.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	mkdir -p "$TEST_TEMP_DIR/bin" "$TEST_TEMP_DIR/bw-data"
	cat >"$TEST_TEMP_DIR/bin/bw" <<'STUB'
#!/usr/bin/env bash
if ! mkdir "$BITWARDENCLI_APPDATA_DIR/running" 2>/dev/null; then
	echo "another bw is running" >&2
	exit 1
fi
sleep "${STUB_SECONDS:-0.1}"
rmdir "$BITWARDENCLI_APPDATA_DIR/running"
echo "value-of-$3"
STUB
	chmod +x "$TEST_TEMP_DIR/bin/bw"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export BITWARDENCLI_APPDATA_DIR="$TEST_TEMP_DIR/bw-data"
	export FNOX_BW_SESSION=test-session

	cat >fnox.toml <<'TOML'
root = true

[providers.one]
type = "bitwarden"

[providers.two]
type = "bitwarden"

[secrets]
A = { provider = "one", value = "a", if_missing = "error" }
B = { provider = "one", value = "b", if_missing = "error" }
C = { provider = "one", value = "c", if_missing = "error" }
D = { provider = "two", value = "d", if_missing = "error" }
E = { provider = "two", value = "e", if_missing = "error" }
TOML
}

teardown() {
	_common_teardown
}

@test "bitwarden runs one bw at a time across secrets and providers" {
	run "$FNOX_BIN" exec -- sh -c 'echo $A $B $C $D $E'
	assert_success
	assert_output "value-of-a value-of-b value-of-c value-of-d value-of-e"
}

@test "bitwarden runs one bw at a time across fnox processes" {
	"$FNOX_BIN" get A >"$TEST_TEMP_DIR/a" 2>&1 &
	"$FNOX_BIN" get B >"$TEST_TEMP_DIR/b" 2>&1 &
	"$FNOX_BIN" get D >"$TEST_TEMP_DIR/d" 2>&1 &
	wait
	run cat "$TEST_TEMP_DIR/a" "$TEST_TEMP_DIR/b" "$TEST_TEMP_DIR/d"
	assert_output "value-of-a
value-of-b
value-of-d"
}

@test "bitwarden runs one bw at a time across fnox state directories" {
	FNOX_STATE_DIR="$TEST_TEMP_DIR/state-a" "$FNOX_BIN" get A >"$TEST_TEMP_DIR/a" 2>&1 &
	XDG_STATE_HOME="$TEST_TEMP_DIR/state-b" "$FNOX_BIN" get B >"$TEST_TEMP_DIR/b" 2>&1 &
	"$FNOX_BIN" get D >"$TEST_TEMP_DIR/d" 2>&1 &
	wait
	run cat "$TEST_TEMP_DIR/a" "$TEST_TEMP_DIR/b" "$TEST_TEMP_DIR/d"
	assert_output "value-of-a
value-of-b
value-of-d"
}

@test "bitwarden runs one bw at a time when the default state directory can't be created" {
	touch "$HOME/.local"
	XDG_STATE_HOME="$TEST_TEMP_DIR/state" run "$FNOX_BIN" exec -- sh -c 'echo $A $B $C $D $E'
	assert_success
	assert_output "value-of-a value-of-b value-of-c value-of-d value-of-e"
}

@test "bitwarden waits for a bw that outlived --timeout" {
	STUB_SECONDS=3 run "$FNOX_BIN" get A --timeout 1s
	assert_failure
	assert [ -d "$BITWARDENCLI_APPDATA_DIR/running" ]
	run "$FNOX_BIN" get B
	assert_success
	assert_output "value-of-b"
}
