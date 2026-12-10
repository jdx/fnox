#!/usr/bin/env bats

setup() {
	load 'test_helper/common_setup'
	_common_setup
}

teardown() {
	_common_teardown
}

# Regression: `fnox get` used to panic with "failed printing to stdout:
# Broken pipe (os error 32)" when its stdout was closed early — e.g.
# `fnox get FOO | head -c 0` or any pipeline where the reader exits before
# fnox writes. Rust inherits SIG_IGN for SIGPIPE from libc, so writes to a
# closed pipe return EPIPE and `println!` panics. The fix resets SIGPIPE to
# SIG_DFL in main() so fnox dies from the signal like a normal Unix tool.
@test "fnox get does not panic when stdout pipe is closed" {
	cat >fnox.toml <<'EOF'
root = true

[providers.age]
type = "age"
recipients = ["age1exampleexampleexampleexampleexampleexampleexampleexampleexampleexample"]

[secrets]
PIPE_TEST = { default = "hello" }
EOF

	# `false` exits immediately, closing the read end of the pipe before
	# fnox writes. Without the SIGPIPE reset, fnox panics on the write.
	run bash -c '"$FNOX_BIN" get PIPE_TEST | false; echo "fnox_exit=${PIPESTATUS[0]}"'

	refute_output --partial "Main thread panicked"
	refute_output --partial "failed printing to stdout"
	# Buggy behavior exited 1 via the miette panic handler. Fixed behavior
	# exits 0 (write fit in the pipe buffer before the reader closed) or
	# 141 (128 + SIGPIPE). Use refute_line so "1" doesn't substring-match
	# "141".
	refute_line "fnox_exit=1"
}

# Regression (#1111): `fnox proxy run` was killed by SIGPIPE when a client
# closed a rule-domain connection before fnox wrote the response, leaving the
# child pointed at a dead proxy. The proxy must ignore SIGPIPE, while the
# command it runs still starts with the default disposition.
@test "proxy run ignores SIGPIPE but its command does not" {
	if [[ ! -r /proc/self/status ]]; then
		skip "needs /proc"
	fi
	cat >fnox.toml <<'EOF2'
root = true

[secrets]
API_TOKEN = { default = "dummy" }

[[proxy.rules]]
secret = "API_TOKEN"
domain = "api.example.com"
EOF2

	# SigIgn is a hex mask; SIGPIPE is signal 13, bit 0x1000.
	run "$FNOX_BIN" proxy run -- bash -c '
		sigpipe_ignored() { local mask; mask=$(awk "/^SigIgn:/ {print \$2}" "/proc/$1/status"); echo $(( (0x$mask & 0x1000) != 0 )); }
		echo "proxy=$(sigpipe_ignored $PPID)"
		echo "child=$(sigpipe_ignored $$)"
	'
	assert_success
	assert_line "proxy=1"
	assert_line "child=0"
}

# A provider CLI that fails early, say because it is not signed in, can exit
# without reading what fnox writes to its stdin. fnox used to die of SIGPIPE
# on that write, exiting 141 with no message. It must report the CLI's error.
@test "a provider CLI that exits without reading its input does not kill fnox" {
	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/op" <<'STUB'
#!/usr/bin/env bash
echo '[ERROR] 2026/12/10 00:00:00 You are not currently signed in.' >&2
exit 1
STUB
	chmod +x "$TEST_TEMP_DIR/bin/op"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export OP_SERVICE_ACCOUNT_TOKEN=test-token

	# An item name larger than a pipe holds makes the `op inject` template
	# fill the pipe, so fnox's write always meets the closed end.
	big=$(head -c 100000 /dev/zero | tr '\0' x)
	cat >fnox.toml <<EOF2
root = true

[providers.op]
type = "1password"
vault = "test"

[secrets]
BIG = { provider = "op", value = "$big", if_missing = "error" }
SMALL = { provider = "op", value = "small", if_missing = "error" }
EOF2

	run bash -c '"$FNOX_BIN" --non-interactive export; echo "fnox_exit=$?"'
	refute_line "fnox_exit=141"
	refute_line "fnox_exit=0"
	assert_output --partial "not currently signed in"
}

# A read that times out falls back to the secret's default, which fnox then
# prints. A Lua plugin still writing to a command's stdin at that point must
# not leave SIGPIPE ignored, or printing to a closed stdout panics instead of
# ending fnox quietly.
@test "a timed-out Lua command write does not stop a closed stdout ending fnox" {
	mkdir -p plugins
	cat >plugins/stuck.lua <<'LUA'
local cmd = require("fnox.cmd")
return {
  get = function(ctx, ref)
    -- More than a pipe holds, to a command that never reads it.
    cmd.run("sleep 10", { stdin = string.rep("x", 1000000) })
    return "unreachable"
  end,
}
LUA
	cat >fnox.toml <<'EOF2'
root = true

[providers.stuck]
type = "lua"
plugin = "./plugins/stuck.lua"

[secrets]
STUCK = { provider = "stuck", value = "x", default = "fallback" }
EOF2

	run bash -c '"$FNOX_BIN" get STUCK --timeout 1s | false; echo "fnox_exit=${PIPESTATUS[0]}"'
	refute_output --partial "panicked"
	refute_output --partial "failed printing to stdout"
	refute_line "fnox_exit=1"
}
