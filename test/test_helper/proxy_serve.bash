#!/usr/bin/env bash
#
# `fnox proxy serve`, and a real sshd on 127.0.0.1 with a key that can only run
# `fnox proxy accept`.

# Sets up a project with a rule for buildbox and the domain $1
setup_serve() {
	export NO_COLOR=1
	export FNOX_AUDIT_PATH="$TEST_TEMP_DIR/audit.log"
	SSHD_PID=""
	SERVE_PID=""
	# A socket's path must be short, and bats' own directory may not be
	SOCKET_DIR="$(mktemp -d /tmp/fnox-serve.XXXXXX)"
	SOCKET="$SOCKET_DIR/s"
	# The rule targets loopback, so no request leaves the machine: the proxy
	# injects the value and tries the upstream, where nothing listens.
	cat >fnox.toml <<CONFIG
root = true

[audit]
enabled = true

[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "real-secret-value" }

[proxy]
allow_private = ["127.0.0.1", "::1"]

[[proxy.rules]]
secret = "API_TOKEN"
placeholder = "placeholder-token"
domain = "$1"
paths = ["/allowed", "/allowed/**", "/api/v3/allowed"]
machines = ["buildbox"]
CONFIG
}

teardown_serve() {
	local pid
	for pid in "$SERVE_PID" "$SSHD_PID" "${RELAY_PID:-}"; do
		[[ -z $pid ]] || kill -9 "$pid" 2>/dev/null || true
	done
	[[ -z ${SOCKET_DIR:-} ]] || rm -rf "$SOCKET_DIR"
}

start_serve() {
	"$FNOX_BIN" proxy serve --socket "$SOCKET" >"$TEST_TEMP_DIR/serve.log" 2>&1 3>&- &
	SERVE_PID=$!
	for _ in $(seq 1 100); do
		grep -q "serving buildbox" serve.log && return
		sleep 0.1
	done
	fail "serve did not start: $(cat serve.log)"
}

# Starts an sshd whose only key may run `fnox proxy accept $1`
start_sshd() {
	local sshd
	sshd="$(PATH="$PATH:/usr/sbin" command -v sshd)" || skip "sshd not installed"
	command -v ssh >/dev/null || skip "ssh not installed"
	ssh-keygen -q -t ed25519 -N "" -f host_key
	ssh-keygen -q -t ed25519 -N "" -f user_key
	echo "restrict,command=\"$FNOX_BIN proxy accept --socket $SOCKET $1\" $(cat user_key.pub)" >keys
	for _ in 1 2 3 4 5; do
		SSHD_PORT=$((20000 + RANDOM % 20000))
		cat >sshd_config <<CONFIG
ListenAddress 127.0.0.1
Port $SSHD_PORT
HostKey $TEST_TEMP_DIR/host_key
AuthorizedKeysFile $TEST_TEMP_DIR/keys
PidFile none
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
Subsystem sftp internal-sftp
CONFIG
		"$sshd" -D -f "$TEST_TEMP_DIR/sshd_config" -E "$TEST_TEMP_DIR/sshd.log" 3>&- &
		SSHD_PID=$!
		# shellcheck disable=SC2034 # used by the tests
		SSH=(ssh -F none -p "$SSHD_PORT" -i "$TEST_TEMP_DIR/user_key" -o IdentitiesOnly=yes -o BatchMode=yes
			-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR 127.0.0.1)
		for _ in $(seq 1 10); do
			kill -0 "$SSHD_PID" 2>/dev/null || continue 2
			grep -q "Server listening" sshd.log 2>/dev/null && return
			sleep 0.2
		done
		break
	done
	skip "could not start a local sshd: $(tail -n 3 sshd.log)"
}

# Runs a command for at most $1 seconds. macOS has no `timeout`.
limit() {
	perl -e 'alarm shift; exec @ARGV or exit 127' "$@"
}
