#!/usr/bin/env bats
#
# `fnox proxy serve` with another machine connecting to it through a real sshd
# on 127.0.0.1, with a key that can only run `fnox proxy accept`.

bats_require_minimum_version 1.5.0

setup() {
	load 'test_helper/common_setup'
	_common_setup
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
allow_private = ["127.0.0.1"]

[[proxy.rules]]
secret = "API_TOKEN"
placeholder = "placeholder-token"
domain = "127.0.0.1"
paths = ["/allowed"]
machines = ["buildbox"]
CONFIG
}

teardown() {
	local pid
	for pid in "$SERVE_PID" "$SSHD_PID"; do
		[[ -z $pid ]] || kill -9 "$pid" 2>/dev/null || true
	done
	[[ -z ${SOCKET_DIR:-} ]] || rm -rf "$SOCKET_DIR"
	_common_teardown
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
	local sshd port
	sshd="$(PATH="$PATH:/usr/sbin" command -v sshd)" || skip "sshd not installed"
	command -v ssh >/dev/null || skip "ssh not installed"
	command -v python3 >/dev/null || skip "python3 not installed"
	ssh-keygen -q -t ed25519 -N "" -f host_key
	ssh-keygen -q -t ed25519 -N "" -f user_key
	echo "restrict,command=\"$FNOX_BIN proxy accept --socket $SOCKET $1\" $(cat user_key.pub)" >keys
	for _ in 1 2 3 4 5; do
		port=$((20000 + RANDOM % 20000))
		cat >sshd_config <<CONFIG
ListenAddress 127.0.0.1
Port $port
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
		SSH=(ssh -F none -p "$port" -i "$TEST_TEMP_DIR/user_key" -o IdentitiesOnly=yes -o BatchMode=yes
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

# Sends requests over one login, which may take a request as arguments
request() {
	python3 "$BATS_TEST_DIRNAME/test_helper/serve_client.py" 127.0.0.1 "$@" -- "${SSH[@]}"
}

@test "proxy serve handles many requests over one restricted login" {
	start_sshd buildbox
	start_serve
	run request /allowed "authorization: Bearer placeholder-token" --repeat 20
	assert_success
	# The proxy accepted them, and found no server at the destination
	assert_equal "$(grep -c "HTTP/1.1 502" <<<"$output")" 20
	assert_equal "$(grep -c "buildbox (127.0.0.1) connected" serve.log)" 1

	run "$FNOX_BIN" audit --limit 100
	assert_success
	assert_equal "$(grep -c "injected=API_TOKEN  machine=buildbox  claimed(session=session-1)" <<<"$output")" 20
	refute_output --partial "real-secret-value"
}

@test "proxy serve refuses and logs a login that is not the placeholder" {
	start_sshd buildbox
	start_serve
	run request /allowed "authorization: Bearer stray-token"
	assert_success
	assert_output --partial "HTTP/1.1 403"
	assert_output --partial "the credential in 'authorization' is not a placeholder"
	run "$FNOX_BIN" audit
	assert_output --partial "refused: "
	refute_output --partial "stray-token"
}

@test "proxy accept gives the key no other access" {
	start_sshd buildbox
	start_serve
	run limit 10 "${SSH[@]}" "touch $TEST_TEMP_DIR/ran" </dev/null
	assert_file_not_exists "$TEST_TEMP_DIR/ran"
	run limit 10 "${SSH[@]:0:${#SSH[@]}-1}" -N -o ExitOnForwardFailure=yes -R 0:127.0.0.1:1 127.0.0.1 </dev/null
	# Another status would mean that it stayed connected until the limit
	assert_equal "$status" 255
	assert_output --partial "remote port forwarding failed"
}

@test "proxy accept refuses a machine without rules, and says when serve is down" {
	start_sshd stranger
	run "${SSH[@]}" </dev/null
	assert_failure
	assert_output --partial "\`fnox proxy serve\` is not answering"
	start_serve
	run "${SSH[@]}" </dev/null
	assert_failure
	assert_output --partial "no rule is for machine"
	assert_equal "$(grep -o "Configuration error" <<<"$output" | wc -l | tr -d ' ')" 1
}

@test "proxy serve needs the audit log and one server per socket" {
	run env FNOX_AUDIT=off "$FNOX_BIN" proxy serve --socket "$SOCKET"
	assert_failure
	assert_output --partial "needs the audit log"
	run "$FNOX_BIN" proxy serve --allow-user "$(id -un)"
	assert_failure
	assert_output --partial "\`--allow-user\` needs \`--socket\`"

	# Opening this to write would wait for a reader
	mkfifo "$SOCKET.lock"
	run limit 10 "$FNOX_BIN" proxy serve --socket "$SOCKET"
	assert_failure 1
	assert_output --partial "failed to listen"
	rm "$SOCKET.lock"

	start_serve
	run "$FNOX_BIN" proxy serve --socket "$SOCKET"
	assert_failure
	assert_output --partial "already running"

	# A killed one leaves its socket behind, which the next replaces
	kill -9 "$SERVE_PID"
	wait "$SERVE_PID" 2>/dev/null || true
	assert_socket_exists "$SOCKET"
	rm serve.log
	start_serve
	kill -TERM "$SERVE_PID"
	wait "$SERVE_PID"
	SERVE_PID=""
	assert_not_exists "$SOCKET"
}

@test "proxy serve can be restarted while the old one is finishing" {
	start_serve
	# A client that says nothing keeps the old server waiting for a moment
	sleep 20 | "$FNOX_BIN" proxy accept --socket "$SOCKET" buildbox >/dev/null 3>&- &
	for _ in $(seq 1 50); do
		grep -q " connected" serve.log && break
		sleep 0.1
	done
	local old="$SERVE_PID"
	kill -TERM "$old"
	for _ in $(seq 1 15); do
		[[ -e $SOCKET ]] || break
		sleep 0.1
	done
	assert_not_exists "$SOCKET"
	kill -0 "$old"
	rm serve.log
	start_serve
	wait "$old"
	assert_socket_exists "$SOCKET"
	pkill -P $$ sleep || true
}

@test "proxy serve starts only once per socket, and only its user can reach it" {
	start_serve
	assert_equal "$(find "$SOCKET" -perm 600)" "$SOCKET"
	# Leaves a socket that nothing answers, which each of these may replace
	kill -9 "$SERVE_PID"
	wait "$SERVE_PID" 2>/dev/null || true
	local pid pids=() running=()
	for i in 1 2 3 4 5 6; do
		"$FNOX_BIN" proxy serve --allow-user "$(id -un)" --socket "$SOCKET" >"start$i.log" 2>&1 3>&- &
		pids+=($!)
	done
	for _ in $(seq 1 100); do
		[[ $(grep -l "serving buildbox\|already running" start*.log | wc -l) -eq 6 ]] && break
		sleep 0.1
	done
	sleep 0.5
	for pid in "${pids[@]}"; do
		! kill -0 "$pid" 2>/dev/null || running+=("$pid")
	done
	SERVE_PID="${running[0]:-}"
	assert_equal "${#running[@]}" 1
	assert_equal "$(find "$SOCKET" -perm 666)" "$SOCKET"
}

@test "proxy serve can be stopped while a provider is stuck" {
	mkdir bin
	printf '#!/bin/sh\ntouch "%s/asked"\nexec sleep 30\n' "$TEST_TEMP_DIR" >bin/pass
	chmod +x bin/pass
	sed -e 's/type = "plain"/type = "password-store"/' fnox.toml >fnox.new
	mv fnox.new fnox.toml
	PATH="$TEST_TEMP_DIR/bin:$PATH" "$FNOX_BIN" proxy serve --socket "$SOCKET" >serve.log 2>&1 3>&- &
	SERVE_PID=$!
	for _ in $(seq 1 100); do
		[[ -e asked ]] && break
		sleep 0.1
	done
	assert_file_exists asked
	kill -TERM "$SERVE_PID"
	for _ in $(seq 1 30); do
		kill -0 "$SERVE_PID" 2>/dev/null || break
		sleep 0.1
	done
	run kill -0 "$SERVE_PID"
	assert_failure
	assert_not_exists "$SOCKET"
}
