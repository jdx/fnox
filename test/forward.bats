#!/usr/bin/env bats
#
# `fnox forward serve` and a host reading from it through FNOX_FORWARD_SOCK.
# The two hosts are two directories; the socket stands in for `ssh -R`.

setup() {
	load 'test_helper/common_setup'
	_common_setup
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR" laptop remote
	# Socket paths are limited to about 100 characters
	SOCKET_DIR="$(mktemp -d /tmp/fnox-fwd.XXXXXX)"
	SOCKET="$SOCKET_DIR/forward.sock"
	SERVER_PID=""
	# The remote's 1Password provider must fail without running a real `op`
	mkdir -p op-stub
	printf '#!/bin/sh\necho "[ERROR] stub op has no account" >&2\nexit 1\n' >op-stub/op
	chmod +x op-stub/op
	export PATH="$TEST_TEMP_DIR/op-stub:$PATH"
	write_configs
}

teardown() {
	stop_server
	(cd "$TEST_TEMP_DIR/laptop" && "$FNOX_BIN" daemon stop >/dev/null 2>&1) || true
	rm -rf "$SOCKET_DIR"
	_common_teardown
}

write_configs() {
	cat >laptop/fnox.toml <<'EOF'
root = true

[forward]
secrets = ["TOKEN", "NESTED", "BROKEN"]

[providers.vault]
type = "plain"

[secrets]
TOKEN = { provider = "vault", value = "laptop-token" }
NESTED = { provider = "vault", value = '{"inner":{"key":"{\"key\":\"wrong\"}"}}', json_path = "inner.key" }
BROKEN = { provider = "missing", value = "x", if_missing = "error" }
PRIVATE = { provider = "vault", value = "laptop-private" }
EOF
	# The remote has no password manager: asking its provider would fail
	cat >remote/fnox.toml <<'EOF'
root = true

[forward]
secrets = ["TOKEN", "NESTED", "PRIVATE", "BROKEN"]

[providers.vault]
type = "1password"
vault = "Engineering"

[providers.local]
type = "plain"

[secrets]
TOKEN = { provider = "vault", value = "item/token", if_missing = "error" }
NESTED = { provider = "vault", value = "item/nested", json_path = "inner.key", if_missing = "error" }
PRIVATE = { provider = "vault", value = "item/private" }
BROKEN = { provider = "vault", value = "item/broken" }
LOCAL = { provider = "local", value = "remote-local" }
EOF
}

start_server() {
	(cd laptop && exec "$FNOX_BIN" forward serve --socket "$SOCKET" >"$TEST_TEMP_DIR/server.log" 2>&1 3>&-) &
	SERVER_PID=$!
	for _ in $(seq 100); do
		[[ -S $SOCKET ]] && return 0
		sleep 0.1
	done
	cat "$TEST_TEMP_DIR/server.log"
	return 1
}

stop_server() {
	[[ -n $SERVER_PID ]] || return 0
	kill "$SERVER_PID" 2>/dev/null || true
	wait "$SERVER_PID" 2>/dev/null || true
	SERVER_PID=""
}

# Error messages are wrapped to the terminal width
unwrap() {
	output="$(printf '%s' "$output" | sed 's/│//g' | tr -s ' \n' ' ')"
}

remote() {
	(cd "$TEST_TEMP_DIR/remote" && FNOX_FORWARD_SOCK="$SOCKET" "$FNOX_BIN" "$@")
}

@test "forward: the remote reads a listed secret from the serving host" {
	start_server

	run remote get TOKEN
	assert_success
	assert_output "laptop-token"
	run cat server.log
	assert_output --partial "Forwarding TOKEN"
	refute_output --partial "laptop-token"
}

@test "forward: exec mixes forwarded and local secrets" {
	start_server

	run remote exec -- sh -c 'echo "$TOKEN $NESTED $LOCAL"'
	assert_success
	# NESTED was extracted once, by the serving host
	assert_output --partial 'laptop-token {"key":"wrong"} remote-local'
}

@test "forward: a name the serving host does not list is refused" {
	start_server

	run remote --if-missing error get PRIVATE
	assert_failure
	unwrap
	assert_output --partial "is not in [forward] secrets on the forwarding host"
	refute_output --partial "laptop-private"
	run cat server.log
	assert_output --partial 'Refused "PRIVATE"'
}

@test "forward: provider errors stay on the serving host" {
	start_server

	run remote --if-missing error get BROKEN
	assert_failure
	unwrap
	assert_output --partial "see the terminal running"
	refute_output --partial "'missing'"
	run cat server.log
	assert_output --partial "missing"
}

@test "forward: without a server, forwarded secrets fail and local ones work" {
	start_server
	stop_server
	[[ ! -e $SOCKET ]]

	run remote get TOKEN
	assert_failure
	unwrap
	assert_output --partial "Cannot read from the forwarding host"

	run remote get LOCAL
	assert_success
	assert_output "remote-local"
}

@test "forward: one broken secret does not take the others with it" {
	start_server

	run remote exec -- sh -c 'echo "got:$TOKEN"'
	assert_success
	assert_output --partial "got:laptop-token"
}

@test "forward: one request leaves no secrets in the environment for the next" {
	mkdir bin
	# A provider CLI that reports what it inherited
	printf '#!/bin/sh\necho "inherited=${TOKEN:-nothing}"\n' >bin/vault
	chmod +x bin/vault
	cat >>laptop/fnox.toml <<'EOF'
PROBE = { provider = "kv", value = "probe" }

[providers.kv]
type = "vault"
address = "http://127.0.0.1:1"
token = "t"
EOF
	sed -i.bak 's/"BROKEN"\]/"BROKEN", "PROBE"]/' laptop/fnox.toml remote/fnox.toml
	echo 'PROBE = { provider = "vault", value = "item/probe" }' >>remote/fnox.toml
	PATH="$TEST_TEMP_DIR/bin:$PATH" start_server

	run remote get TOKEN
	assert_output "laptop-token"
	run remote get PROBE
	assert_success
	assert_output "inherited=nothing"
}

@test "forward: a default covers a missing server" {
	sed -i.bak 's/^TOKEN = .*/TOKEN = { provider = "vault", value = "item\/token", default = "offline" }/' remote/fnox.toml

	run remote get TOKEN
	assert_success
	assert_output --partial "offline"
}

@test "forward: the remote daemon does not keep forwarded values" {
	printf '\n[daemon]\nenabled = true\n' >>remote/fnox.toml
	start_server

	run remote get TOKEN
	assert_success
	assert_output "laptop-token"
	stop_server

	run remote get TOKEN
	assert_failure
	refute_output --partial "laptop-token"
}

@test "forward: the serving host keeps to the config it started with" {
	printf '\n[daemon]\nenabled = true\n' >>laptop/fnox.toml
	export FNOX_NON_INTERACTIVE=true
	start_server
	sed -i.bak 's/"laptop-token"/"changed-later"/' laptop/fnox.toml

	run remote get TOKEN
	assert_success
	assert_output "laptop-token"
}

@test "forward: a provider setting that names a forwarded secret reads it too" {
	cat >>remote/fnox.toml <<'EOF'
DB = { provider = "kv", value = "db", if_missing = "error" }

[providers.kv]
type = "vault"
address = "http://127.0.0.1:1"
token = { secret = "TOKEN" }
EOF

	# Asking TOKEN's own provider would fail; the missing server shows who is asked
	run remote get DB
	assert_failure
	unwrap
	assert_output --partial "Cannot read from the forwarding host"
}

@test "forward: a forwarded secret named by a provider setting falls back to its default" {
	mkdir bin
	printf '#!/bin/sh\necho "token=$VAULT_TOKEN"\n' >bin/vault
	chmod +x bin/vault
	sed -i.bak 's/^TOKEN = .*/TOKEN = { provider = "vault", value = "item\/token", default = "offline" }/' remote/fnox.toml
	cat >>remote/fnox.toml <<'EOF'
DB = { provider = "kv", value = "db", if_missing = "error" }

[providers.kv]
type = "vault"
address = "http://127.0.0.1:1"
token = { secret = "TOKEN" }
EOF

	PATH="$TEST_TEMP_DIR/bin:$PATH" run remote get DB
	assert_success
	assert_output --partial "token=offline"
}

@test "forward: check asks the forwarding host, not the local provider" {
	sed -i.bak 's/^TOKEN = .*/TOKEN = { provider = "absent", value = "item\/token", if_missing = "error" }/' remote/fnox.toml
	sed -i.bak 's/^secrets = \["TOKEN",.*/secrets = ["TOKEN"]/' remote/fnox.toml
	sed -i.bak -e '/^NESTED/d' -e '/^PRIVATE/d' -e '/^BROKEN/d' remote/fnox.toml
	start_server

	run remote check
	assert_success
	refute_output --partial "unknown provider"
	run cat server.log
	assert_line "Forwarding TOKEN"
}

@test "forward: sync reads the original provider and keeps the copy readable" {
	command -v age-keygen >/dev/null || skip "age-keygen not installed"
	age-keygen -o age.txt 2>/dev/null
	cat >>remote/fnox.toml <<EOF
COPY = { provider = "local", value = '{"key":"from-local"}', json_path = "key" }

[providers.cache]
type = "age"
recipients = ["$(age-keygen -y age.txt)"]
key_file = "$TEST_TEMP_DIR/age.txt"
EOF
	sed -i.bak 's/^secrets = \["TOKEN",/secrets = ["COPY", "TOKEN",/' remote/fnox.toml
	start_server

	run remote sync --provider cache --force COPY
	assert_success
	run cat server.log
	refute_output --partial "Refused"

	# The saved copy is the raw value: extraction happens once, on read
	run sh -c 'cd remote && "$FNOX_BIN" get COPY'
	assert_success
	assert_output "from-local"
}

@test "forward: the remote can list a name it does not define" {
	cat >remote/fnox.toml <<'EOF'
root = true

[forward]
secrets = ["TOKEN"]
EOF
	start_server

	run remote get TOKEN
	assert_success
	assert_output "laptop-token"
	run remote exec -- sh -c 'echo "got:$TOKEN"'
	assert_success
	assert_output --partial "got:laptop-token"
}

@test "forward: a name the remote does not list says it was resolved there" {
	sed -i.bak 's/"PRIVATE", //' remote/fnox.toml
	start_server

	run remote --if-missing error get PRIVATE
	assert_failure
	unwrap
	assert_output --partial "'PRIVATE' is not in [forward] secrets, so it was resolved on this host"
	run cat server.log
	refute_output --partial "PRIVATE"
}

@test "forward: an unlisted name whose provider cannot start says so" {
	cat >>remote/fnox.toml <<'EOF'
UNLISTED = { provider = "kv", value = "x", if_missing = "error" }

[providers.kv]
type = "vault"
address = "http://127.0.0.1:1"
token = { secret = "UNDEFINED_TOKEN" }
EOF
	start_server

	run remote exec -- true
	assert_failure
	unwrap
	assert_output --partial "'UNLISTED' is not in [forward] secrets, so it was resolved on this host"
}

@test "forward: an unlisted name whose provider the remote lacks says so" {
	echo 'ELSEWHERE = { provider = "absent", value = "x", if_missing = "error" }' >>remote/fnox.toml
	start_server

	run remote exec -- true
	assert_failure
	unwrap
	assert_output --partial "'ELSEWHERE' is not in [forward] secrets, so it was resolved on this host"
}

@test "forward: use_daemon reads a changed definition" {
	perl -0pi -e "s/^\[forward\]\n/[forward]\nuse_daemon = true\n/m" laptop/fnox.toml
	printf '\n[daemon]\nenabled = true\n' >>laptop/fnox.toml
	# Interactive, so cache misses are resolved by forward serve itself
	unset FNOX_NON_INTERACTIVE
	start_server

	run remote get TOKEN
	assert_output "laptop-token"
	sed -i.bak 's/"laptop-token"/"changed-later"/' laptop/fnox.toml
	run remote get TOKEN
	assert_success
	assert_output "changed-later"
}

# A vault CLI that counts its calls
counting_vault() {
	mkdir -p bin
	printf '#!/bin/sh
echo call >>"%s/calls"
echo "counted-value"
' "$TEST_TEMP_DIR" >bin/vault
	chmod +x bin/vault
	cat >>laptop/fnox.toml <<'EOF'
COUNTED = { provider = "kv", value = "counted" }

[providers.kv]
type = "vault"
address = "http://127.0.0.1:1"
token = "t"
EOF
	sed -i.bak 's/"BROKEN"\]/"BROKEN", "COUNTED"]/' laptop/fnox.toml remote/fnox.toml
}

@test "forward: each request asks the provider without use_daemon" {
	counting_vault
	printf '\n[daemon]\nenabled = true\n' >>laptop/fnox.toml
	export FNOX_NON_INTERACTIVE=true
	PATH="$TEST_TEMP_DIR/bin:$PATH" start_server

	run remote get COUNTED
	assert_output "counted-value"
	run remote get COUNTED
	assert_output "counted-value"
	assert_equal "$(wc -l <calls | tr -d ' ')" 2
}

@test "forward: use_daemon serves repeat requests from the daemon cache" {
	counting_vault
	perl -0pi -e "s/^\[forward\]\n/[forward]\nuse_daemon = true\n/m" laptop/fnox.toml
	printf '\n[daemon]\nenabled = true\n' >>laptop/fnox.toml
	export FNOX_NON_INTERACTIVE=true
	PATH="$TEST_TEMP_DIR/bin:$PATH" start_server

	run remote get COUNTED
	assert_success
	assert_output "counted-value"
	run remote get COUNTED
	assert_success
	assert_output "counted-value"
	assert_equal "$(wc -l <calls | tr -d ' ')" 1
	run sh -c 'cd laptop && "$FNOX_BIN" daemon status --verbose'
	assert_output --partial "forward"
}

@test "forward: use_daemon warns when the daemon is off" {
	perl -0pi -e "s/^\[forward\]\n/[forward]\nuse_daemon = true\n/m" laptop/fnox.toml
	start_server

	run remote get TOKEN
	assert_success
	assert_output "laptop-token"
	run cat server.log
	assert_output --partial "the daemon is off"

	# Without the daemon, the config it started with is kept
	sed -i.bak 's/"laptop-token"/"changed-later"/' laptop/fnox.toml
	run remote get TOKEN
	assert_success
	assert_output "laptop-token"
}

@test "forward: serve needs a list of secrets" {
	sed -i.bak '/^\[forward\]/,/^secrets/d' laptop/fnox.toml

	cd laptop
	run "$FNOX_BIN" forward serve --socket "$SOCKET"
	assert_failure
	assert_output --partial "Nothing to forward"
}

@test "forward: serve refuses to replace a file that is not a socket" {
	echo keep >"$SOCKET"

	cd laptop
	run "$FNOX_BIN" forward serve --socket "$SOCKET"
	assert_failure
	unwrap
	assert_output --partial "is not a socket"
	assert_file_contains "$SOCKET" keep
}
