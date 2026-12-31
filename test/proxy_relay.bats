#!/usr/bin/env bats
#
# `git`, `gh` and `curl` using `fnox proxy relay`, which reaches
# `fnox proxy serve` through a real sshd on 127.0.0.1. The domain is
# `localhost`, where nothing listens, so an accepted request ends in a 502.

bats_require_minimum_version 1.5.0

setup() {
	load 'test_helper/common_setup'
	_common_setup
	load 'test_helper/proxy_serve'
	setup_serve localhost
	RELAY="$SOCKET_DIR/relay.sock"
	RELAY_PID=""
}

teardown() {
	teardown_serve
	_common_teardown
}

# Sets the options that let the relay log in to the sshd
relay_options() {
	echo "[127.0.0.1]:$SSHD_PORT $(cat host_key.pub)" >known_hosts
	RELAY_OPTIONS=(--socket "$RELAY" --domain localhost --label SESSION_NAME
		-o "Port=$SSHD_PORT" -o "IdentityFile=$TEST_TEMP_DIR/user_key" -o IdentitiesOnly=yes
		-o "UserKnownHostsFile=$TEST_TEMP_DIR/known_hosts" -o GlobalKnownHostsFile=/dev/null)
}

# Starts a relay with the options after $1, and waits until it has logged $1
start_relay() {
	relay_options
	RELAY_OPTIONS+=("${@:2}")
	# No fnox config here, as on a machine that only runs the relay
	mkdir -p elsewhere
	(cd elsewhere && in_own_session "$FNOX_BIN" proxy relay "${RELAY_OPTIONS[@]}" 127.0.0.1) >relay.log 2>&1 3>&- &
	RELAY_PID=$!
	wait_for "$1"
}

# Waits until the relay has logged $1, for $2 times
wait_for() {
	for _ in $(seq 1 200); do
		[[ $(grep -c "$1" relay.log) -lt ${2:-1} ]] || return 0
		sleep 0.1
	done
	fail "the relay did not log '$1': $(cat relay.log)"
}

request() {
	limit 20 curl -sS --unix-socket "$RELAY" -H "Authorization: ${2:-Bearer placeholder-token}" "http://localhost$1"
}

# git with only the settings that send it through the relay
relayed_git() {
	GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 SESSION_NAME=session-1 limit 20 git \
		-c "http.https://localhost.proxy=socks5h://localhost$RELAY" \
		-c "http.https://localhost.sslCAInfo=$RELAY.pem" \
		-c "http.https://localhost.extraHeader=Authorization: Bearer placeholder-token" "$@"
}

@test "proxy relay takes git, gh and curl to the proxy over one login" {
	start_sshd buildbox
	start_serve
	start_relay "connected to"
	assert_file_permission 600 "$RELAY"

	run request /allowed
	assert_success
	assert_output "upstream request failed"
	run request /allowed "Bearer stray-token"
	assert_output --partial "is not a placeholder"
	run relayed_git ls-remote https://localhost/allowed
	assert_failure
	assert_output --partial "502"
	# Refused without another word, unless the relay may follow redirects
	run limit 20 curl -sS --unix-socket "$RELAY" http://files.example/log
	assert_output "fnox: this relay is not for 'files.example'"
	if command -v gh >/dev/null; then
		mkdir gh
		echo "http_unix_socket: $RELAY" >gh/config.yml
		run env GH_CONFIG_DIR="$TEST_TEMP_DIR/gh" GH_HOST=localhost GH_ENTERPRISE_TOKEN=placeholder-token \
			gh api /allowed
		assert_failure
		assert_output --partial "HTTP 502"
		run "$FNOX_BIN" audit --limit 100
		assert_output --partial "GET localhost/api/v3/allowed  injected=API_TOKEN  machine=buildbox"
	fi

	assert_equal "$(grep -c "buildbox (127.0.0.1) connected" serve.log)" 1
	run "$FNOX_BIN" audit --limit 100
	assert_success
	assert_output --partial "injected=API_TOKEN  machine=buildbox"
	refute_output --partial "stray-token"
	if [[ $(uname) == Linux ]]; then
		assert_output --regexp "claimed\(.*SESSION_NAME=session-1.*program=git"
		assert_output --partial "directory=$(pwd -P)"
	fi
	refute_output --partial "real-secret-value"

	kill -TERM "$RELAY_PID"
	wait "$RELAY_PID"
	RELAY_PID=""
	assert_not_exists "$RELAY"
}

@test "proxy relay lets gh use only the GraphQL operations a rule allows" {
	command -v gh >/dev/null || skip "gh not installed"
	# gh sends GraphQL here for a host other than github.com
	cat >>fnox.toml <<CONFIG

[[proxy.rules]]
secret = "API_TOKEN"
placeholder = "placeholder-token"
domain = "localhost"
paths = ["/api/graphql"]
graphql = { queries = ["viewer"], mutations = ["createPullRequest"] }
machines = ["buildbox"]
CONFIG
	start_sshd buildbox
	start_serve
	start_relay "connected to"
	mkdir gh
	echo "http_unix_socket: $RELAY" >gh/config.yml
	graphql() {
		limit 20 env GH_CONFIG_DIR="$TEST_TEMP_DIR/gh" GH_HOST=localhost GH_ENTERPRISE_TOKEN=placeholder-token \
			gh api graphql -f query="$1"
	}
	run graphql "mutation { createPullRequest(input: {}) { clientMutationId } }"
	assert_failure
	assert_output --partial "HTTP 502"
	run graphql "mutation { createPullRequest: mergePullRequest(input: {}) { clientMutationId } }"
	assert_failure
	assert_output --partial "GraphQL mutation 'mergePullRequest' is not allowed"
	assert_output --partial "HTTP 403"
	run "$FNOX_BIN" audit --limit 100
	assert_output --partial "injected=API_TOKEN  graphql=(mutation createPullRequest)  machine=buildbox"
	assert_output --partial "refused: GraphQL mutation 'mergePullRequest' is not allowed  machine=buildbox"
}

@test "proxy relay says when the proxy is down, and connects again by itself" {
	start_sshd buildbox
	start_relay "is not answering"
	run request /allowed
	assert_output --partial "fnox: the credential proxy is down (no link for "
	assert_output --partial "localhost was not contacted."
	run relayed_git ls-remote https://localhost/allowed
	assert_failure
	assert_output --partial "remote: fnox: the credential proxy is down"
	assert_output --partial "503"

	start_serve
	wait_for "connected to"
	run request /allowed
	assert_output "upstream request failed"
}

@test "proxy relay replaces an ssh that died or hangs" {
	start_sshd buildbox
	start_serve
	start_relay "connected to"
	kill -9 "$(pgrep -P "$RELAY_PID" -x ssh)"
	# Waits for the new connection
	run request /allowed
	assert_output "upstream request failed"
	wait_for "connected to" 2
	kill -STOP "$(pgrep -P "$RELAY_PID" -x ssh)"
	wait_for "did not answer for"
	wait_for "connected to" 3
	run request /allowed
	assert_output "upstream request failed"
	# The one that hung is gone
	assert_equal "$(pgrep -P "$RELAY_PID" -x ssh | wc -l | tr -d ' ')" 1
}

@test "proxy relay does not connect to an unknown host or with an unlimited key" {
	start_sshd buildbox
	start_serve
	relay_options
	mv host_key.pub right.pub
	cp user_key.pub host_key.pub
	start_relay "no link"
	run cat relay.log
	assert_output --partial "Host key verification failed"
	refute_output --partial "connected to"
	kill "$RELAY_PID"
	wait "$RELAY_PID" || true

	mv right.pub host_key.pub
	cp user_key.pub keys
	start_relay "no link"
	run cat relay.log
	assert_output --partial "this SSH key is not limited to"
	refute_output --partial "connected to"
}

@test "proxy relay starts once per socket and checks its domains" {
	start_sshd buildbox
	start_relay "no link"
	run limit 10 "$FNOX_BIN" proxy relay "${RELAY_OPTIONS[@]}" 127.0.0.1
	assert_failure 1
	assert_output --partial "\`fnox proxy relay\` is already running"
	# One with a similar name leaves this one's certificate alone
	cp "$RELAY.pem" before.pem
	run limit 2 "$FNOX_BIN" proxy relay --domain localhost --socket "$SOCKET_DIR/relay.socket" 127.0.0.1
	assert_file_exists "$SOCKET_DIR/relay.socket.pem"
	run cmp before.pem "$RELAY.pem"
	assert_success
	# Nor is a socket replaced that has the certificate's name
	mv "$RELAY" "$SOCKET_DIR/taken.pem"
	run limit 10 "$FNOX_BIN" proxy relay --domain localhost --socket "$SOCKET_DIR/taken" 127.0.0.1
	assert_failure 1
	assert_output --partial "is not a regular file"
	assert_socket_exists "$SOCKET_DIR/taken.pem"
	run limit 10 "$FNOX_BIN" proxy relay --socket "$SOCKET_DIR/other" 127.0.0.1
	assert_failure 1
	assert_output --partial "no domain to relay requests for"
	run limit 10 "$FNOX_BIN" proxy relay --socket "$SOCKET_DIR/other" --domain '*.example.com' 127.0.0.1
	assert_failure 1
	assert_output --partial "'*.example.com' is not a valid domain"
}

@test "proxy relay --allow-redirects takes only addresses it was redirected to" {
	start_sshd buildbox
	start_relay "no link" --allow-redirects
	run limit 20 curl -sS --unix-socket "$RELAY" http://files.example/log
	assert_output "fnox: this relay is not for 'files.example', and no recent answer redirected to this address"
}
