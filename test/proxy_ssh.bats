#!/usr/bin/env bats
#
# `fnox proxy ssh`, over a real sshd on 127.0.0.1 that this user runs. The two
# machines are two directories: `trusted` has the config, and `remote`, the home
# directory of the SSH session, has none.

bats_require_minimum_version 1.5.0

setup() {
	load 'test_helper/common_setup'
	_common_setup
	export NO_COLOR=1
	SSHD_PID=""
	SESSION_PID=""
	mkdir -p trusted remote/app bin
	TRUSTED="$TEST_TEMP_DIR/trusted"
	REMOTE="$TEST_TEMP_DIR/remote"
	write_config
	start_sshd
	cd "$TRUSTED"
}

teardown() {
	local pid
	for pid in "$SESSION_PID" "$SSHD_PID"; do
		if [[ -n $pid ]]; then
			kill -CONT "$pid" 2>/dev/null || true
			kill -9 "$pid" 2>/dev/null || true
		fi
	done
	cd "$TEST_TEMP_DIR" || exit
	_common_teardown
}

write_config() {
	cat >mint.sh <<SCRIPT
#!/bin/sh
printf '{"credentials":{"FORGE_TOKEN":"minted-token-value"},"lease_id":"remote-lease-1","expires_at":"2099-01-01T00:00:00Z"}'
SCRIPT
	cat >revoke.sh <<SCRIPT
#!/bin/sh
echo "\$FNOX_LEASE_ID" >>"$TEST_TEMP_DIR/revoked.log"
SCRIPT
	chmod +x mint.sh revoke.sh
	# The rules target loopback, so no request leaves the machine: the proxy
	# injects the value and tries the upstream, where nothing listens.
	cat >trusted/fnox.toml <<CONFIG
root = true

[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "real-secret-value" }
UNUSED = { provider = "plain", value = "unused-secret-value" }

[leases.forge]
type = "command"
create_command = "$TEST_TEMP_DIR/mint.sh"
revoke_command = "$TEST_TEMP_DIR/revoke.sh"

[proxy]
allow_private = ["127.0.0.1"]
sandbox_deny_read = ["~/decoy.txt"]

[[proxy.rules]]
secret = "API_TOKEN"
domain = "127.0.0.1"
header = "authorization"
paths = ["/allowed"]

[[proxy.rules]]
lease = "forge"
credential = "FORGE_TOKEN"
domain = "127.0.0.1"
header = "private-token"
paths = ["/allowed"]
CONFIG
}

start_sshd() {
	local sshd client port
	sshd="$(PATH="$PATH:/usr/sbin" command -v sshd)" || skip "sshd not installed"
	# Not the wrapper below, when a test starts sshd again
	client="${SSH_BIN:=$(command -v ssh)}"
	[[ -n $client ]] || skip "ssh not installed"
	rm -f "$TEST_TEMP_DIR"/{host,user}_key{,.pub}
	ssh-keygen -q -t ed25519 -N "" -f "$TEST_TEMP_DIR/host_key"
	ssh-keygen -q -t ed25519 -N "" -f "$TEST_TEMP_DIR/user_key"
	for _ in 1 2 3 4 5; do
		port=$((20000 + RANDOM % 20000))
		cat >sshd_config <<CONFIG
ListenAddress 127.0.0.1
Port $port
HostKey $TEST_TEMP_DIR/host_key
AuthorizedKeysFile $TEST_TEMP_DIR/user_key.pub
PidFile none
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
SetEnv HOME=$REMOTE PATH=${REMOTE_PATH:-$PATH} ${REMOTE_ENV:-}
CONFIG
		# Not through bats' descriptor 3, which would keep bats waiting
		# sshd runs each session from `/`, so its paths must be absolute
		"$sshd" -D -f "$TEST_TEMP_DIR/sshd_config" -E "$TEST_TEMP_DIR/sshd.log" 3>&- &
		SSHD_PID=$!
		cat >ssh_config <<CONFIG
Host buildbox
  HostName 127.0.0.1
  Port $port
  IdentityFile $TEST_TEMP_DIR/user_key
  IdentitiesOnly yes
  BatchMode yes
  StrictHostKeyChecking no
  UserKnownHostsFile /dev/null
  LogLevel ERROR
CONFIG
		printf '#!/bin/sh\nexec "%s" -F "%s" "$@"\n' "$client" "$TEST_TEMP_DIR/ssh_config" >bin/ssh
		chmod +x bin/ssh
		for _ in $(seq 1 10); do
			if bin/ssh buildbox true 2>/dev/null; then
				export PATH="$TEST_TEMP_DIR/bin:$PATH"
				return
			fi
			# Another process has the port; try the next one
			kill -0 "$SSHD_PID" 2>/dev/null || continue 2
			sleep 0.3
		done
		break
	done
	skip "could not log in to a local sshd: $(tail -n 3 sshd.log)"
}

# Runs a command in `remote/app`. Most tests are about the connection rather
# than the sandbox, which not every test machine can provide.
remote() {
	"$FNOX_BIN" proxy ssh buildbox --dir app --remote-fnox "$FNOX_BIN" "$@"
}

_require_sandbox() {
	local output
	if ! output="$("$FNOX_BIN" proxy run --sandbox -- true 2>&1)"; then
		# macOS always has one, so there a failure is a bug
		[[ "$(uname)" != Darwin ]] || fail "sandbox failed: $output"
		skip "sandbox unavailable: ${output:0:200}"
	fi
}

# Starts a session in the background whose command starts a child, and sets
# SESSION_PID, COMMAND_PIDS and SESSION_DIR. The command runs $1 first.
start_session() {
	# Not through `remote`, so that SESSION_PID is fnox and not a subshell
	in_own_session "$FNOX_BIN" proxy ssh buildbox --dir app --remote-fnox "$FNOX_BIN" --no-sandbox -- sh -c "${1:-}"'
		sleep 300 &
		echo "$! $$" >pids.tmp
		dirname "$SSL_CERT_FILE" >session_dir
		mv pids.tmp pids
		wait
	' </dev/null >"$TEST_TEMP_DIR/session.log" 2>&1 3>&- &
	SESSION_PID=$!
	wait_for test -e "$REMOTE/app/pids"
	read -ra COMMAND_PIDS <"$REMOTE/app/pids"
	SESSION_DIR="$(cat "$REMOTE/app/session_dir")"
	assert_dir_exists "$SESSION_DIR"
}

wait_for() {
	for _ in $(seq 1 100); do
		"$@" && return
		sleep 0.1
	done
	echo "timed out waiting for: $*"
	tail -n 20 "$TEST_TEMP_DIR/session.log" 2>/dev/null
	return 1
}

parent_of() {
	# Some versions of ps don't take the padding that ps itself prints
	ps -o ppid= -p "$1" | tr -d ' '
}

session_status() {
	STATUS=0
	wait "$SESSION_PID" || STATUS=$?
}

command_stopped() {
	local pid
	for pid in "${COMMAND_PIDS[@]}"; do
		if kill -0 "$pid" 2>/dev/null; then
			return 1
		fi
	done
	[[ ! -e $SESSION_DIR ]]
}

@test "proxy ssh gives the remote command placeholders and its requests the real value" {
	run remote --no-sandbox -- sh -c '
		pwd
		echo "token $API_TOKEN"
		request() {
			curl --noproxy "" -sS -o /dev/null -w "%{http_code}\n" "$@"
		}
		echo "allowed $(request -H "authorization: $API_TOKEN" https://127.0.0.1/allowed)"
		echo "other path $(request -H "authorization: $API_TOKEN" https://127.0.0.1/other)"
	'
	assert_success
	assert_line --partial "/remote/app"
	assert_line --partial "token fnox_proxy_"
	assert_line "allowed 502"
	assert_line "other path 403"
	# The audit line is printed on this side
	assert_output --partial 'injected=["API_TOKEN"]'
	refute_output --partial "real-secret-value"
}

@test "proxy ssh sends no real value to the remote machine" {
	# Records everything the remote half is given, then runs it
	cat >"$TEST_TEMP_DIR/bin/recorder" <<SCRIPT
#!/bin/sh
env >"$REMOTE/environment"
echo "\$@" >"$REMOTE/arguments"
tee "$REMOTE/received" | "$FNOX_BIN" "\$@"
SCRIPT
	chmod +x "$TEST_TEMP_DIR/bin/recorder"
	export API_TOKEN="real-secret-value"
	echo "  SendEnv API_TOKEN UNUSED" >>"$TEST_TEMP_DIR/ssh_config"
	run "$FNOX_BIN" proxy ssh buildbox --dir app --no-sandbox --remote-fnox "$TEST_TEMP_DIR/bin/recorder" -- \
		sh -c 'env >environment; curl --noproxy "" -sS -H "authorization: $API_TOKEN" https://127.0.0.1/allowed'
	assert_success
	assert_file_contains "$REMOTE/received" "fnox_proxy_"
	run grep -rlE "real-secret-value|unused-secret-value|PRIVATE KEY" "$REMOTE"
	assert_failure
	# Nor are the rules or other secrets' names any of its business
	run grep -E '"rules":\[\{|UNUSED' "$REMOTE/received"
	assert_failure
}

@test "proxy ssh keeps the password and placeholders off every command line" {
	run remote --no-sandbox -- sh -c '
		password="${HTTPS_PROXY#http://fnox:}"
		password="${password%@*}"
		[ ${#password} -ge 32 ] || echo "no password"
		# Built in, so that the search itself does not show up in ps
		case "$(ps -A -o args)" in
		*"$password"* | *"$API_TOKEN"*) echo exposed ;;
		*proxy-remote*) echo hidden ;;
		esac
		ls -ld "$(dirname "$SSL_CERT_FILE")" | cut -c1-10
	'
	assert_success
	assert_line "hidden"
	assert_line "drwx------"
	refute_line "exposed"
	refute_line "no password"
}

@test "proxy ssh refuses remote requests without the password" {
	run remote --no-sandbox -- sh -c '
		address="${HTTPS_PROXY##*@}"
		request() {
			curl --noproxy "" -sS -o /dev/null -w "%{http_connect}\n" \
				-x "$1" -H "authorization: $API_TOKEN" https://127.0.0.1/allowed 2>/dev/null
		}
		echo "none $(request "http://$address")"
		echo "wrong $(request "http://fnox:wrong@$address")"
		echo "right $(request "$HTTPS_PROXY")"
	'
	assert_success
	assert_line "none 407"
	assert_line "wrong 407"
	assert_line "right 200"
}

@test "proxy ssh gives the command no second link and no MCP tools" {
	run remote --no-sandbox -- sh -c '
		for host in fnox-remote.invalid fnox-mcp.invalid; do
			echo "$host $(curl --noproxy "" -sS -o /dev/null -w "%{http_connect}" "https://$host/" 2>/dev/null)"
		done
	'
	assert_success
	assert_line "fnox-remote.invalid 404"
	assert_line "fnox-mcp.invalid 404"
}

@test "proxy ssh passes on the exit status, arguments and standard input" {
	run remote --no-sandbox -- sh -c 'exit 42'
	assert_failure 42
	# ssh uses 255 for its own failures
	run remote --no-sandbox -- sh -c 'exit 255'
	assert_failure 255
	refute_output --partial "lost the connection"
	run remote --no-sandbox -- sh -c 'kill -TERM $$'
	assert_failure 143

	run remote --no-sandbox -- printf '[%s]' "two words" "it's" '$HOME'
	assert_success
	assert_output --partial "[two words][it's][\$HOME]"

	run bash -c 'printf "line one\nline two" | "$0" "$@"' "$FNOX_BIN" \
		proxy ssh buildbox --dir app --remote-fnox "$FNOX_BIN" --no-sandbox -- cat
	assert_success
	assert_line "line one"
	assert_line "line two"
}

@test "proxy ssh does not wait for input that never comes" {
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to hold standard input open"
	# A socket, as a tool that starts fnox may use, waits like a terminal does
	run python3 -c 'import socket, subprocess, sys
ours, theirs = socket.socketpair()
sys.exit(subprocess.run(sys.argv[1:], stdin=theirs, timeout=30).returncode)' \
		"$FNOX_BIN" proxy ssh buildbox --dir app --remote-fnox "$FNOX_BIN" --no-sandbox -- echo started
	assert_success
	assert_line "started"
}

@test "proxy ssh revokes leases and leaves no files or processes behind" {
	run remote --no-sandbox -- sh -c '
		dirname "$SSL_CERT_FILE" >session_dir
		sleep 300 >/dev/null 2>&1 &
		echo $! >pids
		curl --noproxy "" -sS -o /dev/null -H "private-token: $FORGE_TOKEN" https://127.0.0.1/allowed
	'
	assert_success
	assert_output --partial 'injected=["lease:forge"]'
	assert_equal "$(cat "$TEST_TEMP_DIR/revoked.log")" "remote-lease-1"
	assert_not_exist "$(cat "$REMOTE/app/session_dir")"
	run kill -0 "$(cat "$REMOTE/app/pids")"
	assert_failure
}

@test "proxy ssh does not wait for a process that detached itself" {
	command -v perl >/dev/null 2>&1 || skip "perl is needed to detach a process"
	run perl -e 'alarm 30; exec @ARGV' "$FNOX_BIN" proxy ssh buildbox --dir app \
		--remote-fnox "$FNOX_BIN" --no-sandbox -- perl -MPOSIX -e '
			$| = 1;
			print "before\n";
			if (!fork) { setsid; exit if fork; open F, ">pid"; print F $$; close F; sleep 60; exit }
			wait;
			sleep 1;
			print "after\n";'
	# macOS can lose track of it
	kill -9 "$(cat "$REMOTE/app/pid")" 2>/dev/null || true
	assert_success
	assert_line "before"
	assert_line "after"
}

@test "proxy ssh stops the remote command when the proxy is killed" {
	start_session
	kill -9 "$SESSION_PID"
	wait_for command_stopped
}

@test "proxy ssh stops the remote command when the proxy stops answering" {
	start_session
	kill -STOP "$SESSION_PID"
	wait_for command_stopped
}

@test "proxy ssh stops the remote command when the connection is stuck and full" {
	start_session 'yes >&2 &'
	kill -STOP "$SESSION_PID" "$(pgrep -P "$SESSION_PID")"
	wait_for command_stopped
	kill -CONT "$(pgrep -P "$SESSION_PID")"
}

@test "proxy ssh overrides ssh settings that would break the session" {
	ssh -G -o SessionType=default localhost >/dev/null 2>&1 || skip "ssh is older than 8.7"
	printf '  %s\n' "StdinNull yes" "SessionType none" "ForkAfterAuthentication yes" \
		>>"$TEST_TEMP_DIR/ssh_config"
	run perl -e 'alarm 30; exec @ARGV' "$FNOX_BIN" proxy ssh buildbox --dir app \
		--remote-fnox "$FNOX_BIN" --no-sandbox -- sh -c 'echo ran; exit 23'
	assert_equal "$status" 23
	assert_line "ran"
}

@test "proxy ssh stops the remote command when it is terminated" {
	start_session
	kill -TERM "$SESSION_PID"
	session_status
	assert_equal "$STATUS" 143
	wait_for command_stopped
}

@test "proxy ssh stops and fails when the connection is lost" {
	start_session
	# The ssh client is the session's only child
	pkill -9 -P "$SESSION_PID"
	session_status
	assert_not_equal "$STATUS" 0
	run cat "$TEST_TEMP_DIR/session.log"
	assert_output --partial "lost the connection to buildbox"
	wait_for command_stopped
}

@test "proxy ssh fails when the remote half is killed" {
	start_session
	kill -9 "$(parent_of "${COMMAND_PIDS[1]}")"
	# Without a sandbox nothing on the remote is left to stop the command
	kill -9 "${COMMAND_PIDS[@]}"
	session_status
	assert_not_equal "$STATUS" 0
	run cat "$TEST_TEMP_DIR/session.log"
	assert_output --partial "lost the connection to buildbox"
	# Nothing was left to remove it either
	rm -rf "$SESSION_DIR"
}

@test "proxy ssh reports a remote machine without fnox" {
	run -127 "$FNOX_BIN" proxy ssh buildbox --dir app --remote-fnox /nonexistent/fnox -- touch ran
	assert_equal "$status" 127
	assert_output --partial "fnox was not found on this machine (looked for /nonexistent/fnox)"
	assert_output --partial "the command was not started on buildbox"
	assert_not_exist "$REMOTE/app/ran"
}

@test "proxy ssh does not run the command when the remote machine has no sandbox" {
	[[ "$(uname)" == Linux ]] || skip "macOS always has sandbox-exec"
	kill "$SSHD_PID"
	mkdir "$TEST_TEMP_DIR/nobwrap"
	local tool
	for tool in sh rm touch; do
		ln -s "$(command -v "$tool")" "$TEST_TEMP_DIR/nobwrap/$tool"
	done
	cd "$TEST_TEMP_DIR"
	REMOTE_PATH="$TEST_TEMP_DIR/nobwrap" start_sshd
	cd "$TRUSTED"
	run remote -- touch ran
	assert_failure 1
	assert_output --partial 'needs `bwrap`'
	assert_output --partial "the command was not started on buildbox"
	assert_not_exist "$REMOTE/app/ran"
}

@test "proxy ssh needs a directory that exists" {
	run "$FNOX_BIN" proxy ssh buildbox -- true
	assert_failure
	assert_output --partial "--dir"
	run "$FNOX_BIN" proxy ssh buildbox --dir missing --remote-fnox "$FNOX_BIN" --no-sandbox -- true
	assert_failure
	assert_output --partial "cannot run in"
	assert_output --partial "the command was not started on buildbox"
}

@test "proxy ssh sandboxes the remote command by default" {
	_require_sandbox
	echo "decoy-contents" >"$REMOTE/decoy.txt"
	run remote -- sh -c '
		touch inside && echo inside-ok
		touch ../outside 2>/dev/null && echo outside-ok || echo outside-denied
		cat ../decoy.txt 2>/dev/null | grep -q decoy && echo decoy-readable || echo decoy-hidden
		request() {
			curl -sS -o /dev/null -w "$1\n" "$2" "$3" -H "authorization: $API_TOKEN" \
				https://127.0.0.1/allowed 2>/dev/null
		}
		echo "proxied $(request "%{http_code}" --noproxy "")"
		exit 7
	'
	assert_failure 7
	assert_line "inside-ok"
	assert_line "outside-denied"
	assert_line "decoy-hidden"
	assert_line "proxied 502"
	assert_output --partial 'injected=["API_TOKEN"]'
}

@test "proxy ssh hides the key files of the remote machine's own config" {
	_require_sandbox
	mkdir -p "$REMOTE/.config/fnox" "$REMOTE/keys"
	echo "remote-key-contents" >"$REMOTE/keys/age.txt"
	cat >"$REMOTE/.config/fnox/config.toml" <<CONFIG
[providers.remote-age]
type = "age"
recipients = ["age1example"]
key_file = "$REMOTE/keys/age.txt"

[profiles.remote-only.providers.remote-age]
type = "age"
recipients = ["age1example"]
key_file = "$REMOTE/keys/profile.txt"
CONFIG
	echo "remote-key-contents" >"$REMOTE/keys/profile.txt"
	# A profile with a file of its own, which nothing else mentions
	cat >"$REMOTE/app/fnox.other.toml" <<CONFIG
[providers.remote-age]
type = "age"
recipients = ["age1example"]
key_file = "$REMOTE/keys/other.txt"
CONFIG
	echo "remote-key-contents" >"$REMOTE/keys/other.txt"
	echo "visible" >"$REMOTE/keys/unrelated.txt"
	run remote -- sh -c 'cat ../keys/unrelated.txt ../keys/profile.txt ../keys/other.txt fnox.other.toml'
	assert_line "visible"
	refute_output --partial "remote-key-contents"
	refute_output --partial "age1example"
	run remote -- cat ../keys/age.txt
	refute_output --partial "remote-key-contents"
	# A profile that only the trusted machine defines
	printf '[profiles.trusted-only]\n' >>"$TRUSTED/fnox.toml"
	FNOX_PROFILE=trusted-only run remote -- sh -c 'echo ran; cat ../keys/age.txt'
	assert_line "ran"
	refute_output --partial "remote-key-contents"
	# A config in here could be read by name, but not found
	chmod 311 "$REMOTE/app"
	run remote -- true
	chmod 755 "$REMOTE/app"
	assert_failure
	assert_output --partial "which credentials of this machine"
	# One that fnox itself would not load, because of `root`
	echo "root = true" >"$REMOTE/app/fnox.toml"
	echo "not toml [" >"$REMOTE/fnox.toml"
	run remote -- touch ran
	assert_failure
	assert_output --partial "which credentials of this machine"
	assert_not_exist "$REMOTE/app/ran"
	# Nor one in a directory that can't be entered
	mkdir "$REMOTE/locked"
	mv "$REMOTE/fnox.toml" "$REMOTE/locked/fnox.toml"
	echo "" >"$REMOTE/locked/fnox.toml"
	ln -s locked/fnox.toml "$REMOTE/fnox.toml"
	chmod 000 "$REMOTE/locked"
	run remote -- touch ran
	chmod 755 "$REMOTE/locked"
	assert_failure
	assert_output --partial "which credentials of this machine"
	assert_not_exist "$REMOTE/app/ran"
	rm "$REMOTE/fnox.toml" "$REMOTE/app/fnox.toml"
	echo "not toml [" >"$REMOTE/.config/fnox/config.toml"
	run remote -- touch ran
	assert_failure
	assert_output --partial "which credentials of this machine"
	assert_not_exist "$REMOTE/app/ran"
}

@test "proxy ssh hides every file that the remote machine's own config names" {
	_require_sandbox
	mkdir -p "$REMOTE/.config/fnox" "$REMOTE/keys/store"
	local file
	for file in keepass.key database.kdbx ksm.json kubeconfig lease-kubeconfig identity store/entry values.env deployed; do
		echo "remote-secret-contents" >"$REMOTE/keys/$file"
	done
	echo "remote-secret-contents" >"$REMOTE/app/token.txt"
	cat >"$REMOTE/.config/fnox/config.toml" <<CONFIG
[providers.keepass]
type = "keepass"
database = "~/keys/database.kdbx"
keyfile = "~/keys/keepass.key"
[providers.keeper]
type = "keeper-sm"
config_file = "~/keys/ksm.json"
[providers.cluster]
type = "kubernetes"
kubeconfig = "~/keys/kubeconfig"
[providers.pass]
type = "password-store"
store_dir = "~/keys/store"
[providers.values]
type = "plain"
file = "~/keys/values.env"
format = "env"
[leases.cluster]
type = "kubernetes"
service_account = "example"
kubeconfig = "~/keys/lease-kubeconfig"
[files]
"~/keys/deployed" = { value = "deployed" }
CONFIG
	# Of a profile that isn't used here
	cat >"$REMOTE/app/fnox.other.toml" <<CONFIG
[providers.plain]
type = "plain"
[providers.named]
type = "age"
recipients = ["age1example"]
key_file = "later.txt"
identities = { first = "../keys/identity" }
[secrets]
TOKEN = { provider = "plain", source = "token.txt" }
CONFIG
	run remote -- sh -c 'cat token.txt ../keys/* ../keys/store/*; echo planted >later.txt; echo ran'
	assert_line "ran"
	refute_output --partial "remote-secret-contents"
	# The command can't provide a key file that is missing
	assert_not_exist "$REMOTE/app/later.txt"
	# Hiding a directory around the command's own would hide that too
	sed -i.bak 's|~/keys/store|~|' "$REMOTE/.config/fnox/config.toml"
	run remote -- touch ran
	assert_failure
	assert_output --partial "the sandbox would hide"
	assert_not_exist "$REMOTE/app/ran"
}

@test "proxy ssh keeps variables named by the remote machine's own config from the command" {
	kill "$SSHD_PID"
	REMOTE_ENV="REMOTE_SECRET=remote-value-1 OTHER_SECRET=remote-value-2 API_TOKEN=remote-value-3 KEPT=kept-value OAUTH2_CLIENT_SECRET=remote-value-4 REMOTE_APP_TOKEN=remote-value-5 REMOTE_SCOPED_TOKEN=remote-value-7"
	cd "$TEST_TEMP_DIR"
	start_sshd
	cd "$TRUSTED"
	cat >"$REMOTE/app/fnox.toml" <<CONFIG
root = true
[secrets]
REMOTE_SECRET = { default = "" }
CONFIG
	# In a profile's own file, a top-level lease replaces the profile's
	cat >"$REMOTE/app/fnox.other.toml" <<CONFIG
[secrets]
OTHER_SECRET = { default = "" }
[leases.scoped]
type = "command"
create_command = "true"
[profiles.other.leases.scoped]
type = "github-app"
app_id = "1"
installation_id = "2"
env_var = "REMOTE_SCOPED_TOKEN"
private_key_file = "~/scoped.pem"
CONFIG
	# The project's config replaces the global one's lease
	mkdir -p "$REMOTE/.config/fnox"
	cat >"$REMOTE/.config/fnox/config.toml" <<CONFIG
[leases.replaced]
type = "oauth2-client-credentials"
token_url = "https://example.com/token"
client_id = "example"
CONFIG
	cat >>"$REMOTE/app/fnox.toml" <<CONFIG
[leases.replaced]
type = "command"
create_command = "true"
[leases.app]
type = "github-app"
app_id = "1"
installation_id = "2"
env_var = "REMOTE_APP_TOKEN"
private_key_file = "~/app.pem"
CONFIG
	echo "remote-value-6" >"$REMOTE/app.pem"
	echo "remote-value-8" >"$REMOTE/scoped.pem"
	run remote --no-sandbox -- env
	assert_success
	assert_line "KEPT=kept-value"
	assert_line --partial "API_TOKEN="
	refute_output --partial "remote-value"
	_require_sandbox
	run remote -- sh -c 'env; cat ../app.pem ../scoped.pem; true'
	assert_success
	assert_line "KEPT=kept-value"
	refute_output --partial "remote-value"
}

@test "proxy ssh gives a sandboxed command no direct network" {
	_require_sandbox
	# sshd's own port is open on this machine
	local port
	port="$(awk '/Port/ { print $2 }' "$TEST_TEMP_DIR/ssh_config")"
	run remote -- bash -c "(exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null && echo open || echo blocked"
	assert_success
	assert_line "blocked"
}

@test "proxy ssh stops a sandboxed command when the proxy is killed" {
	_require_sandbox
	"$FNOX_BIN" proxy ssh buildbox --dir app --remote-fnox "$FNOX_BIN" -- sh -c '
		while :; do
			sleep 0.2
			echo tick >>ticks
		done
	' </dev/null >"$TEST_TEMP_DIR/session.log" 2>&1 3>&- &
	SESSION_PID=$!
	wait_for test -s "$REMOTE/app/ticks"
	kill -9 "$SESSION_PID"
	ticks_stopped() {
		local before
		before="$(wc -l <"$REMOTE/app/ticks")"
		sleep 1
		[[ "$(wc -l <"$REMOTE/app/ticks")" == "$before" ]]
	}
	wait_for ticks_stopped
}

@test "proxy ssh can use the landlock sandbox" {
	local output
	if ! output="$("$FNOX_BIN" proxy run --sandbox-backend landlock -- true 2>&1)"; then
		skip "landlock sandbox unavailable: ${output:0:200}"
	fi
	[[ "$(uname)" == Linux ]] || skip "landlock is Linux-only"
	run remote --sandbox-backend landlock -- sh -c '
		(touch inside) 2>/dev/null && echo inside-ok || echo inside-denied
		sleep 300 >/dev/null 2>&1 &
		curl --noproxy "" -sS -o /dev/null -w "proxied %{http_code}\n" \
			-H "authorization: $API_TOKEN" https://127.0.0.1/allowed 2>/dev/null
		exit 9
	'
	assert_failure 9
	assert_line "inside-denied"
	assert_line "proxied 502"
	assert_output --partial 'injected=["API_TOKEN"]'
}
