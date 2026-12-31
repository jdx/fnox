#!/usr/bin/env bats

# The `landlock` sandbox backend: Landlock and a seccomp filter instead of
# bwrap's namespaces.

load 'test_helper/common_setup'

setup() {
	_common_setup
	if [[ "$(uname)" != "Linux" ]]; then
		skip "the landlock backend is Linux-only"
	fi
	# Skip only for what the host lacks, found out here rather than from
	# fnox's error, so a broken backend fails instead of skipping.
	case "$(uname -m)" in
	x86_64 | aarch64) ;;
	*) skip "the landlock backend needs x86_64 or aarch64" ;;
	esac
	local scope
	scope="$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 0)"
	if [[ "$scope" -ge 2 ]]; then
		skip "kernel.yama.ptrace_scope is $scope; the landlock backend needs 0 or 1"
	fi
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to check the Landlock ABI"
	local abi
	# landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION) is
	# syscall 444 on both architectures and returns the ABI version.
	abi="$(python3 -c 'import ctypes
print(ctypes.CDLL(None, use_errno=True).syscall(444, None, 0, 1))')"
	if [[ "$abi" -lt 6 ]]; then
		skip "the kernel's Landlock ABI is $abi; the landlock backend needs 6"
	fi
	cat >fnox.toml <<'TOML'
root = true

[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "real-secret" }

[proxy]
sandbox_deny_read = ["decoy.txt"]
sandbox_allow_write = ["out"]

[[proxy.rules]]
secret = "API_TOKEN"
domain = "api.example.com"
TOML
	echo "decoy-contents" >decoy.txt
	echo "readme-contents" >readme.txt
	mkdir out
	local output
	if ! output="$("$FNOX_BIN" proxy run --sandbox-backend landlock -- true 2>&1)"; then
		echo "$output" >&2
		return 1
	fi
}

teardown() {
	# A test that fails early must not leave its listener running.
	if [[ -n "${LISTENER_PID:-}" ]]; then
		kill "$LISTENER_PID" 2>/dev/null || true
	fi
	_common_teardown
}

@test "landlock sandbox hides the config and denied paths" {
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		cat readme.txt
		cat fnox.toml >/dev/null 2>&1 && echo config-readable || echo config-hidden
		cat decoy.txt >/dev/null 2>&1 && echo decoy-readable || echo decoy-hidden
	'
	assert_success
	assert_line "readme-contents"
	assert_line "config-hidden"
	assert_line "decoy-hidden"
}

@test "landlock sandbox keeps the working directory read-only" {
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		touch inside 2>/dev/null && echo cwd-written || echo cwd-readonly
		touch out/built && echo allowed-written
		touch "$TMPDIR/scratch" && echo tmp-written
		(echo "[proxy]" >fnox.local.toml) 2>/dev/null && echo local-created || echo local-blocked
	'
	assert_success
	assert_line "cwd-readonly"
	assert_line "allowed-written"
	assert_line "tmp-written"
	assert_line "local-blocked"
	assert_file_not_exists inside
	assert_file_exists out/built
	assert_file_not_exists fnox.local.toml
}

@test "landlock sandbox refuses a writable path that holds the config" {
	sed -i 's/^sandbox_allow_write = .*/sandbox_allow_write = ["."]/' fnox.toml
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- true
	assert_failure
	assert_output --partial "sandbox_allow_write"
}

@test "landlock sandbox refuses a repository's Git directory from a subdirectory" {
	mkdir -p .git/hooks sub
	for grant in .git .git/hooks; do
		sed "s|^sandbox_allow_write = .*|sandbox_allow_write = [\"$PWD/$grant\"]|" fnox.toml >sub/refused.toml
		run env -C sub "$FNOX_BIN" -c refused.toml proxy run --sandbox-backend landlock -- true
		assert_failure
		assert_output --partial "must not read or change"
	done
}

@test "landlock sandbox refuses what a repository's hooks link to" {
	mkdir -p .git sub hooks/more scripts other
	ln -s ../hooks .git/hooks
	touch scripts/check
	ln -s ../scripts/check hooks/pre-commit
	for grant in hooks hooks/more scripts; do
		sed "s|^sandbox_allow_write = .*|sandbox_allow_write = [\"$PWD/$grant\"]|" fnox.toml >sub/refused.toml
		run env -C sub "$FNOX_BIN" -c refused.toml proxy run --sandbox-backend landlock -- true
		assert_failure
		assert_output --partial "must not read or change"
	done
	sed "s|^sandbox_allow_write = .*|sandbox_allow_write = [\"$PWD/other\"]|" fnox.toml >sub/allowed.toml
	run env -C sub "$FNOX_BIN" -c allowed.toml proxy run --sandbox-backend landlock -- true
	assert_success
}

@test "landlock sandbox refuses what hooks link to from a worktree and a submodule" {
	git init -q main
	git -C main -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m init
	git -C main worktree add -q "$PWD/tree"
	mkdir main/.git/modules
	git init -q --separate-git-dir main/.git/modules/module module
	mkdir -p scripts other
	touch scripts/check
	local hooks
	for hooks in main/.git/hooks main/.git/modules/module/hooks; do
		mkdir -p "$hooks"
		ln -s "$PWD/scripts/check" "$hooks/pre-commit"
	done
	for dir in tree module; do
		[[ -f "$dir/.git" ]] || fail "$dir/.git is not a file"
		sed "s|^sandbox_allow_write = .*|sandbox_allow_write = [\"$PWD/scripts\"]|" fnox.toml >"$dir/refused.toml"
		run env -C "$dir" "$FNOX_BIN" -c refused.toml proxy run --sandbox-backend landlock -- true
		assert_failure
		assert_output --partial "must not read or change"
		sed "s|^sandbox_allow_write = .*|sandbox_allow_write = [\"$PWD/other\"]|" fnox.toml >"$dir/allowed.toml"
		run env -C "$dir" "$FNOX_BIN" -c allowed.toml proxy run --sandbox-backend landlock -- true
		assert_success
	done
}

@test "landlock sandbox refuses a link on the way to a worktree's Git directory" {
	mkdir tree links
	mkdir -p main/.git/worktrees/tree main/.git/hooks
	ln -s "$PWD/main" links/main
	for pointer in "$PWD/links/main" ../links/main; do
		echo "gitdir: $pointer/.git/worktrees/tree" >tree/.git
		sed "s|^sandbox_allow_write = .*|sandbox_allow_write = [\"$PWD/links\"]|" fnox.toml >tree/refused.toml
		run env -C tree "$FNOX_BIN" -c refused.toml proxy run --sandbox-backend landlock -- true
		assert_failure
		assert_output --partial "must not read or change"
	done
}

@test "landlock sandbox does not wait for a pipe in Git metadata" {
	mkdir .git
	mkfifo .git/commondir
	run timeout 20 "$FNOX_BIN" proxy run --sandbox-backend landlock -- true
	assert_success
}

@test "landlock sandbox refuses a writable path inside a hidden one" {
	mkdir -p secrets/cache
	sed -i 's/^sandbox_deny_read = .*/sandbox_deny_read = ["decoy.txt", "secrets"]/; s/^sandbox_allow_write = .*/sandbox_allow_write = ["secrets\/cache"]/' fnox.toml
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- true
	assert_failure
	assert_output --partial "is or is inside"
}

@test "landlock sandbox keeps other terminals out of reach" {
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to open a terminal"
	python3 -c 'import os, pty, time
primary, secondary = pty.openpty()
print(os.ttyname(secondary), flush=True)
time.sleep(60)' >pty.path &
	local holder=$!
	for _ in $(seq 1 50); do
		[[ -s pty.path ]] && break
		sleep 0.1
	done
	OTHER_TTY="$(cat pty.path)"
	[[ "$OTHER_TTY" == /dev/* ]] || fail "the terminal holder did not open a terminal"
	export OTHER_TTY
	# The terminal can be opened outside the sandbox, so failing inside
	# means the sandbox refused it.
	(: <"$OTHER_TTY" && : >"$OTHER_TTY") || fail "the terminal is not usable outside the sandbox"
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		(: <"$OTHER_TTY") 2>/dev/null && echo tty-readable || echo tty-blocked
		(: >"$OTHER_TTY") 2>/dev/null && echo tty-writable || echo tty-blocked
	'
	kill "$holder" 2>/dev/null || true
	assert_success
	refute_line "tty-readable"
	refute_line "tty-writable"
}

@test "landlock sandbox lets the command reopen its own terminal" {
	command -v script >/dev/null 2>&1 || skip "script is needed to give the command a terminal"
	run script -qec "\"$FNOX_BIN\" proxy run --sandbox-backend landlock -- sh -c 'echo to-stderr >/dev/stderr && echo reopened'" /dev/null
	assert_success
	assert_output --partial "to-stderr"
	assert_output --partial "reopened"
}

@test "landlock sandbox reaches only the proxy" {
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to open a local port"
	python3 -c 'import socket, time
s = socket.socket()
s.bind(("127.0.0.1", 0))
s.listen(8)
print(s.getsockname()[1], flush=True)
time.sleep(60)' >listener.port &
	local listener=$!
	for _ in $(seq 1 50); do
		[[ -s listener.port ]] && break
		sleep 0.1
	done
	OPEN_PORT="$(cat listener.port)"
	[[ "$OPEN_PORT" =~ ^[0-9]+$ ]] || fail "the listener did not start"
	export OPEN_PORT
	# The port is open outside the sandbox, so being blocked inside means
	# the sandbox refused it.
	(exec 3<>/dev/tcp/127.0.0.1/"$OPEN_PORT") || fail "the listener is not reachable"
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- bash -c '
		(exec 3<>/dev/tcp/127.0.0.1/"$OPEN_PORT") 2>/dev/null && echo direct-open || echo direct-blocked
		port="${HTTPS_PROXY##*:}"
		(exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null && echo proxy-reached || echo proxy-unreachable
		python3 -c "
import socket
try:
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    print(\"udp-open\")
except PermissionError:
    print(\"udp-blocked\")
"
		test -r "$SSL_CERT_FILE" && echo ca-readable
	'
	kill "$listener" 2>/dev/null || true
	assert_success
	assert_line "direct-blocked"
	assert_line "proxy-reached"
	assert_line "udp-blocked"
	assert_line "ca-readable"
}

@test "sandbox_backend = landlock in [proxy] selects it" {
	awk '{print} /^\[proxy\]$/ {print "sandbox = true\nsandbox_backend = \"landlock\""}' fnox.toml >fnox.toml.new && mv fnox.toml.new fnox.toml
	run "$FNOX_BIN" proxy run -- sh -c 'touch inside 2>/dev/null && echo cwd-written || echo cwd-readonly; test -n "$API_TOKEN" && test "$API_TOKEN" != real-secret && exit 7'
	assert_failure 7
	assert_line "cwd-readonly"
}

@test "landlock sandbox stops processes the command leaves behind" {
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c 'sleep 313 </dev/null >/dev/null 2>&1 & echo $!'
	assert_success
	local pid="$output"
	sleep 0.2
	run kill -0 "$pid"
	assert_failure
}

@test "landlock sandbox stops leftovers while others exit" {
	# Short-lived processes exit while fnox looks for the long-lived ones,
	# and each long-lived one is handed to fnox when its parent exits.
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		for i in $(seq 1 40); do
			sh -c "sleep 0.0$i & exec sleep 317" </dev/null >/dev/null 2>&1 &
			sh -c "sleep 0.0$i" </dev/null >/dev/null 2>&1 &
		done
	'
	assert_success
	sleep 0.2
	run pgrep -x -f "sleep 317"
	assert_failure
}

@test "interrupting the landlock sandbox exits with the signal" {
	"$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c 'touch out/ready; exec sleep 30' &
	local pid=$!
	for _ in $(seq 1 100); do
		[[ -e out/ready ]] && break
		sleep 0.1
	done
	[[ -e out/ready ]] || fail "the sandboxed command did not start"
	kill -INT "$pid"
	local status=0
	for _ in $(seq 1 100); do
		kill -0 "$pid" 2>/dev/null || break
		sleep 0.1
	done
	if kill -0 "$pid" 2>/dev/null; then
		kill -KILL "$pid"
		fail "fnox did not exit after SIGINT"
	fi
	wait "$pid" || status=$?
	assert_equal "$status" 130
}

@test "landlock sandbox keeps a working directory in or of /tmp readable" {
	local dir
	dir="$(mktemp -d /tmp/fnox-landlock-cwd.XXXXXX)"
	cp fnox.toml "$dir/"
	echo "tmp-contents" >"$dir/readme.txt"
	cd "$dir"
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		cat readme.txt
		cat fnox.toml >/dev/null 2>&1 && echo config-readable || echo config-hidden
	'
	cd /tmp
	local inside="$output"
	run "$FNOX_BIN" -c "$dir/fnox.toml" proxy run --sandbox-backend landlock -- sh -c "
		cat '$dir/readme.txt'
		cat '$dir/fnox.toml' >/dev/null 2>&1 && echo config-readable || echo config-hidden
	"
	local status_of_tmp="$status" of_tmp="$output"
	cd "$TEST_TEMP_DIR"
	rm -r "$dir"
	output="$inside"
	assert_line "tmp-contents"
	assert_line "config-hidden"
	assert_equal "$status_of_tmp" 0
	output="$of_tmp"
	assert_line "tmp-contents"
	assert_line "config-hidden"
}

@test "landlock sandbox keeps a denied /tmp hidden from a working directory in it" {
	local dir
	dir="$(mktemp -d /tmp/fnox-landlock-cwd.XXXXXX)"
	sed 's|^sandbox_deny_read = .*|sandbox_deny_read = ["/tmp"]|' fnox.toml >"$dir/fnox.toml"
	echo "tmp-contents" >"$dir/readme.txt"
	cd "$dir"
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		cat readme.txt >/dev/null 2>&1 && echo readme-readable || echo readme-hidden
		cat fnox.toml >/dev/null 2>&1 && echo config-readable || echo config-hidden
	'
	cd "$TEST_TEMP_DIR"
	rm -r "$dir"
	assert_success
	assert_line "readme-hidden"
	assert_line "config-hidden"
}

@test "landlock sandbox passes on only standard descriptors" {
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		(: <&7) 2>/dev/null && echo fd-inherited || echo fd-closed
	' 7<decoy.txt
	assert_success
	assert_line "fd-closed"
}

@test "landlock sandbox with sandbox_readable hides everything outside the listed paths" {
	local outside listed
	outside="$(pwd -P)-outside" listed="$(pwd -P)-listed"
	mkdir -p "$outside" "$listed"
	echo "outside-contents" >"$outside/secret.txt"
	echo "listed-contents" >"$listed/notes.txt"
	cat >fnox.toml <<TOML
root = true

[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "real-secret" }

[proxy]
sandbox_deny_read = ["decoy.txt"]
sandbox_allow_write = ["out"]
sandbox_readable = ["$listed"]

[[proxy.rules]]
secret = "API_TOKEN"
domain = "api.example.com"
TOML
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		cat "$1/secret.txt" 2>/dev/null || echo outside-hidden
		ls "$1" >/dev/null 2>&1 && echo outside-listable || echo outside-unlistable
		cat "$2/notes.txt"
		cat readme.txt
		ls >/dev/null && echo cwd-listable
		[ -s fnox.toml ] 2>/dev/null && cat fnox.toml >/dev/null 2>&1 && echo config-readable || echo config-hidden
		cat decoy.txt 2>/dev/null || echo decoy-hidden
		echo written >out/file && cat out/file
		# fnox, outside the sandbox: Landlock keeps its environment private.
		cat /proc/$PPID/environ >/dev/null 2>&1 && echo environ-readable || echo environ-denied
	' sh "$outside" "$listed"
	rm -rf "$outside" "$listed"
	assert_success
	assert_line "outside-hidden"
	assert_line "outside-unlistable"
	assert_line "listed-contents"
	assert_line "readme-contents"
	assert_line "cwd-listable"
	assert_line "config-hidden"
	assert_line "decoy-hidden"
	assert_line "written"
	assert_line "environ-denied"
}

@test "landlock sandbox reaches the listed host ports and refuses sandbox_allow_loopback" {
	python3 -c 'import socket, time
socks = [socket.socket(), socket.socket()]
for s in socks:
    s.bind(("127.0.0.1", 0))
    s.listen(8)
print(*[s.getsockname()[1] for s in socks], flush=True)
while True:
    conn, _ = socks[0].accept()
    conn.sendall(b"hello\n")
    conn.close()' >out/listener.port 3>&- &
	LISTENER_PID=$!
	for _ in $(seq 1 50); do
		[[ -s out/listener.port ]] && break
		sleep 0.1
	done
	local port unlisted
	read -r port unlisted <out/listener.port

	awk -v port="$port" '{print} /^\[proxy\]$/ {print "sandbox_allow_loopback_ports = [" port "]"}' \
		fnox.toml >fnox.toml.new && mv fnox.toml.new fnox.toml
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- bash -c "exec 3<>/dev/tcp/127.0.0.1/$port && head -n1 <&3"
	assert_success
	assert_line "hello"

	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- bash -c "exec 3<>/dev/tcp/127.0.0.1/$unlisted"
	assert_failure
	assert_output --partial "Permission denied"

	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_loopback = true"}' fnox.toml >fnox.toml.new && mv fnox.toml.new fnox.toml
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- true
	assert_failure
	assert_output --partial "sandbox_allow_loopback"
}

@test "landlock sandbox opens only the devices in sandbox_allow_devices" {
	[[ "$(uname)" == "Linux" ]] || skip "macOS has no spare device to test with"
	# A device that anyone may open and the sandbox does not provide.
	[[ -c /dev/fuse ]] && (: <>/dev/fuse) 2>/dev/null || skip "/dev/fuse is needed as a test device"
	local probe='[[ -c /dev/fuse ]] && (: <>/dev/fuse) 2>/dev/null && echo device-open || echo device-denied'
	run "$FNOX_BIN" proxy run --sandbox-backend landlock -- bash -c "$probe"
	assert_success
	assert_line "device-denied"

	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_devices = [\"/dev/fuse\", \"/dev/fnox-missing\"]"}' fnox.toml >allowed.toml
	run "$FNOX_BIN" -c allowed.toml proxy run --sandbox-backend landlock -- bash -c "$probe"
	assert_success
	assert_line "device-open"
	assert_output --partial "/dev/fnox-missing"

	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_devices = [\"/dev/pts\"]"}' fnox.toml >refused.toml
	run "$FNOX_BIN" -c refused.toml proxy run --sandbox-backend landlock -- true
	assert_failure
	assert_output --partial "sandbox_allow_devices"
}

@test "landlock sandbox lists a device directory that holds a denied device" {
	[[ -c /dev/net/tun ]] && (: <>/dev/net/tun) 2>/dev/null || skip "/dev/net/tun is needed as a test device"
	local probe='ls /dev/net; (: <>/dev/net/tun) 2>/dev/null && echo device-open || echo device-denied'
	# Without the denial the device opens, so the denial is what stops it.
	awk '/^sandbox_deny_read/ {print "sandbox_allow_devices = [\"/dev/net\"]"; print "sandbox_readable = []"; next} {print}' \
		fnox.toml >whole.toml
	run "$FNOX_BIN" -c whole.toml proxy run --sandbox-backend landlock -- bash -c "$probe"
	assert_success
	assert_line "device-open"

	awk '/^sandbox_deny_read/ {print "sandbox_deny_read = [\"/dev/net/tun\"]"; print "sandbox_allow_devices = [\"/dev/net\"]"; print "sandbox_readable = []"; next} {print}' \
		fnox.toml >split.toml
	run "$FNOX_BIN" -c split.toml proxy run --sandbox-backend landlock -- bash -c "$probe"
	assert_success
	assert_line "tun"
	assert_line "device-denied"
}

@test "landlock sandbox hides credential files that are created meanwhile" {
	mkdir -p home/.docker home/links home/work project/out
	mv fnox.toml decoy.txt project/
	ln -s links/npmrc home/.npmrc
	# Links that a file and a directory replace.
	ln -s missing/pypirc home/.pypirc
	ln -s missing/kube home/.kube
	cd project
	HOME="$TEST_TEMP_DIR/home" "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		touch out/started
		while [ ! -e created ]; do sleep 0.1; done
		cat ../home/work/notes.txt
		for file in .netrc .npmrc links/npmrc .docker/config.json .config/gh/hosts.yml .aws/credentials .pypirc .kube/config; do
			cat "../home/$file" 2>/dev/null && echo "$file readable" || echo "$file hidden"
		done
		echo finished
	' >out/log 2>&1 3>&- &
	local pid=$!
	for _ in $(seq 100); do
		[[ -e out/started ]] && break
		sleep 0.1
	done
	assert_file_exists out/started
	# A directory that holds no known credential path is granted as a whole.
	echo notes-contents >../home/work/notes.txt
	echo created-netrc >../home/.netrc
	echo created-npmrc >../home/links/npmrc
	echo created-docker >../home/.docker/config.json
	mkdir -p ../home/.config/gh ../home/.aws
	echo created-gh >../home/.config/gh/hosts.yml
	echo created-aws >../home/.aws/credentials
	echo created-pypirc >../home/new
	mv ../home/new ../home/.pypirc
	rm ../home/.kube
	mkdir ../home/.kube
	echo created-kube >../home/.kube/config
	touch created
	wait "$pid" || fail "the command failed: $(cat out/log)"
	run cat out/log
	assert_line "notes-contents"
	assert_line "finished"
	refute_output --partial "created-"
	refute_output --partial "readable"
}

@test "landlock sandbox hides files that replace links meanwhile" {
	mkdir -p home/dot/config/gh home/links project/out
	mv fnox.toml decoy.txt project/
	echo original-npmrc >home/dot/npmrc
	echo original-key >home/dot/key
	echo original-gh >home/dot/config/gh/hosts.yml
	ln -s dot/npmrc home/.npmrc
	ln -s dot/config home/.config
	# In a directory that holds nothing else to hide.
	ln -s ../dot/key home/links/key
	cd project
	sed 's|"decoy.txt"|"decoy.txt", "~/links/key"|' fnox.toml >new.toml && mv new.toml fnox.toml
	HOME="$TEST_TEMP_DIR/home" "$FNOX_BIN" proxy run --sandbox-backend landlock -- sh -c '
		touch out/started
		while [ ! -e replaced ]; do sleep 0.1; done
		for file in .npmrc .config/gh/hosts.yml links/key dot/npmrc dot/key; do
			cat "../home/$file" 2>/dev/null && echo "$file readable" || echo "$file hidden"
		done
		echo finished
	' >out/log 2>&1 3>&- &
	local pid=$!
	for _ in $(seq 100); do
		[[ -e out/started ]] && break
		sleep 0.1
	done
	assert_file_exists out/started
	for file in .npmrc links/key; do
		echo "replaced-$file" >../home/new
		mv ../home/new "../home/$file"
	done
	mkdir -p ../home/config.new/gh
	echo replaced-gh >../home/config.new/gh/hosts.yml
	mv ../home/.config ../home/config.old
	mv ../home/config.new ../home/.config
	touch replaced
	wait "$pid" || fail "the command failed: $(cat out/log)"
	run cat out/log
	assert_line "finished"
	assert_line "links/key hidden"
	refute_output --partial "replaced-"
	refute_output --partial "original-"
	refute_output --partial "readable"
}
