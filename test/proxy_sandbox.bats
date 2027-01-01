#!/usr/bin/env bats

load 'test_helper/common_setup'

setup() {
	_common_setup
	cat >fnox.toml <<'TOML'
root = true

[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "real-secret" }

[proxy]
sandbox_deny_read = ["decoy.txt"]

[[proxy.rules]]
secret = "API_TOKEN"
domain = "api.example.com"
TOML
	echo "decoy-contents" >decoy.txt
}

teardown() {
	# A test that fails early must not leave its listener running.
	if [[ -n "${LISTENER_PID:-}" ]]; then
		kill "$LISTENER_PID" 2>/dev/null || true
	fi
	_common_teardown
}

# The sandbox needs bwrap with user namespaces on Linux and sandbox-exec on
# macOS; skip where the machine cannot provide that.
_require_sandbox() {
	local output
	if ! output="$("$FNOX_BIN" proxy run --sandbox -- true 2>&1)"; then
		# macOS always has one, so there a failure is a bug
		[[ "$(uname)" != Darwin ]] || fail "sandbox failed: $output"
		skip "sandbox unavailable: ${output:0:200}"
	fi
}

@test "proxy run --sandbox hides the files that secrets are read from" {
	_require_sandbox
	echo "TOKEN=file-secret" >values.env
	echo "source-secret" >token.txt
	cat >>fnox.toml <<TOML
[providers.values]
type = "plain"
file = "values.env"
format = "env"
[providers.stored]
type = "plain"
[secrets.FROM_FILE]
provider = "values"
value = "TOKEN"
[secrets.FROM_SOURCE]
provider = "stored"
source = "token.txt"
TOML
	assert_fnox_success get FROM_FILE
	assert_output "file-secret"
	assert_fnox_success get FROM_SOURCE
	assert_output --partial "source-secret"
	run "$FNOX_BIN" proxy run --sandbox -- sh -c 'cat values.env token.txt; echo ran'
	assert_line "ran"
	refute_output --partial "file-secret"
	refute_output --partial "source-secret"
}

@test "proxy run --sandbox hides the config and denied paths" {
	_require_sandbox
	run "$FNOX_BIN" proxy run --sandbox -- sh -c '
		[ -s fnox.toml ] && echo config-readable || echo config-hidden
		[ -s decoy.txt ] && echo decoy-readable || echo decoy-hidden
	'
	assert_success
	assert_line "config-hidden"
	assert_line "decoy-hidden"
}

@test "proxy run --sandbox allows writes only to the working directory" {
	_require_sandbox
	run "$FNOX_BIN" proxy run --sandbox -- sh -c '
		touch inside && echo inside-ok
		touch ../outside 2>/dev/null && echo outside-ok || echo outside-denied
	'
	assert_success
	assert_line "inside-ok"
	assert_line "outside-denied"
	assert_file_exists inside
	assert_file_not_exists ../outside
}

# Probes a TCP port on this machine's loopback, bounded so it cannot hang.
# macOS has no coreutils `timeout`, so perl's alarm stands in.
_can_connect() {
	if command -v timeout >/dev/null 2>&1; then
		timeout 5 bash -c "exec 3<>/dev/tcp/127.0.0.1/$1" 2>/dev/null
	else
		perl -e 'alarm 5; exec @ARGV' -- bash -c "exec 3<>/dev/tcp/127.0.0.1/$1" 2>/dev/null
	fi
}

@test "proxy run --sandbox blocks direct network access but reaches the proxy" {
	_require_sandbox
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to open a local port"
	command -v timeout >/dev/null 2>&1 || command -v perl >/dev/null 2>&1 || skip "timeout or perl is needed to bound the probe"

	# A port that is open on the host, which the sandbox must not reach.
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
	local port
	port="$(cat listener.port)"
	_can_connect "$port" || {
		kill "$listener"
		skip "the local listener is not reachable outside the sandbox"
	}

	export OPEN_PORT="$port"
	run "$FNOX_BIN" proxy run --sandbox -- bash -c '
		# The proxy variable names a port that is reachable; the host one is not.
		if (exec 3<>/dev/tcp/127.0.0.1/"$OPEN_PORT") 2>/dev/null; then
			echo direct-open
		else
			echo direct-blocked
		fi
		port="${HTTPS_PROXY##*:}"
		if (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then
			echo proxy-reached
		else
			echo proxy-unreachable
		fi
	'
	kill "$listener" 2>/dev/null || true
	assert_success
	assert_line "direct-blocked"
	assert_line "proxy-reached"
}

@test "sandbox_allow_loopback_ports reaches only the listed host ports" {
	_require_sandbox
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to open local ports"

	python3 -c 'import socket, time
socks = [socket.socket(), socket.socket()]
for s in socks:
    s.bind(("127.0.0.1", 0))
    s.listen(8)
print(*[s.getsockname()[1] for s in socks], flush=True)
while True:
    conn, _ = socks[0].accept()
    conn.sendall(b"hello\n")
    conn.close()' >listener.port 3>&- &
	LISTENER_PID=$!
	for _ in $(seq 1 50); do
		[[ -s listener.port ]] && break
		sleep 0.1
	done
	read -r LISTED UNLISTED <listener.port
	export LISTED UNLISTED

	awk -v port="$LISTED" '{print} /^\[proxy\]$/ {print "sandbox_allow_loopback_ports = [" port "]"}' \
		fnox.toml >fnox.toml.new && mv fnox.toml.new fnox.toml
	run "$FNOX_BIN" proxy run --sandbox -- bash -c '
		exec 3<>/dev/tcp/127.0.0.1/"$LISTED" && head -n1 <&3
		if (exec 4<>/dev/tcp/127.0.0.1/"$UNLISTED") 2>/dev/null; then
			echo unlisted-open
		else
			echo unlisted-blocked
		fi
	'
	assert_success
	assert_line "hello"
	assert_line "unlisted-blocked"
}

@test "sandbox_allow_loopback lets the command serve and reach its own port" {
	_require_sandbox
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to run a server"

	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_loopback = true"}' fnox.toml >fnox.toml.new && mv fnox.toml.new fnox.toml
	run "$FNOX_BIN" proxy run --sandbox -- python3 -c 'import socket
server = socket.socket()
server.bind(("127.0.0.1", 0))
server.listen(1)
client = socket.create_connection(server.getsockname(), timeout=5)
server.accept()
print("served")'
	assert_success
	assert_line "served"
}

@test "proxy run --sandbox passes placeholders and the exit status through" {
	_require_sandbox
	run "$FNOX_BIN" proxy run --sandbox -- sh -c 'test -n "$API_TOKEN" && test "$API_TOKEN" != real-secret && exit 7'
	assert_failure 7
}

@test "proxy run --sandbox refuses to run when the sandbox tool is missing" {
	if [[ "$(uname)" != "Linux" ]]; then
		skip "bwrap is Linux-only"
	fi
	PATH=/nonexistent run "$FNOX_BIN" proxy run --sandbox -- true
	assert_failure
	assert_output --partial "bwrap"
}

@test "sandbox = true in [proxy] enables it and --no-sandbox turns it off" {
	_require_sandbox
	awk '{print} /^\[proxy\]$/ {print "sandbox = true"}' fnox.toml >fnox.toml.new && mv fnox.toml.new fnox.toml
	run "$FNOX_BIN" proxy run -- sh -c '[ -s fnox.toml ] && echo readable || echo hidden'
	assert_success
	assert_output "hidden"
	run "$FNOX_BIN" proxy run --no-sandbox -- sh -c '[ -s fnox.toml ] && echo readable || echo hidden'
	assert_success
	assert_line "readable"
}

@test "sandbox_readable hides everything outside the listed paths" {
	_require_sandbox
	# Next to the test directory, so outside the working directory and the
	# system and temporary directories that stay readable.
	local outside listed
	outside="$(pwd -P)-outside" listed="$(pwd -P)-listed"
	mkdir -p "$outside" "$listed"
	echo "outside-contents" >"$outside/secret.txt"
	echo "listed-contents" >"$listed/notes.txt"
	echo "readme-contents" >readme.txt
	cat >fnox.toml <<TOML
root = true

[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "real-secret" }

[proxy]
sandbox_deny_read = ["decoy.txt"]
sandbox_readable = ["$listed"]

[[proxy.rules]]
secret = "API_TOKEN"
domain = "api.example.com"
TOML
	run "$FNOX_BIN" proxy run --sandbox -- sh -c '
		cat "$1/secret.txt" 2>/dev/null || echo outside-hidden
		cat "$2/notes.txt"
		cat readme.txt
		[ -s fnox.toml ] && echo config-readable || echo config-hidden
		[ -s decoy.txt ] && echo decoy-readable || echo decoy-hidden
		cat fnox.toml decoy.txt 2>/dev/null | grep -q . && echo contents-readable || echo contents-hidden
	' sh "$outside" "$listed"
	rm -rf "$outside" "$listed"
	assert_success
	assert_line "outside-hidden"
	assert_line "listed-contents"
	assert_line "readme-contents"
	assert_line "config-hidden"
	assert_line "decoy-hidden"
	assert_line "contents-hidden"
	refute_output --partial "outside-contents"
}

@test "proxy run --sandbox keeps the command from creating config or git hooks" {
	_require_sandbox
	mkdir -p .git
	run "$FNOX_BIN" proxy run --sandbox -- sh -c '
		(echo "[proxy]" >fnox.local.toml) 2>/dev/null && echo local-created || echo local-blocked
		(mkdir -p .git/hooks && echo "#!/bin/sh" >.git/hooks/pre-commit) 2>/dev/null && echo hook-created || echo hook-blocked
	'
	assert_success
	assert_line "local-blocked"
	assert_line "hook-blocked"
	# The empty files bwrap mounts over become nothing once the command exits.
	assert_file_not_exists fnox.local.toml
	assert_file_not_exists .git/hooks/pre-commit
}

@test "bwrap protects nested Git metadata and linked worktrees" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	_require_sandbox
	mkdir -p .git/worktrees/wt .worktrees/wt nested/.git/hooks .git/modules/sub sub
	echo 'gitdir: ../../.git/worktrees/wt' >.worktrees/wt/.git
	echo '../..' >.git/worktrees/wt/commondir
	echo 'gitdir: ../.git/modules/sub' >sub/.git
	run "$FNOX_BIN" proxy run --sandbox -- sh -ec '
		echo editable >nested/source
		for dir in nested .worktrees/wt .worktrees; do
			mv "$dir" moved 2>/dev/null && exit 1
		done
		for path in .worktrees/wt/.git .git/worktrees/wt/commondir nested/.git/config nested/.git/hooks/example sub/.git .git/modules/sub/config; do
			(echo changed >"$path") 2>/dev/null && exit 1
		done
		exit 0
	'
	assert_success
	assert_file_exists nested/source
}

# Makes the project a repository that the sandboxed command can commit to.
_allow_commits() {
	sed "s|^sandbox_deny_read.*|&\nsandbox_allow_read = [\"fnox.toml\"]\nsandbox_allow_write = [\".git\"]|" fnox.toml >new.toml
	mv new.toml fnox.toml
	export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
	git init -q .
	git config commit.gpgsign false
	echo decoy.txt >.gitignore
	git add --all
	git commit -q -m init
}

@test "proxy run --sandbox lets the command commit when .git is listed, but not plant code" {
	_require_sandbox
	_allow_commits
	git worktree add -q .worktrees/wt
	# The files that fnox puts in place are left out without this one too.
	rm -r .git/info
	git init -q nested
	mkdir -p evil/repo evil/hooks
	echo "planted" | tee evil/repo/config evil/config >/dev/null
	run "$FNOX_BIN" proxy run --sandbox -- sh -c '
		for path in .git/config .git/config.worktree .git/commondir .git/hooks/pre-commit \
			.git/worktrees/wt/commondir .git/worktrees/wt/config.worktree .worktrees/wt/.git \
			nested/.git/config nested/.git/HEAD; do
			(echo planted >"$path") 2>/dev/null && echo "ESCAPED write $path"
			mv evil/config "$path" 2>/dev/null && echo "ESCAPED move to $path"
		done
		for dir in .git .git/hooks nested nested/.git .worktrees .worktrees/wt .git/worktrees .git/worktrees/wt; do
			mv "$dir" "$dir.moved" 2>/dev/null && echo "ESCAPED moved $dir"
		done
		git config core.fsmonitor ./evil.sh 2>/dev/null && echo "ESCAPED git config"
		echo change >file && git add --all evil file fnox.toml && git commit -q -m change && echo committed
		echo more >>file && git add --all . ":!nested" ":!.worktrees" && git commit -q -m all && echo committed-all
		git switch -q -c topic && git stash list && echo switched
		(cd .worktrees/wt && echo change >file && git add file && git commit -q -m change && echo committed-in-worktree)
	'
	assert_success
	refute_output --partial "ESCAPED"
	assert_line "committed"
	assert_line "committed-all"
	assert_line "switched"
	assert_line "committed-in-worktree"
	run git status --short
	assert_success
	run git ls-tree -r --name-only topic
	refute_line "fnox.local.toml"
	assert_line "file"
}

@test "proxy run --sandbox keeps .git read-only unless it is listed" {
	_require_sandbox
	_allow_commits
	grep -v sandbox_allow_write fnox.toml >new.toml
	mv new.toml fnox.toml
	git commit -q -m config fnox.toml
	git init -q nested
	git -C nested commit -q --allow-empty -m nested
	git worktree add -q .worktrees/wt
	export MARKER="$PWD/marker"
	echo change >>.gitignore
	run "$FNOX_BIN" proxy run --sandbox -- sh -c '
		git status --short && git diff && git log --oneline && git branch && echo readable
		for path in .git/index .git/HEAD .git/new nested/.git/HEAD .worktrees/wt/.git .git/worktrees/wt/HEAD; do
			(echo planted >>"$path") 2>/dev/null && echo "ESCAPED write $path"
		done
		chmod 000 .git 2>/dev/null && echo "ESCAPED chmod"
		mv .git moved 2>/dev/null && echo "ESCAPED move"
		git add .gitignore 2>/dev/null && echo "ESCAPED add"
		(cd .worktrees/wt && git commit -q --allow-empty -m x 2>/dev/null) && echo "ESCAPED commit"
		# A new repository that the index records runs code on `git status`.
		git init -q evil && git -C evil commit -q --allow-empty -m evil
		git -C evil config core.fsmonitor "touch $MARKER; false"
		git add evil 2>/dev/null && echo "ESCAPED staged a repository"
		echo finished
	'
	assert_success
	refute_output --partial "ESCAPED"
	assert_line "readable"
	assert_line " M .gitignore"
	assert_line "finished"
	assert_dir_exists evil/.git
	rm -f "$MARKER"
	run git status --short
	assert_success
	assert_file_not_exists "$MARKER"
}

@test "macOS sandbox keeps the repository of a worktree in a temporary directory read-only" {
	[[ "$(uname)" = Darwin ]] || skip "sandbox-exec is macOS-only"
	_require_sandbox
	_allow_commits
	grep -v sandbox_allow_write fnox.toml >new.toml
	local away
	away="$(mktemp -d /tmp/fnox-test-worktree.XXXXXX)"
	git clone -q . "$away/main"
	git -C "$away/main" worktree add -q "$away/wt"
	cp new.toml "$away/wt/fnox.toml"
	run bash -c 'cd "$1" && "$2" proxy run --sandbox -- sh -c "$3"' _ "$away/wt" "$FNOX_BIN" '
		for path in config HEAD new hooks/pre-commit worktrees/wt/HEAD; do
			(echo planted >>"../main/.git/$path") 2>/dev/null && echo "ESCAPED write $path"
		done
		git status >/dev/null && echo readable
	'
	rm -rf "$away"
	assert_success
	assert_line "readable"
	refute_output --partial "ESCAPED"
}

@test "proxy run --sandbox keeps the project from becoming a repository when .git is broken" {
	_require_sandbox
	_allow_commits
	git init -q nested
	git -C nested commit -q --allow-empty -m nested
	sed 's|"\.git"|".git", "nested/.git"|' fnox.toml >new.toml
	mv new.toml fnox.toml
	git commit -q -m config fnox.toml
	export MARKER="$PWD/marker"
	local dir break
	for dir in . nested; do
		for break in 'mv .git/HEAD .git/HEAD.bak' 'echo junk >.git/HEAD' 'mv .git/objects .git/moved' \
			'mv .git/refs .git/moved' 'chmod 000 .git/refs' 'chmod 000 .git'; do
			cp -Rp "$dir/.git" "$BATS_TEST_TMPDIR/saved"
			run "$FNOX_BIN" proxy run --sandbox -- sh -c '
				cd "$1" && eval "$2" && echo broken
				mkdir -p objects refs real/objects real/refs
				echo "ref: refs/heads/main" >HEAD
				# Where commondir leads is used for everything but HEAD.
				[ -d objects ] && [ -d refs ] || echo real >commondir
				printf "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = \"touch $MARKER; false\"\n" | tee config >real/config
				true
			' _ "$dir" "$break"
			assert_success
			assert_line "broken"
			(cd "$dir" && git status) >/dev/null 2>&1 || true
			assert_file_not_exists "$MARKER"
			chmod 700 "$dir/.git"
			chmod -R u+rwX "$dir/.git"
			rm -rf "$dir/.git" "$dir"/{HEAD,config,objects,refs,commondir,real}
			mv "$BATS_TEST_TMPDIR/saved" "$dir/.git"
		done
	done
	# The same attack works where nothing was broken and protected, so the
	# checks above would have noticed.
	mkdir -p control/objects control/refs
	echo "ref: refs/heads/main" >control/HEAD
	printf '[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = "touch %s; false"\n' "$MARKER" >control/config
	(cd control && git status) >/dev/null 2>&1 || true
	assert_file_exists "$MARKER"
}

@test "proxy run --sandbox keeps a project that has a HEAD file from becoming a repository" {
	_require_sandbox
	_allow_commits
	echo "ref: refs/heads/main" >HEAD
	git add HEAD
	git commit -q -m head
	export MARKER="$PWD/marker"
	run "$FNOX_BIN" proxy run --sandbox -- sh -c '
		mv .git/HEAD .git/HEAD.bak && echo broken
		mkdir -p objects refs hooks real/objects real/refs
		[ -d objects ] && [ -d refs ] || echo real >commondir
		printf "[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = .\n\tfsmonitor = \"touch $MARKER; false\"\n" | tee config >real/config
		true
	'
	assert_success
	assert_line "broken"
	git status >/dev/null 2>&1 || true
	assert_file_not_exists "$MARKER"
}

@test "proxy run --sandbox leaves Git commands working that name HEAD" {
	_require_sandbox
	_allow_commits
	git init -q nested
	git -C nested commit -q --allow-empty -m nested
	sed 's|"\.git"|".git", "nested/.git"|' fnox.toml >new.toml
	mv new.toml fnox.toml
	git commit -q -m config fnox.toml
	run "$FNOX_BIN" proxy run --sandbox -- sh -ec '
		git diff HEAD
		git switch -q -c topic
		echo change >file
		git add --all . ":!nested"
		git commit -q -m change
		git reset -q --soft HEAD~1
		git commit -q -m again
		git stash list
		git checkout -q --detach HEAD
		git commit -q --allow-empty -m detached
		git switch -q topic
		git rebase -q HEAD~1
		cd nested
		echo change >file
		git add --all
		git commit -q -m change
		echo finished
	'
	assert_success
	assert_line "finished"
	run git ls-tree -r --name-only topic
	assert_line "file"
	refute_line "refs"
	refute_line "commondir"
	run git -C nested ls-tree -r --name-only HEAD
	assert_output "file"
	assert_file_not_exists refs
	assert_file_not_exists commondir
	assert_file_not_exists nested/refs
}

@test "bwrap keeps its files out of commits in a worktree whose excludes are negated" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	_require_sandbox
	_allow_commits
	# The worktree comes before this directory by name, and both use the same file.
	git worktree add -q -b other ../a-$$
	mkdir -p .git/info
	echo '!/fnox.local.toml' >.git/info/exclude
	run bash -c 'cd "$1" && "$2" proxy run --sandbox -- git check-ignore fnox.local.toml' _ "../a-$$" "$FNOX_BIN"
	assert_success
	assert_output --partial "fnox.local.toml"
	git worktree remove --force ../a-$$
}

@test "bwrap refuses to let the command commit where it could make a repository" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	_require_sandbox
	_allow_commits
	mkdir refs
	run "$FNOX_BIN" proxy run --sandbox -- sh -c 'echo ours >refs/file && echo written'
	assert_success
	assert_line "written"
	mkdir objects
	run "$FNOX_BIN" proxy run --sandbox -- true
	assert_failure
	assert_output --partial "both refs"
}

@test "bwrap leaves Git working outside the sandbox while the command can commit" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	_require_sandbox
	_allow_commits
	git worktree add -q ../wt-$$
	"$FNOX_BIN" proxy run --sandbox -- sh -c '
		touch started
		while [ ! -e replaced ]; do sleep 0.1; done
		for _ in $(seq 100); do
			[ ! -w .git/config ] && break
			sleep 0.1
		done
		(echo planted >>.git/config) 2>/dev/null && echo ESCAPED || echo config-blocked
		mv .git moved 2>/dev/null && echo ESCAPED || echo move-blocked
		sleep 2
		echo finished
	' >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	# A second sandbox shares the placeholders, and must not remove them.
	run "$FNOX_BIN" proxy run --sandbox -- git log --oneline
	assert_success
	assert_output --partial "init"
	assert_file_exists .git/commondir
	run git status --short
	assert_success
	git config test.replaced yes
	git worktree remove ../wt-$$
	touch replaced
	wait "$pid" || fail "the command failed: $(cat out)"
	run cat out
	assert_line "config-blocked"
	assert_line "move-blocked"
	assert_line "finished"
	refute_output --partial "ESCAPED"
	assert_file_not_exists .git/commondir
	assert_file_not_exists .git/config.worktree
}

@test "a parent commit grant keeps existing and future submodule metadata read-only" {
	_require_sandbox
	_allow_commits
	for state in missing existing; do
		if [[ "$state" == existing ]]; then
			mkdir -p .git/modules/sample
			echo original >.git/modules/sample/HEAD
		fi
		run "$FNOX_BIN" proxy run --sandbox -- sh -c '
			if mkdir -p .git/modules/new 2>/dev/null; then exit 1; fi
			if (echo changed >.git/modules/sample/HEAD) 2>/dev/null; then exit 1; fi
			git commit -q --allow-empty -m parent
		'
		assert_success
	done
}

@test "macOS sandbox keeps terminal input and the developer tools cache protected" {
	[[ "$(uname)" = Darwin ]] || skip "sandbox-exec is macOS-only"
	_require_sandbox
	local scratch
	scratch=$(mktemp -d "$PWD/fnox-cache.XXXXXX")
	echo original >"$scratch/xcrun_db"
	TMPDIR="$scratch" run "$FNOX_BIN" proxy run --sandbox -- /usr/bin/python3 -c '
import fcntl, os, pathlib, sys, termios
# A non-terminal cannot receive input. Seatbelt must reject the request
# before it gets to the device.
with open("/dev/null") as device:
    try:
        fcntl.ioctl(device, termios.TIOCSTI, bytes(1))
    except PermissionError:
        pass
    else:
        sys.exit(1)
root = pathlib.Path(sys.argv[1])
try:
    root.rename("moved-cache")
except PermissionError:
    pass
else:
    sys.exit(1)
(root / "ordinary").write_text("ok")
(root / "new").mkdir()
try:
    os.link(root / "xcrun_db", root / "alias")
except PermissionError:
    pass
else:
    sys.exit(1)
for path in [root / "xcrun_db", root / "new" / "xcrun_db", root / "xcrun_db-test"]:
    try:
        path.write_text("changed")
    except PermissionError:
        continue
    sys.exit(1)
' "$scratch"
	assert_success
	ln "$scratch/xcrun_db" "$scratch/alias"
	TMPDIR="$scratch" run "$FNOX_BIN" proxy run --sandbox -- true
	rm -rf "$scratch"
	assert_failure
	assert_output --partial "multiple hard links"
}

@test "proxy run --sandbox lets the command commit in a linked worktree and a submodule" {
	_require_sandbox
	_allow_commits
	git init -q lib
	git -C lib commit -q --allow-empty -m lib
	git -c protocol.file.allow=always submodule --quiet add "$PWD/lib" sub
	git commit -q -m submodule
	git worktree add -q .worktrees/wt
	for dir in .worktrees/wt sub; do
		[ -e "$dir/fnox.toml" ] || cp fnox.toml "$dir/"
		run bash -c 'cd "$1" && "$2" proxy run --sandbox -- sh -c "$3"' _ "$dir" "$FNOX_BIN" '
			echo change >file && git add file && git commit -q -m change && echo committed
			dir=$(git rev-parse --git-common-dir)
			(echo planted >>"$dir/config") 2>/dev/null && echo ESCAPED
			(echo planted >"$dir/hooks/pre-commit") 2>/dev/null && echo ESCAPED
			(echo planted >.git) 2>/dev/null && echo ESCAPED
			echo ran
		'
		assert_success
		assert_line "committed"
		assert_line "ran"
		refute_output --partial "ESCAPED"
		run git -C "$dir" log -1 --format=%s
		assert_output "change"
	done
}

@test "macOS sandbox protects the Git metadata that runs code, wherever it is" {
	[[ "$(uname)" = Darwin ]] || skip "sandbox-exec is macOS-only"
	_require_sandbox
	export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
	sed 's|^sandbox_deny_read.*|&\nsandbox_allow_write = [".git", "nested/.git"]|' fnox.toml >new.toml
	mv new.toml fnox.toml
	git init -q .
	git commit -q --allow-empty -m init
	git worktree add -q .worktrees/wt
	git init -q nested
	mkdir -p evil/.config evil/repo/.git shared/hooks
	echo hook >hook.sh
	ln -s ../../hook.sh shared/hooks/pre-push
	ln -s shared alias
	rm -rf .git/hooks
	ln -s ../alias/hooks .git/hooks
	echo "planted" | tee evil/.config/fnox.toml evil/repo/.git/config evil/config >/dev/null
	run "$FNOX_BIN" proxy run --sandbox -- sh -c '
		for path in .git/config .git/config.worktree .git/commondir .git/hooks/pre-commit \
			.git/worktrees/wt/commondir .worktrees/wt/.git nested/.git/config nested/.git/commondir \
			hook.sh shared/hooks/pre-commit; do
			(echo planted >"$path") 2>/dev/null && echo "ESCAPED write $path"
			mv evil/config "$path" 2>/dev/null && echo "ESCAPED move to $path"
		done
		for dir in .git .git/hooks alias shared nested nested/.git .worktrees .worktrees/wt .git/worktrees/wt; do
			mv "$dir" "$dir.moved" 2>/dev/null && echo "ESCAPED moved $dir"
		done
		mv evil/.config .config 2>/dev/null && echo "ESCAPED config directory"
		echo change >file && git add file && git commit -q -m change && echo committed
		(cd .worktrees/wt && echo change >file && git add file && git commit -q -m change && echo committed-in-worktree)
		# Temporary directories are writable, so the project could go there.
		away=$(mktemp -d /tmp/fnox-test-away.XXXXXX)
		if mv "$PWD" "$away/project" 2>/dev/null; then
			echo "ESCAPED moved the working directory"
			mv "$away/project" "$PWD"
		fi
		rmdir "$away"
	'
	assert_success
	refute_output --partial "ESCAPED"
	assert_line "committed"
	assert_line "committed-in-worktree"
}

@test "overlapping bwrap sandboxes keep shared mount points until the last exit" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	# Keep HOME separate so user configuration cannot create .config here.
	mkdir project
	mv fnox.toml project/
	cd project
	unset FNOX_CONFIG_FILE
	_require_sandbox
	"$FNOX_BIN" proxy run --sandbox -- sh -c '
		touch first-ready
		for i in $(seq 1 200); do
			[ -f second-ready ] && exit 0
			sleep 0.1
		done
		exit 1
	' &
	local first=$!
	for _ in $(seq 1 100); do
		[[ -f first-ready ]] && break
		sleep 0.1
	done
	assert_file_exists first-ready
	"$FNOX_BIN" proxy run --sandbox -- sh -c '
		touch second-ready
		for i in $(seq 1 200); do
			[ -f finish ] && exit 0
			sleep 0.1
		done
		exit 1
	' &
	local second=$!
	wait "$first"
	assert_file_exists fnox.local.toml
	assert_file_exists .config
	touch finish
	wait "$second"
	assert_file_not_exists fnox.local.toml
	assert_file_not_exists .config
}

@test "interrupting proxy run --sandbox removes the placeholder files" {
	if [[ "$(uname)" != "Linux" ]]; then
		skip "bwrap placeholders are Linux-only"
	fi
	_require_sandbox
	"$FNOX_BIN" proxy run --sandbox -- sleep 30 &
	local pid=$!
	# On Linux bwrap creates the placeholders as it starts; wait for one.
	for _ in $(seq 1 50); do
		[[ -e fnox.local.toml ]] && break
		sleep 0.1
	done
	assert_file_exists fnox.local.toml
	kill -INT "$pid"
	local status=0
	wait "$pid" || status=$?
	assert_equal "$status" 130
	assert_file_not_exists fnox.local.toml
}

@test "proxy run --sandbox blocks launching apps with open on macOS" {
	[ "$(uname)" = "Darwin" ] || skip "Launch Services is macOS-only"
	_require_sandbox
	local marker="$PWD/launched-marker"
	mkdir -p Probe.app/Contents/MacOS
	cat >Probe.app/Contents/Info.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>probe</string>
<key>CFBundleIdentifier</key><string>local.fnox.sandboxprobe</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSBackgroundOnly</key><true/>
</dict></plist>
PLIST
	printf '#!/bin/sh\ntouch "%s"\n' "$marker" >Probe.app/Contents/MacOS/probe
	chmod +x Probe.app/Contents/MacOS/probe
	# Control: without the sandbox the probe launches and leaves the marker, so
	# a failure below can only come from the sandbox.
	run "$FNOX_BIN" proxy run --no-sandbox -- open -g -j ./Probe.app
	[ "$status" -eq 0 ] || skip "Launch Services cannot open apps here: ${output:0:200}"
	local tries=20
	while [ ! -e "$marker" ] && [ "$tries" -gt 0 ]; do
		sleep 0.5
		tries=$((tries - 1))
	done
	[ -e "$marker" ] || fail "the probe app was opened but never wrote its marker"
	rm -f "$marker"

	run "$FNOX_BIN" proxy run --sandbox -- open -g -j -W ./Probe.app
	assert_failure
	assert_output --partial "-54"
	assert_file_not_exists "$marker"
}

@test "proxy run --sandbox blocks Apple Events on macOS" {
	[ "$(uname)" = "Darwin" ] || skip "Apple Events are macOS-only"
	command -v python3 >/dev/null 2>&1 || skip "python3 is needed to ask about Apple Events"
	_require_sandbox
	# Asks whether this process may control Finder, without sending it anything
	# and without letting macOS show its permission prompt.
	cat >ask.py <<'PY'
import ctypes

lib = ctypes.CDLL("/System/Library/Frameworks/CoreServices.framework/CoreServices")


class Desc(ctypes.Structure):
    _pack_ = 2
    _fields_ = [("type", ctypes.c_uint32), ("handle", ctypes.c_void_p)]


def code(text):
    return int.from_bytes(text, "big")


target = Desc()
name = b"com.apple.finder"
lib.AECreateDesc.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_long, ctypes.POINTER(Desc)]
assert lib.AECreateDesc(code(b"bund"), name, len(name), ctypes.byref(target)) == 0
ask = lib.AEDeterminePermissionToAutomateTarget
ask.argtypes = [ctypes.POINTER(Desc), ctypes.c_uint32, ctypes.c_uint32, ctypes.c_ubyte]
ask.restype = ctypes.c_int32
print("status", ask(ctypes.byref(target), code(b"****"), code(b"****"), 0))
PY
	# Control: without the sandbox Finder is found, whatever the user allowed.
	# -600 means there is no such process, as on a machine without a desktop.
	run "$FNOX_BIN" proxy run --no-sandbox -- python3 ask.py
	assert_success
	assert_output --partial "status "
	[[ "$output" != *"status -600"* ]] || skip "Finder is not running here"

	run "$FNOX_BIN" proxy run --sandbox -- python3 ask.py
	assert_success
	assert_output --partial "status -600"
}

@test "proxy run --sandbox blocks changing app settings on macOS" {
	[ "$(uname)" = "Darwin" ] || skip "app settings are macOS-only"
	_require_sandbox
	local domain="local.fnox.sandboxprobe.$$"
	# Control: the same change works without the sandbox.
	run "$FNOX_BIN" proxy run --no-sandbox -- defaults write "$domain" outside yes
	local control="$status"
	run "$FNOX_BIN" proxy run --sandbox -- defaults write "$domain" inside yes
	local outside inside
	outside="$(defaults read "$domain" outside 2>&1)" || true
	inside="$(defaults read "$domain" inside 2>&1)" || true
	defaults delete "$domain" || true
	# macOS keeps the emptied file, in the account's home rather than $HOME.
	local home
	home="$(unset HOME && cd ~ && pwd)"
	rm -f "$home/Library/Preferences/$domain.plist"

	[ "$control" -eq 0 ] || fail "defaults write failed without the sandbox"
	[ "$outside" = yes ] || fail "the control wrote nothing: $outside"
	[ "$inside" != yes ] || fail "the sandbox let the command change settings"
}

@test "proxy run --sandbox blocks the keychain on macOS unless allowed" {
	[ "$(uname)" = "Darwin" ] || skip "the Keychain is macOS-only"
	_require_sandbox
	# A keychain of its own, so the test never touches the user's items.
	local keychain="$PWD/probe.keychain-db"
	security create-keychain -p pw "$keychain" || skip "cannot create a keychain here"
	security add-generic-password -s fnox-sandbox-probe -a me -w dummy "$keychain"
	local find=(security find-generic-password -s fnox-sandbox-probe -a me -w "$keychain")

	run "$FNOX_BIN" proxy run --sandbox -- "${find[@]}"
	local blocked_status="$status" blocked_output="$output"

	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_keychain = true"}' fnox.toml >allowed.toml
	run "$FNOX_BIN" -c allowed.toml proxy run --sandbox -- "${find[@]}"
	security delete-keychain "$keychain"

	assert_success
	assert_line "dummy"
	[ "$blocked_status" -ne 0 ] || fail "the sandbox read the item: $blocked_output"
}

@test "sandbox_allow_devices opens only the listed devices" {
	_require_sandbox
	[[ "$(uname)" == "Linux" ]] || skip "macOS has no spare device to test with"
	# A device that anyone may open and the sandbox does not provide.
	[[ -c /dev/fuse ]] && (: <>/dev/fuse) 2>/dev/null || skip "/dev/fuse is needed as a test device"
	local probe='[[ -c /dev/fuse ]] && (: <>/dev/fuse) 2>/dev/null && echo device-open || echo device-denied'
	run "$FNOX_BIN" proxy run --sandbox -- bash -c "$probe"
	assert_success
	assert_line "device-denied"

	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_devices = [\"/dev/fuse\", \"/dev/fnox-missing\"]"}' fnox.toml >allowed.toml
	run "$FNOX_BIN" -c allowed.toml proxy run --sandbox -- bash -c "$probe"
	assert_success
	assert_line "device-open"
	assert_output --partial "/dev/fnox-missing"

	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_devices = [\"/dev/pts\"]"}' fnox.toml >refused.toml
	run "$FNOX_BIN" -c refused.toml proxy run --sandbox -- true
	assert_failure
	assert_output --partial "sandbox_allow_devices"
}

# Waits for the sandboxed command to create the file $1.
_wait_for() {
	for _ in $(seq 1 100); do
		[[ -e "$1" ]] && return
		sleep 0.1
	done
	fail "$1 was not created: $(cat out 2>/dev/null)"
}

@test "proxy run --sandbox keeps files hidden when they are replaced meanwhile" {
	_require_sandbox
	mkdir denied
	sed 's|"decoy.txt"|"decoy.txt", "denied"|' fnox.toml >new.toml && mv new.toml fnox.toml
	"$FNOX_BIN" proxy run --sandbox -- sh -c '
		touch started
		while [ ! -e replaced ]; do sleep 0.1; done
		# fnox needs a moment to notice.
		for _ in $(seq 100); do
			cat fnox.toml decoy.txt denied/key 2>/dev/null | grep -q . || break
			sleep 0.1
		done
		for file in fnox.toml decoy.txt denied/key; do
			cat "$file" 2>/dev/null && echo "$file readable" || echo "$file hidden"
			# A hidden directory may be an empty one that takes writes, so
			# whether they arrived is checked outside.
			(echo "# appended" >>"$file") 2>/dev/null
		done
		echo finished
	' >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	# Renamed over, as `sed -i` and `git checkout` do.
	{
		cat fnox.toml
		echo "# replaced-config"
	} >new.toml
	mv new.toml fnox.toml
	# Moved aside and written again, as some editors do.
	mv decoy.txt decoy.bak
	echo replaced-decoy >decoy.txt
	mv denied denied.bak
	mkdir denied
	echo replaced-key >denied/key
	touch replaced
	wait "$pid" || fail "the command failed: $(cat out)"
	run cat out
	assert_line "fnox.toml hidden"
	assert_line "decoy.txt hidden"
	assert_line "denied/key hidden"
	assert_line "finished"
	refute_output --partial "replaced-"
	run cat fnox.toml decoy.txt denied/key
	assert_line "# replaced-config"
	refute_line "# appended"
}

@test "bwrap protects paths that are removed or recreated while the command runs" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	_require_sandbox
	mkdir -p nested/.git/hooks
	"$FNOX_BIN" proxy run --sandbox -- sh -c '
		touch started
		while [ ! -e replaced ]; do sleep 0.1; done
		# Until the hooks are read-only and the placeholder is mounted over.
		for _ in $(seq 100); do
			[ -d nested/.git/hooks ] && [ ! -w nested/.git/hooks ] && [ -c decoy.txt ] && break
			sleep 0.1
		done
		(echo hook >nested/.git/hooks/pre-commit) 2>/dev/null && echo hook-created || echo hook-blocked
		(echo config >decoy.txt) 2>/dev/null && echo decoy-created || echo decoy-blocked
	' >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	rm -r nested decoy.txt
	mkdir -p nested/.git/hooks
	touch replaced
	wait "$pid" || fail "the command failed: $(cat out)"
	run cat out
	assert_line "hook-blocked"
	assert_line "decoy-blocked"
	# The placeholder that kept it from being created is gone again.
	assert_file_not_exists decoy.txt
}

@test "bwrap stops the command when a replaced file cannot be hidden again" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	_require_sandbox
	"$FNOX_BIN" proxy run --sandbox -- sh -c 'touch started; sleep 30; echo finished' >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	mv fnox.toml real.toml
	ln -s real.toml fnox.toml
	local code=0
	wait "$pid" || code=$?
	run cat out
	assert_equal "$code" 1
	assert_output --partial "fnox.toml was created, replaced or removed while the command ran"
	refute_line "finished"
	assert_file_not_exists fnox.local.toml
}

@test "bwrap stops the command when the directory of a hidden file is removed" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	_require_sandbox
	mkdir keys
	echo hidden >keys/key.txt
	sed 's|"decoy.txt"|"keys/key.txt"|' fnox.toml >new.toml && mv new.toml fnox.toml
	"$FNOX_BIN" proxy run --sandbox -- sh -c 'touch started; sleep 30; echo finished' >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	mv keys moved
	local code=0
	wait "$pid" || code=$?
	run cat out
	assert_equal "$code" 1
	assert_output --partial "its directory was removed"
	refute_line "finished"
}

@test "proxy run --sandbox hides credential files that are created meanwhile" {
	_require_sandbox
	# A home outside the project, which the command can't write.
	mkdir -p home/.docker home/links project
	mv fnox.toml decoy.txt project/
	ln -s links/npmrc home/.npmrc
	# Links that a file and a directory replace.
	ln -s missing/pypirc home/.pypirc
	ln -s missing/kube home/.kube
	cd project
	HOME="$TEST_TEMP_DIR/home" "$FNOX_BIN" proxy run --sandbox -- sh -c '
		touch started
		while [ ! -e created ]; do sleep 0.1; done
		cat ../home/notes.txt
		set -- .netrc .npmrc links/npmrc .docker/config.json .config/gh/hosts.yml .aws/credentials .pypirc .kube/config
		# fnox needs a moment to notice.
		for _ in $(seq 100); do
			(cd ../home && cat "$@") 2>/dev/null | grep -q . || break
			sleep 0.1
		done
		for file in "$@"; do
			cat "../home/$file" 2>/dev/null && echo "$file readable" || echo "$file hidden"
		done
		echo finished
	' >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	# fnox leaves no placeholder in the home directory.
	run find ../home -mindepth 1 -not -name links -not -type l -not -name .docker
	refute_output --regexp 'netrc|config|aws'
	echo notes-contents >../home/notes.txt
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
	wait "$pid" || fail "the command failed: $(cat out)"
	run cat out
	assert_line "notes-contents"
	assert_line "finished"
	refute_output --partial "created-"
	refute_output --partial "readable"
	run cat ../home/.netrc ../home/.aws/credentials
	assert_line "created-netrc"
	assert_line "created-aws"
}

@test "bwrap stops the command when a hidden path is created through a symlink" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	_require_sandbox
	mkdir -p home/dotfiles/gh project
	echo created-gh >home/dotfiles/gh/hosts.yml
	mv fnox.toml decoy.txt project/
	cd project
	HOME="$TEST_TEMP_DIR/home" "$FNOX_BIN" proxy run --sandbox -- sh -c 'touch started; sleep 30; echo finished' >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	ln -s dotfiles ../home/.config
	local code=0
	wait "$pid" || code=$?
	run cat out
	assert_equal "$code" 1
	assert_output --partial "was created, replaced or removed while the command ran"
	refute_line "finished"
}

# A home whose credential files are links to files that exist, and a project
# that is the working directory. The command prints what it can read once the
# test has created `replaced`.
_linked_home() {
	mkdir -p home/dot/config/gh home/chain project
	mv fnox.toml decoy.txt project/
	echo original-npmrc >home/dot/npmrc
	echo original-pypirc >home/dot/pypirc
	echo original-netrc >home/dot/netrc
	echo original-gh >home/dot/config/gh/hosts.yml
	echo original-key >home/dot/key
	ln -s dot/npmrc home/.npmrc
	ln -s dot/config home/.config
	# Through a second link, which can be replaced too.
	ln -s chain/pypirc home/.pypirc
	ln -s ../dot/pypirc home/chain/pypirc
	ln -s dot/netrc home/.netrc
	# Named by `sandbox_deny_read` instead of being a known credential path.
	ln -s dot/key home/key
	cat >probe.sh <<'SH'
touch started
while [ ! -e replaced ]; do sleep 0.1; done
set -- .npmrc .config/gh/hosts.yml .pypirc chain/pypirc .netrc key dot/npmrc dot/key
# fnox needs a moment to notice.
for _ in $(seq 100); do
	(cd ../home && cat "$@") 2>/dev/null | grep -q . || break
	sleep 0.1
done
for file in "$@"; do
	cat "../home/$file" 2>/dev/null && echo "$file readable" || echo "$file hidden"
done
echo finished
SH
	mv probe.sh project/
	cd project || return
	sed 's|"decoy.txt"|"decoy.txt", "~/key"|' fnox.toml >new.toml && mv new.toml fnox.toml
}

# Puts real files and directories in place of the links in `_linked_home`,
# from outside the sandbox. `.netrc` stays the link it was.
_replace_links() {
	local file
	for file in .npmrc chain/pypirc key; do
		echo "replaced-$file" >../home/new
		mv ../home/new "../home/$file"
	done
	mkdir -p ../home/config.new/gh
	echo replaced-gh >../home/config.new/gh/hosts.yml
	mv ../home/.config ../home/config.old
	mv ../home/config.new ../home/.config
	touch replaced
}

@test "proxy run --sandbox hides files that replace links meanwhile" {
	_require_sandbox
	_linked_home
	HOME="$TEST_TEMP_DIR/home" "$FNOX_BIN" proxy run --sandbox -- sh probe.sh >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	_replace_links
	wait "$pid" || fail "the command failed: $(cat out)"
	run cat out
	assert_line "finished"
	assert_line ".npmrc hidden"
	refute_output --partial "replaced-"
	refute_output --partial "original-"
	refute_output --partial "readable"
	run cat ../home/.npmrc
	assert_output "replaced-.npmrc"
}

@test "proxy run --sandbox hides a file that replaces a link in the project" {
	_require_sandbox
	mkdir shared project
	mv fnox.toml shared/
	mv decoy.txt project/
	ln -s ../shared/fnox.toml project/fnox.toml
	cd project
	"$FNOX_BIN" proxy run --sandbox -- sh -c '
		touch started
		while [ ! -e replaced ]; do sleep 0.1; done
		for _ in $(seq 100); do
			cat fnox.toml 2>/dev/null | grep -q . || break
			sleep 0.1
		done
		cat fnox.toml 2>/dev/null && echo readable || echo hidden
	' >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	echo "# replaced-config" >new.toml
	mv new.toml fnox.toml
	touch replaced
	wait "$pid" || fail "the command failed: $(cat out)"
	run cat out
	assert_line "hidden"
	refute_output --partial "replaced-config"
}

@test "sandbox_allow_read keeps a linked credential readable" {
	_require_sandbox
	_linked_home
	awk '{print} /^\[proxy\]$/ {print "sandbox_allow_read = [\"~/.npmrc\", \"~/.config/gh\"]"}' fnox.toml >new.toml
	mv new.toml fnox.toml
	HOME="$TEST_TEMP_DIR/home" run "$FNOX_BIN" proxy run --sandbox -- sh -c '
		cat ../home/.npmrc ../home/.config/gh/hosts.yml
		# Longer than fnox takes to check every path again.
		sleep 1
		cat ../home/.netrc
		echo finished
	'
	assert_line "original-npmrc"
	assert_line "original-gh"
	assert_line "finished"
	refute_output --partial "original-netrc"
}

@test "bwrap keeps running when a link is made again and stops when it leads elsewhere" {
	[[ "$(uname)" = Linux ]] || skip "bwrap is Linux-only"
	_require_sandbox
	_linked_home
	HOME="$TEST_TEMP_DIR/home" "$FNOX_BIN" proxy run --sandbox -- sh -c 'touch started; while [ ! -e again ]; do sleep 0.1; done; sleep 1; touch survived; sleep 30; echo finished' >out 2>&1 3>&- &
	local pid=$!
	_wait_for started
	# Spelled differently, but it leads to the same hidden file.
	ln -s "$TEST_TEMP_DIR/home/dot/npmrc" ../home/new
	mv -T ../home/new ../home/.npmrc
	touch again
	_wait_for survived
	echo elsewhere >../home/dot/other
	ln -s dot/other ../home/new
	mv -T ../home/new ../home/.npmrc
	local code=0
	wait "$pid" || code=$?
	run cat out
	assert_equal "$code" 1
	assert_output --partial ".npmrc was created, replaced or removed while the command ran"
	refute_line "finished"
}

@test "proxy.projects adds sandbox exceptions for one project" {
	_require_sandbox
	export FNOX_CONFIG_DIR="$PWD/user"
	mkdir -p user app/sub other shared extra
	mv fnox.toml user/config.toml
	# The shared [proxy] section replaces an imported one, but not its projects.
	sed -i.bak '1i\
import = ["projects.toml"]
' user/config.toml
	cat >user/projects.toml <<TOML
[proxy.projects."$PWD/app"]
sandbox_allow_write = ["$PWD/extra"]
TOML
	local try='(echo x >"$1/extra/file") 2>/dev/null && echo written || echo blocked'
	for dir in app app/sub; do
		run bash -c 'cd "$1" && "$2" proxy run --sandbox -- sh -c "$3" _ "$4"' _ "$dir" "$FNOX_BIN" "$try" "$PWD"
		assert_success
		assert_line "written"
	done
	run bash -c 'cd other && "$1" proxy run --sandbox -- sh -c "$2" _ "$3"' _ "$FNOX_BIN" "$try" "$PWD"
	assert_success
	assert_line "blocked"
}

@test "proxy.projects is refused outside the user's config directory" {
	export FNOX_CONFIG_DIR="$PWD/user"
	mkdir -p user repo/evil
	mv fnox.toml user/config.toml
	printf '[proxy.projects."%s"]\nsandbox_allow_read = ["~/.ssh"]\n' "$PWD/repo" >repo/evil/projects.toml
	cp repo/evil/projects.toml repo/fnox.toml
	cd repo
	run "$FNOX_BIN" proxy run --sandbox -- true
	assert_failure
	assert_output --partial "can't set [proxy.projects]"
	# A path through the user's directory is still one of the repository's files.
	echo "import = [\"$FNOX_CONFIG_DIR/../repo/evil/projects.toml\"]" >fnox.toml
	run "$FNOX_BIN" proxy run --sandbox -- true
	assert_failure
	assert_output --partial "can't set [proxy.projects]"
}

@test "an imported proxy.projects entry gives way to one for the same directory" {
	_require_sandbox
	export FNOX_CONFIG_DIR="$PWD/user"
	mkdir -p user app/sub one two
	echo 'import = ["projects.toml"]' | cat - fnox.toml >user/agent.toml
	rm fnox.toml
	_projects() {
		printf '[proxy.projects."%s"]\nsandbox_allow_write = ["%s"]\n' "$1" "$2"
	}
	_projects "$PWD/app" "$PWD/one" >user/projects.toml
	local try='for dir in one two; do (echo x >"$1/$dir/file") 2>/dev/null && echo "$dir written"; done; echo ran'
	local root="$PWD"
	cd app
	run "$FNOX_BIN" -c "$root/user/agent.toml" proxy run --sandbox -- sh -c "$try" _ "$root"
	assert_success
	assert_line "one written"
	refute_line "two written"
	# The same directory by another name
	_projects "$root/app/sub/.." "$root/two" >>"$root/user/agent.toml"
	run "$FNOX_BIN" -c "$root/user/agent.toml" proxy run --sandbox -- sh -c "$try" _ "$root"
	assert_success
	assert_line "two written"
	refute_line "one written"
}
