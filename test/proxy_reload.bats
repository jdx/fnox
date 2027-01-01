#!/usr/bin/env bats

load 'test_helper/common_setup'

# The rules target loopback, so no request leaves the machine: one the proxy
# refuses gets 403, and one it accepts gets 502, because nothing listens there.

setup() {
	_common_setup
	export NO_COLOR=1
	if ! command -v curl >/dev/null 2>&1; then
		skip "curl not installed"
	fi
	mkdir -p trusted work
	export CONFIG="$PWD/trusted/agent.toml"
	write_config "$CONFIG" first-value '/v1/**'
	cat >request.sh <<'SH'
curl --noproxy "" -sS -o /dev/null -w "%{http_code}" \
	-H "authorization: Bearer $1" "https://127.0.0.1$2"
SH
	export REQUEST="$PWD/request.sh"
}

teardown() {
	if [[ -n "${EDITOR_PID:-}" ]]; then
		kill "$EDITOR_PID" 2>/dev/null || true
	fi
	if [[ "${FNOX_DAEMON:-}" == on ]]; then
		"$FNOX_BIN" -c "$CONFIG" daemon stop >/dev/null 2>&1 || true
	fi
	_common_teardown
}

# write_config FILE VALUE PATHS
write_config() {
	cat >"$1" <<EOT
[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "$2" }
LATER = { provider = "plain", value = "later-value" }

[mcp]
tools = ["get_secret"]

[proxy]
allow_private = ["127.0.0.1"]

[[proxy.rules]]
secret = "API_TOKEN"
domain = "127.0.0.1"
paths = ["$3"]
EOT
}

@test "proxy run --reload applies a narrowed rule and a bad config keeps the last good one" {
	run "$FNOX_BIN" -c "$CONFIG" proxy run --reload -- sh -c '
		echo "start $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
		sed "s|/v1/|/v2/|" "$CONFIG" >"$CONFIG.new"
		mv "$CONFIG.new" "$CONFIG"
		echo "narrowed $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
		echo "allowed $(sh "$REQUEST" "$API_TOKEN" /v2/x)"
		echo "not toml [" >>"$CONFIG"
		echo "broken-old $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
		echo "broken-new $(sh "$REQUEST" "$API_TOKEN" /v2/x)"
	'
	assert_success
	assert_line "start 502"
	assert_line "narrowed 403"
	assert_line "allowed 502"
	assert_line "broken-old 403"
	assert_line "broken-new 502"
	assert_output --partial "previous rules stay in effect"
	assert_output --partial "the command can edit the fnox config"
}

@test "proxy run --reload resolves a rotated secret again and nothing else" {
	run "$FNOX_BIN" -c "$CONFIG" proxy run --reload -- sh -c '
		echo "start $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
		sed "s|first-value|second-value|" "$CONFIG" >"$CONFIG.new"
		mv "$CONFIG.new" "$CONFIG"
		echo "rotated $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
	'
	assert_success
	assert_line "start 502"
	assert_line "rotated 502"
	assert_output --partial "pending secret is now set"
	refute_output --partial first-value
	refute_output --partial second-value
}

@test "proxy run --reload says nothing about a config that didn't change" {
	run "$FNOX_BIN" -c "$CONFIG" proxy run --reload -- sh -c '
		echo "same $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
	'
	assert_success
	assert_line "same 502"
	refute_output --partial "the config changed"
}

@test "proxy run without --reload keeps the rules it started with" {
	run "$FNOX_BIN" -c "$CONFIG" proxy run -- sh -c '
		sed "s|/v1/|/v2/|" "$CONFIG" >"$CONFIG.new"
		mv "$CONFIG.new" "$CONFIG"
		echo "old $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
	'
	assert_success
	assert_line "old 502"
}

@test "get_secret returns the placeholder of a rule added during the run" {
	cat >add.sh <<'SH'
printf '[[proxy.rules]]\nsecret = "LATER"\ndomain = "127.0.0.1"\n' >>"$CONFIG"
SH
	run "$FNOX_BIN" -c "$CONFIG" proxy run --reload -- \
		"${PYTHON3:-python3}" "$BATS_TEST_DIRNAME/mcp_client.py" "$FNOX_BIN" url none '[
		["get_secret", {"name": "LATER"}],
		["$", ["sh", "add.sh"]],
		["get_secret", {"name": "LATER"}]
	]'
	assert_success
	assert_output --partial "No proxy rule uses 'LATER'"
	assert_output --regexp 'Its placeholder is fnox_proxy_[0-9a-f]+ \(added after this session started'
	refute_output --partial later-value
}

@test "a config fixed through a file that only it names is used" {
	cp "$CONFIG" fixed.toml
	cat >>fixed.toml <<'EOT'

[secrets.FROM_FILE]
provider = "plain"
source = "token.txt"
EOT
	sed 's|/v1/|/v2/|' fixed.toml >edited.toml
	run "$FNOX_BIN" -c "$CONFIG" proxy run --reload -- sh -c '
		cat edited.toml >"$CONFIG"
		echo "missing $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
		echo value >trusted/token.txt
		sleep 3
		echo "fixed $(sh "$REQUEST" "$API_TOKEN" /v1/x) $(sh "$REQUEST" "$API_TOKEN" /v2/x)"
	'
	assert_success
	assert_line "missing 502"
	assert_line "fixed 403 502"
}

@test "a rejected config doesn't supply a pending secret's value" {
	sed -i.bak 's|^LATER = .*|LATER = { provider = "plain", if_missing = "ignore" }|' "$CONFIG"
	cat >>"$CONFIG" <<'EOT'

[[proxy.rules]]
secret = "LATER"
domain = "127.0.0.1"
paths = ["/later/**"]
EOT
	sed 's|^LATER = .*|LATER = { provider = "plain", value = "set-later" }|' "$CONFIG" >valid.toml
	awk '/^allow_private/ { print "max_body_bytes = 0" } { print }' valid.toml >rejected.toml
	run "$FNOX_BIN" -c "$CONFIG" proxy run --reload -- sh -c '
		echo "unset $(sh "$REQUEST" "$LATER" /later/x)"
		cat rejected.toml >"$CONFIG"
		sleep 3
		echo "rejected $(sh "$REQUEST" "$LATER" /later/x)"
		cat valid.toml >"$CONFIG"
		echo "accepted $(sh "$REQUEST" "$LATER" /later/x)"
	'
	assert_success
	assert_line "unset 403"
	assert_output --partial "previous rules stay in effect"
	assert_line "rejected 403"
	assert_line "accepted 502"
}

@test "the daemon doesn't supply a pending secret's value from a rejected config" {
	export FNOX_DAEMON=on XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"
	sed -i.bak 's|^LATER = .*|LATER = { provider = "plain", if_missing = "ignore" }|' "$CONFIG"
	cat >>"$CONFIG" <<'EOT'

[[proxy.rules]]
secret = "LATER"
domain = "127.0.0.1"
paths = ["/later/**"]
EOT
	sed 's|^LATER = .*|LATER = { provider = "plain", value = "set-later" }|' "$CONFIG" >valid.toml
	awk '/^allow_private/ { print "max_body_bytes = 0" } { print }' valid.toml >rejected.toml
	run "$FNOX_BIN" --non-interactive -c "$CONFIG" proxy run --reload -- sh -c '
		echo "unset $(sh "$REQUEST" "$LATER" /later/x)"
		cat rejected.toml >"$CONFIG"
		sleep 3
		echo "rejected $(sh "$REQUEST" "$LATER" /later/x)"
		cat valid.toml >"$CONFIG"
		echo "accepted $(sh "$REQUEST" "$LATER" /later/x)"
	'
	assert_success
	assert_line "unset 403"
	assert_output --partial "previous rules stay in effect"
	assert_line "rejected 403"
	assert_line "accepted 502"
}

@test "proxy run --reload refuses a config the sandboxed command can write" {
	"$FNOX_BIN" -c "$CONFIG" proxy run --sandbox-backend bwrap -- true || skip "sandbox unavailable"
	write_config work/agent.toml first-value '/v1/**'
	cd work
	run "$FNOX_BIN" -c ./agent.toml proxy run --reload --sandbox-backend bwrap -- echo started
	assert_failure
	assert_output --partial "can't trust"
	refute_line started
}

@test "proxy run --reload works in the sandbox and rejects files it doesn't hide" {
	# macOS lets the command write to the temporary directory this config is in
	[[ "$(uname)" == Linux ]] || skip "Linux only"
	cd work
	"$FNOX_BIN" -c "$CONFIG" proxy run --sandbox-backend bwrap -- true || skip "sandbox unavailable"
	cp "$REQUEST" request.sh
	# Edits the config outside the sandbox, when the command asks for it
	(
		while [[ ! -e first ]]; do sleep 0.1; done
		write_config "$CONFIG" first-value '/v2/**'
		touch first-done
		while [[ ! -e second ]]; do sleep 0.1; done
		write_config "$PWD/extra.toml" planted '/**'
		{
			echo "import = [\"$PWD/extra.toml\"]"
			cat "$CONFIG"
		} | sed 's|/v2/|/v3/|' >"$CONFIG.new"
		cat "$CONFIG.new" >"$CONFIG"
		touch second-done
	) 3>&- &
	EDITOR_PID=$!
	run "$FNOX_BIN" -c "$CONFIG" proxy run --reload --sandbox-backend bwrap -- sh -c '
		echo "start $(sh request.sh "$API_TOKEN" /v1/x)"
		touch first
		while [ ! -e first-done ]; do sleep 0.1; done
		echo "edited $(sh request.sh "$API_TOKEN" /v1/x) $(sh request.sh "$API_TOKEN" /v2/x)"
		touch second
		while [ ! -e second-done ]; do sleep 0.1; done
		echo "import $(sh request.sh "$API_TOKEN" /v2/x) $(sh request.sh "$API_TOKEN" /v3/x)"
	'
	assert_success
	assert_line "start 502"
	assert_line "edited 403 502"
	assert_line "import 502 403"
	assert_output --partial "can't trust"
}

# reload_in_sandbox COMMAND...: runs COMMAND in work/ while a sandboxed command
# runs there, then narrows the rule.
reload_in_sandbox() {
	if ! "$FNOX_BIN" -c "$CONFIG" proxy run --sandbox -- true >/dev/null 2>&1; then
		skip "sandbox unavailable"
	fi
	cd work || exit
	"$FNOX_BIN" -c "$CONFIG" proxy run --reload --sandbox -- sh -c '
		touch started
		for _ in $(seq 100); do [ -e changed ] && break; sleep 0.1; done
		curl --noproxy "" -sS -o /dev/null -w "narrowed %{http_code}\n" \
			-H "authorization: Bearer $API_TOKEN" https://127.0.0.1/v1/x
	' >../out 2>&1 3>&- &
	local pid=$!
	for _ in $(seq 100); do
		[[ -e started ]] && break
		sleep 0.1
	done
	"$@"
	write_config "$CONFIG" first-value '/v2/**'
	touch changed
	wait "$pid"
	run cat ../out
	assert_line "narrowed 403"
	refute_output --partial "previous rules stay in effect"
}

@test "proxy run --reload still works after a worktree is added during a sandboxed run" {
	git init -q work
	git -C work -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m init
	reload_in_sandbox git worktree add -q new
}

@test "proxy run --reload still works after a repository is created during a sandboxed run" {
	reload_in_sandbox git init -q .
}

@test "optional proxy secret grants nothing until declared and is withdrawn on reload" {
	cat >"$CONFIG" <<'TOML'
[providers.plain]
type = "plain"

[proxy]
egress = "permissive"
allow_private = ["127.0.0.1"]

[[proxy.rules]]
secret = "API_TOKEN"
optional = true
env = "CLIENT_TOKEN"
placeholder = "fnox_test_placeholder"
domain = "127.0.0.1"
TOML
	run "$FNOX_BIN" -c "$CONFIG" proxy rules
	assert_success
	assert_output --partial "API_TOKEN (optional, dormant)"

	run env API_TOKEN=ambient CLIENT_TOKEN=ambient "$FNOX_BIN" -c "$CONFIG" proxy run --reload -- sh -c '
		test -z "${API_TOKEN+x}${CLIENT_TOKEN+x}" || exit 1
		request() {
			curl --noproxy "" -s -o /dev/null -w "%{http_connect} %{http_code}" \
				-H "authorization: Bearer fnox_test_placeholder" https://127.0.0.1/v1
		}
		cp "$CONFIG" "$CONFIG.old"
		echo "before $(request)"
		printf "\n[secrets]\nAPI_TOKEN = { provider = \"plain\", value = \"synthetic-value\" }\n" >>"$CONFIG"
		echo "declared $(request)"
		mv "$CONFIG.old" "$CONFIG"
		echo "removed $(request)"
	'
	assert_success
	assert_line "before 403 000"
	assert_line "declared 200 502"
	assert_output --partial 'injected=["API_TOKEN"]'
	assert_line "removed 403 000"
	refute_output --partial "synthetic-value"
}

@test "optional proxy rules still validate absent secrets and reject leases" {
	cat >"$CONFIG" <<'TOML'
[[proxy.rules]]
secret = "ABSENT"
optional = true
domain = "bad domain"
TOML
	run "$FNOX_BIN" -c "$CONFIG" proxy run -- true
	assert_failure
	assert_output --partial "bad domain"

	cat >"$CONFIG" <<'TOML'
[[proxy.rules]]
lease = "example"
optional = true
domain = "example.test"
TOML
	run "$FNOX_BIN" -c "$CONFIG" proxy run -- true
	assert_failure
	assert_output --partial "optional is only supported for secret rules"
}

@test "a dormant rule does not widen another rule on the same host" {
	cat >>"$CONFIG" <<'TOML'

[[proxy.rules]]
secret = "OTHER_TOKEN"
optional = true
domain = "127.0.0.1"
paths = ["/other/**"]
TOML
	run "$FNOX_BIN" -c "$CONFIG" proxy run -- sh -c '
		test -z "${OTHER_TOKEN+x}" || exit 1
		echo "active $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
		echo "inactive $(sh "$REQUEST" "" /other/x)"
	'
	assert_success
	assert_line "active 502"
	assert_line "inactive 403"
}
