#!/usr/bin/env bats

load 'test_helper/common_setup'
bats_require_minimum_version 1.5.0

setup() {
	_common_setup
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi
	local keygen_output public_key
	keygen_output=$(age-keygen -o key.txt 2>&1)
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	cat >fnox.toml <<EOF
root = true
default_provider = "age"

[providers.age]
type = "age"
recipients = ["$public_key"]
key_file = "key.txt"

[mcp]
tools = ["exec", "request_secret"]

[secrets]
EOF
}

teardown() {
	_common_teardown
}

# mcp_client ELICIT PAGE CALLS: see test/mcp_client.py
mcp_client() {
	# fnox logs to stderr; keep it out of the per-call result lines
	run --separate-stderr "${PYTHON3:-python3}" "$BATS_TEST_DIRNAME/mcp_client.py" "$FNOX_BIN" "$@"
}

@test "request_secret does not attribute an unseen client decline to the user" {
	export MCP_CLIENT_ELICIT_ACTION=decline
	mcp_client url none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "MCP client returned 'decline'"
	assert_line --index 0 --partial "fnox cannot tell whether the user declined"
	assert_line --index 0 --partial "approval policy"
	refute_output --partial "The user declined"
	assert_line --index 1 '{"page": null}'
	run "$FNOX_BIN" list
	assert_success
	refute_output --partial API_TOKEN
}

@test "request_secret reports a canceled opening request separately from a decline" {
	export MCP_CLIENT_ELICIT_ACTION=cancel
	mcp_client url none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "MCP client canceled"
	refute_output --partial "The user declined"
	assert_line --index 1 '{"page": null}'
	run "$FNOX_BIN" list
	assert_success
	refute_output --partial API_TOKEN
}

@test "request_secret reports a client transport error without claiming a decline" {
	export MCP_CLIENT_ELICIT_ACTION=error
	mcp_client url none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "Failed to show the secret page link"
	assert_line --index 0 --partial "client transport failed"
	refute_output --partial "The user declined"
	assert_line --index 1 '{"page": null}'
}

@test "request_secret is not offered unless enabled" {
	sed -i.bak 's/^tools = .*/tools = ["exec"]/' fnox.toml
	mcp_client url none list
	assert_success
	assert_line --index 0 '["exec"]'
}

@test "request_secret stores the value entered on the page and exec can use it" {
	mcp_client url save:tskey-auth-12345 \
		'[["request_secret", {"name": "API_TOKEN", "reason": "joins test VMs"}], ["exec", {"command": ["printenv", "API_TOKEN"]}]]'
	assert_success
	assert_line --index 0 --partial "fnox stored it with provider 'age'"
	assert_line --index 1 --partial '[REDACTED]'
	assert_line --index 2 '{"page": 200}'
	refute_output --partial "tskey-auth-12345"

	run grep -c tskey-auth-12345 fnox.toml
	assert_output 0
	run "$FNOX_BIN" get API_TOKEN
	assert_success
	assert_output "tskey-auth-12345"
}

@test "request_secret reports an existing value without asking again" {
	echo "existing" | "$FNOX_BIN" set API_TOKEN
	mcp_client url none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "already has a value"
	assert_line --index 1 '{"page": null}'
}

@test "request_secret keeps Saved readable after the tool returns and the browser reloads" {
	export MCP_CLIENT_PAGE_RELOADS=2
	mcp_client url save:dummy-value '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "fnox stored it with provider 'age'"
	assert_line --index 1 '{"page": 200}'
	assert_line --index 2 '{"reloads": [200, 200]}'
	assert_line --index 2 '{"reloads": [200, 200]}'
	refute_output --partial dummy-value
	run "$FNOX_BIN" get API_TOKEN
	assert_success
	assert_output dummy-value
}

@test "request_secret returns the page as input required on protocol 2026-07-28" {
	export MCP_CLIENT_PROTOCOL=2026-07-28
	mcp_client url save:tskey-auth-12345 \
		'[["request_secret", {"name": "API_TOKEN"}], ["exec", {"command": ["printenv", "API_TOKEN"]}]]'
	assert_success
	assert_line --index 0 --partial "fnox stored it with provider 'age'"
	assert_line --index 1 --partial '[REDACTED]'
	assert_line --index 2 '{"page": 200}'
	refute_output --partial "tskey-auth-12345"
	run "$FNOX_BIN" get API_TOKEN
	assert_success
	assert_output "tskey-auth-12345"
}

@test "request_secret confirms the page before a 2026-07-28 client retries, even after reloads" {
	export MCP_CLIENT_PROTOCOL=2026-07-28 MCP_CLIENT_RETRY=after-page MCP_CLIENT_PAGE_RELOADS=2
	mcp_client url save:dummy-value '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "fnox stored it with provider 'age'"
	refute_output --partial "already has a value"
	assert_line --index 1 '{"page": 200}'
}

@test "request_secret closes the page when a 2026-07-28 client declines to open it" {
	export MCP_CLIENT_PROTOCOL=2026-07-28 MCP_CLIENT_ELICIT_ACTION=decline
	mcp_client url none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "MCP client returned 'decline'"
	assert_line --index 1 '{"page": null}'
	run "$FNOX_BIN" list
	refute_output --partial API_TOKEN
}

@test "request_secret falls back to fnox set for a 2026-07-28 client without URL elicitation" {
	export MCP_CLIENT_PROTOCOL=2026-07-28
	mcp_client none none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "fnox set API_TOKEN"
}

@test "request_secret falls back to fnox set when the client lacks URL elicitation" {
	mcp_client none none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial '"isError": true'
	assert_line --index 0 --partial "fnox set API_TOKEN"
	run "$FNOX_BIN" list
	refute_output --partial API_TOKEN
}

@test "request_secret picks up a value set in the terminal during the session" {
	mcp_client none none '[
		["request_secret", {"name": "API_TOKEN"}],
		["$", ["sh", "-c", "echo from-terminal | \"$FNOX_BIN\" set API_TOKEN"]],
		["request_secret", {"name": "API_TOKEN"}],
		["exec", {"command": ["printenv", "API_TOKEN"]}]
	]'
	assert_success
	assert_line --index 0 --partial "fnox set API_TOKEN"
	assert_line --index 1 '{"ran": 0}'
	assert_line --index 2 --partial "already has a value"
	assert_line --index 3 --partial '[REDACTED]'
}

@test "request_secret loads a value replaced in the terminal during the session" {
	echo old-value | "$FNOX_BIN" set API_TOKEN
	mcp_client none none '[
		["exec", {"command": ["sh", "-c", "test \"$API_TOKEN\" = old-value && echo old"]}],
		["request_secret", {"name": "API_TOKEN", "replace": true}],
		["$", ["sh", "-c", "echo new-value | \"$FNOX_BIN\" set API_TOKEN"]],
		["request_secret", {"name": "API_TOKEN"}],
		["exec", {"command": ["sh", "-c", "test \"$API_TOKEN\" = new-value && echo matched"]}]
	]'
	assert_success
	assert_line --index 0 --partial old
	assert_line --index 1 --partial "fnox set API_TOKEN"
	assert_line --index 3 --partial "already has a value"
	assert_line --index 4 --partial matched
	refute_output --partial new-value
}

@test "request_secret keeps reloading a name sent to the terminal until its value changes" {
	echo old-value | "$FNOX_BIN" set API_TOKEN
	mcp_client none none '[
		["exec", {"command": ["sh", "-c", "test \"$API_TOKEN\" = old-value && echo old"]}],
		["request_secret", {"name": "API_TOKEN", "replace": true}],
		["request_secret", {"name": "API_TOKEN"}],
		["$", ["sh", "-c", "echo new-value | \"$FNOX_BIN\" set API_TOKEN"]],
		["request_secret", {"name": "API_TOKEN"}],
		["exec", {"command": ["sh", "-c", "test \"$API_TOKEN\" = new-value && echo matched"]}]
	]'
	assert_success
	assert_line --index 1 --partial "fnox set API_TOKEN"
	# Retried before the user ran the command: still the old value
	assert_line --index 2 --partial "already has a value"
	assert_line --index 4 --partial "already has a value"
	assert_line --index 5 --partial matched
}

@test "request_secret applies the top-level env default to a new secret" {
	sed -i.bak 's/^default_provider = .*/&\nenv = false/' fnox.toml
	mcp_client url save:hidden-value \
		'[["request_secret", {"name": "API_TOKEN"}], ["exec", {"command": ["printenv", "API_TOKEN"]}]]'
	assert_success
	assert_line --index 0 --partial "fnox stored it"
	assert_line --index 0 --partial "keeps it out of commands"
	assert_line --index 1 --partial '[exit code: 1]'
	refute_output --partial hidden-value
}

@test "request_secret replaces a value and keeps json_path" {
	echo '{"token":"old-token"}' | "$FNOX_BIN" set API_TOKEN
	sed -i.bak 's/^API_TOKEN *= *{ /API_TOKEN = { json_path = "token", /' fnox.toml
	grep -q 'json_path = "token"' fnox.toml
	mcp_client url 'save:{"token":"new-token"}' '[
		["request_secret", {"name": "API_TOKEN", "replace": true}],
		["exec", {"command": ["sh", "-c", "test \"$API_TOKEN\" = new-token && echo matched"]}]
	]'
	assert_success
	assert_line --index 0 --partial "fnox stored it"
	assert_line --index 1 --partial matched
	run "$FNOX_BIN" get API_TOKEN
	assert_output "new-token"
}

@test "request_secret reminds the user to record a new expires date" {
	echo old-token | "$FNOX_BIN" set API_TOKEN --expires 2020-01-01
	mcp_client url 'save:new-token' '[["request_secret", {"name": "API_TOKEN", "replace": true}]]'
	assert_success
	assert_line --index 0 --partial "fnox stored it"
	assert_line --index 0 --partial "Tell the user: API_TOKEN still records expires = 2020-01-01 from the old value"
	assert_line --index 0 --partial "\`fnox set API_TOKEN --expires <date>\`"
}

@test "request_secret refuses a value that doesn't fit json_path" {
	echo '{"token":"old-token"}' | "$FNOX_BIN" set API_TOKEN
	sed -i.bak 's/^API_TOKEN *= *{ /API_TOKEN = { json_path = "token", /' fnox.toml
	grep -q 'json_path = "token"' fnox.toml
	mcp_client url save:plain-token '[["request_secret", {"name": "API_TOKEN", "replace": true}]]'
	assert_success
	assert_line --index 0 --partial "doesn't fit the json_path or line setting"
	assert_line --index 1 '{"page": 500}'
	run "$FNOX_BIN" get API_TOKEN
	assert_output "old-token"
}

@test "request_secret reports a decline on the page" {
	mcp_client url decline '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "declined"
	assert_line --index 1 '{"page": 200}'
	run "$FNOX_BIN" list
	refute_output --partial API_TOKEN
}

@test "request_secret refuses a provider that would store plain text" {
	sed -i.bak 's/^default_provider = .*/default_provider = "plain"/' fnox.toml
	printf '\n[providers.plain]\ntype = "plain"\n' >>fnox.toml
	mcp_client url none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "plain text"
	assert_line --index 1 '{"page": null}'
}

@test "request_secret refuses plain text before suggesting fnox set" {
	sed -i.bak 's/^default_provider = .*/default_provider = "plain"/' fnox.toml
	printf '\n[providers.plain]\ntype = "plain"\n' >>fnox.toml
	mcp_client none none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "plain text"
	refute_output --partial "fnox set"
}

@test "request_secret stores nothing if the secret is set while the page is open" {
	export BEFORE_SUBMIT="echo from-terminal | '$FNOX_BIN' set API_TOKEN"
	mcp_client url save:from-page '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "was set while this page was open"
	assert_line --index 1 '{"page": 500}'
	run "$FNOX_BIN" get API_TOKEN
	assert_output "from-terminal"
}

@test "request_secret reports a stored value that another file overrides" {
	echo old-value | "$FNOX_BIN" set API_TOKEN
	# While the page is open, fnox.local.toml starts defining the same secret
	export BEFORE_SUBMIT='printf "[secrets]\n%s\n" "$(grep "^API_TOKEN" fnox.toml)" >fnox.local.toml'
	mcp_client url save:new-value '[["request_secret", {"name": "API_TOKEN", "replace": true}]]'
	assert_success
	assert_line --index 0 --partial "fnox.local.toml, which takes precedence over"
	assert_line --index 0 --partial '"isError": true'
	run "$FNOX_BIN" get API_TOKEN
	assert_output "old-value"
}

@test "request_secret checks json_path against the write profile's secret" {
	echo old-value | "$FNOX_BIN" set API_TOKEN
	printf '\n[profiles.prod.secrets]\nAPI_TOKEN = { json_path = "token" }\n' >>fnox.toml
	export MCP_CLIENT_FNOX_ARGS="--write-profile prod"
	mcp_client url save:plain-token '[["request_secret", {"name": "API_TOKEN", "replace": true}]]'
	assert_success
	assert_line --index 0 --partial "doesn't fit the json_path or line setting"
	assert_line --index 1 '{"page": 500}'
}

@test "request_secret only asks for names in mcp.secrets" {
	sed -i.bak 's/^tools = .*/&\nsecrets = ["OTHER"]/' fnox.toml
	mcp_client url none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "not in mcp.secrets"
}

@test "request_secret replaces a remote value cached by the daemon" {
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR" "$TEST_TEMP_DIR/bin" "$TEST_TEMP_DIR/store"
	# A password-store stand-in that keeps each value in a file
	cat >"$TEST_TEMP_DIR/bin/pass" <<'EOF'
#!/bin/sh
case "$1" in
show) cat "$FAKE_PASS_STORE/$2" ;;
insert) cat >"$FAKE_PASS_STORE/$4" ;;
esac
EOF
	chmod +x "$TEST_TEMP_DIR/bin/pass"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export FAKE_PASS_STORE="$TEST_TEMP_DIR/store"
	cat >fnox.toml <<'EOF'
root = true
default_provider = "pass"

[daemon]
enabled = true

[providers.pass]
type = "password-store"

[mcp]
tools = ["exec", "request_secret"]

[secrets]
EOF
	# Replacing the value later leaves fnox.toml byte-for-byte the same, so the
	# daemon's config fingerprint doesn't change
	echo old-value | "$FNOX_BIN" set API_TOKEN

	# The first exec has the session's daemon cache the old value
	mcp_client url save:new-value '[
		["exec", {"command": ["sh", "-c", "test \"$API_TOKEN\" = old-value && echo old"]}],
		["request_secret", {"name": "API_TOKEN", "replace": true}],
		["exec", {"command": ["sh", "-c", "test \"$API_TOKEN\" = new-value && echo matched"]}]
	]'
	"$FNOX_BIN" --non-interactive daemon stop >/dev/null 2>&1 || true
	"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
	assert_success
	assert_line --index 0 --partial old
	assert_line --index 1 --partial "fnox stored it"
	assert_line --index 2 --partial matched
}

@test "request_secret retries the reload after the terminal fallback if it fails" {
	mkdir -p "$TEST_TEMP_DIR/bin" "$TEST_TEMP_DIR/store"
	# A password-store stand-in that fails while $FAKE_PASS_FAIL exists
	cat >"$TEST_TEMP_DIR/bin/pass" <<'EOF'
#!/bin/sh
[ -e "$FAKE_PASS_FAIL" ] && exit 1
case "$1" in
show) cat "$FAKE_PASS_STORE/$2" ;;
insert) cat >"$FAKE_PASS_STORE/$4" ;;
esac
EOF
	chmod +x "$TEST_TEMP_DIR/bin/pass"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export FAKE_PASS_STORE="$TEST_TEMP_DIR/store"
	export FAKE_PASS_FAIL="$TEST_TEMP_DIR/fail"
	cat >fnox.toml <<'EOF'
root = true
default_provider = "pass"

[providers.pass]
type = "password-store"

[mcp]
tools = ["exec", "request_secret"]

[secrets]
EOF
	echo old-value | "$FNOX_BIN" set API_TOKEN --if-missing error

	mcp_client none none '[
		["exec", {"command": ["sh", "-c", "test \"$API_TOKEN\" = old-value && echo old"]}],
		["request_secret", {"name": "API_TOKEN", "replace": true}],
		["$", ["sh", "-c", "echo new-value >\"$FAKE_PASS_STORE/API_TOKEN\" && touch \"$FAKE_PASS_FAIL\""]],
		["request_secret", {"name": "API_TOKEN"}],
		["$", ["sh", "-c", "rm -f \"$FAKE_PASS_FAIL\""]],
		["request_secret", {"name": "API_TOKEN"}],
		["exec", {"command": ["sh", "-c", "test \"$API_TOKEN\" = new-value && echo matched"]}]
	]'
	assert_success
	assert_line --index 0 --partial old
	assert_line --index 1 --partial "fnox set API_TOKEN"
	assert_line --index 3 --partial "failed to resolve"
	assert_line --index 5 --partial "already has a value"
	assert_line --index 6 --partial matched
}

@test "request_secret with --walk-up stores the value in the nearest parent config" {
	mkdir -p sub/dir
	cd sub/dir
	export MCP_CLIENT_FNOX_ARGS="--walk-up"
	mcp_client url save:walked-value-1 '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "fnox stored it with provider 'age'"
	assert [ ! -f fnox.toml ]
	run grep -c API_TOKEN ../../fnox.toml
	assert_output 1
}

@test "request_secret without --walk-up stores the value in the current directory" {
	mkdir -p sub/dir
	cd sub/dir
	mcp_client url save:local-value-1 '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "fnox stored it with provider 'age'"
	assert [ -f fnox.toml ]
	run grep -c API_TOKEN ../../fnox.toml
	assert_output 0
}

@test "request_secret does not ask for a read-only secret" {
	echo 'API_TOKEN = { read_only = true }' >>fnox.toml
	mcp_client url none '[["request_secret", {"name": "API_TOKEN"}]]'
	assert_success
	assert_line --index 0 --partial "is read-only"
	assert_line --index 1 '{"page": null}'
}
