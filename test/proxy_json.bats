#!/usr/bin/env bats

load 'test_helper/common_setup'

setup() {
	_common_setup
	export NO_COLOR=1
	if ! command -v curl >/dev/null 2>&1; then
		skip "curl not installed"
	fi
	cat >mint.sh <<SCRIPT
#!/bin/sh
echo minted >>"$TEST_TEMP_DIR/minted.log"
printf '{"credentials":{"FORGE_TOKEN":"minted-token-value"},"lease_id":"1","expires_at":"2099-01-01T00:00:00Z"}'
SCRIPT
	chmod +x mint.sh
	# The rule targets loopback so no request leaves the machine: the proxy
	# injects the lease and tries the upstream, where nothing listens.
	cat >fnox.toml <<CONFIG
root = true

[leases.forge]
type = "command"
create_command = "$TEST_TEMP_DIR/mint.sh"

[proxy]
allow_private = ["127.0.0.1"]

[[proxy.rules]]
lease = "forge"
credential = "FORGE_TOKEN"
domain = "127.0.0.1"
methods = ["PATCH"]
paths = ["/env"]
json_pointer = "/DEPLOY/value"
json_require = { "/DEPLOY/is_secret" = true }
CONFIG
	# Sends the value of is_secret in $1, and prints the answer and status
	cat >patch.sh <<'SCRIPT'
#!/bin/sh
curl --noproxy "" -sS -w "%{http_code}\n" -X PATCH -H "content-type: application/json" \
	--data "{\"DEPLOY\":{\"value\":\"$FORGE_TOKEN\",\"is_secret\":$1},\"note\":\"private\"}" \
	"https://127.0.0.1/env"
SCRIPT
	chmod +x patch.sh
}

teardown() {
	_common_teardown
}

@test "proxy run refuses a JSON body without the required value before minting a lease" {
	run "$FNOX_BIN" proxy run -- ./patch.sh false
	assert_success
	assert_line "the JSON field for 'forge' can't be filled in: '/DEPLOY/is_secret' doesn't have the value that the rule requires"
	assert_line "403"
	assert_file_not_exists minted.log
}

@test "proxy run fills in a JSON field and logs neither the body nor the value" {
	export FNOX_AUDIT=on FNOX_AUDIT_PATH="$TEST_TEMP_DIR/audit.log"
	RUST_LOG=trace run "$FNOX_BIN" proxy run -- ./patch.sh true
	assert_success
	# The proxy accepted it, and found no server at the destination
	assert_line "502"
	refute_output --partial "minted-token-value"
	assert_file_exists minted.log
	run cat "$FNOX_AUDIT_PATH"
	assert_output --partial "lease:forge"
	refute_output --partial "minted-token-value"
	refute_output --partial "private"
}

@test "proxy rules show a JSON field and its required values" {
	run "$FNOX_BIN" proxy rules
	assert_success
	assert_output --partial "paths=/env json_pointer=/DEPLOY/value json_require=/DEPLOY/is_secret:true env=FORGE_TOKEN"
}

@test "proxy rules reject a JSON field without paths" {
	sed -i.bak '/^paths/d' fnox.toml
	run "$FNOX_BIN" proxy rules
	assert_failure
	assert_output --partial "sets json_pointer, which needs methods and paths"
}
