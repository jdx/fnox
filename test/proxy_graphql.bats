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
	# The rules target loopback so no request leaves the machine: the proxy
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

[[proxy.rules]]
lease = "forge"
credential = "FORGE_TOKEN"
domain = "127.0.0.1"
methods = ["POST"]
paths = ["/graphql"]
graphql = { queries = ["repository", "viewer"], mutations = ["createPullRequest"] }
CONFIG
	# Sends the document $1 to the path $2, and prints the answer and status
	cat >post.sh <<'SCRIPT'
#!/bin/sh
curl --noproxy "" -sS -w "%{http_code}\n" -H "authorization: Bearer $FORGE_TOKEN" \
	-H "content-type: application/json" --data "{\"query\":\"$1\",\"variables\":{\"a\":\"private\"}}" \
	"https://127.0.0.1${2:-/graphql}"
SCRIPT
	chmod +x post.sh
}

teardown() {
	_common_teardown
}

@test "proxy run refuses a GraphQL operation that no rule allows, before using a credential" {
	run "$FNOX_BIN" proxy run -- sh -c '
		./post.sh "mutation { createPullRequest: mergePullRequest(input: {}) { id } }"
		./post.sh "mutation { mergePullRequest }" /GRAPHQL
		curl --noproxy "" -sS -w "%{http_code}\n" -H "authorization: Bearer $FORGE_TOKEN" \
			"https://127.0.0.1/graphql?query=%7Bviewer%7D"
	'
	assert_success
	assert_equal "$(grep -c "^GraphQL mutation 'mergePullRequest' is not allowed$" <<<"$output")" 2
	assert_line "GraphQL request can't be checked: it is not a POST request"
	assert_equal "$(grep -c "^403$" <<<"$output")" 3
	assert_file_not_exists minted.log
}

@test "proxy run sends an allowed GraphQL operation and logs only its name" {
	export FNOX_AUDIT=on FNOX_AUDIT_PATH="$TEST_TEMP_DIR/audit.log"
	run "$FNOX_BIN" proxy run -- sh -c '
		./post.sh "query { viewer { login } } mutation { createPullRequest(input: {}) { id } }"
		./post.sh "mutation { deleteRef }"
	'
	assert_success
	# The proxy accepted it, and found no server at the destination
	assert_line "502"
	assert_line "403"
	assert_file_exists minted.log
	run "$FNOX_BIN" audit
	assert_output --partial "graphql=(mutation createPullRequest, query viewer)"
	assert_output --partial "refused: GraphQL mutation 'deleteRef' is not allowed"
	refute_output --partial "login"
	refute_output --partial "private"
}

@test "proxy rules show the GraphQL operations a rule allows" {
	run "$FNOX_BIN" proxy rules
	assert_success
	assert_output --partial "paths=/graphql graphql_queries=repository,viewer graphql_mutations=createPullRequest header=authorization"
}

@test "proxy rules reject a GraphQL limit without an endpoint" {
	sed -i.bak '/^paths/d' fnox.toml
	run "$FNOX_BIN" proxy rules
	assert_failure
	assert_output --partial "sets graphql, which needs the endpoint in paths"
}
