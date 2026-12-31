#!/usr/bin/env bats
#
# Bitwarden Secrets Manager Provider Tests
#
# Uses a stub `bws` that keeps a project in a JSON file, so these run without
# the real CLI or an account and never contact Bitwarden. They cover how fnox
# calls `bws` and handles its output, not the behavior of the real CLI.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/bws" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$BWS_STUB_LOG"

fail() {
	echo "Error: $*" >&2
	exit 1
}

save() {
	local json
	json=$(jq "$@" "$BWS_STUB_PROJECT") || fail "could not update the project"
	printf '%s\n' "$json" >"$BWS_STUB_PROJECT"
}

if [ "$1" = "--profile" ]; then
	[ "$2" = "$BWS_STUB_PROFILE" ] || fail "unknown profile: $2"
	shift 2
fi
[ "$BWS_ACCESS_TOKEN" = "stub-token" ] || fail "Access token is not in a valid format"

# Check the argument count, as the real CLI does.
case "$1 $2 $#" in
"secret list 5")
	[ "$4 $5" = "--output json" ] || fail "unexpected arguments: $*"
	[ "$3" = "$BWS_STUB_PROJECT_ID" ] || fail "Resource not found."
	cat "$BWS_STUB_PROJECT"
	;;
"secret create 5")
	[ "$5" = "$BWS_STUB_PROJECT_ID" ] || fail "Resource not found."
	save --arg key "$3" --arg value "$4" \
		'. + [{id: "id-\(length + 1)", key: $key, value: $value, note: ""}]'
	;;
"secret edit 5")
	case "$4" in
	--value | --note) field="${4#--}" ;;
	*) fail "unexpected flag: $4" ;;
	esac
	jq -e --arg id "$3" 'any(.id == $id)' "$BWS_STUB_PROJECT" >/dev/null || fail "Resource not found."
	save --arg id "$3" --arg field "$field" --arg value "$5" \
		'map(if .id == $id then .[$field] = $value else . end)'
	;;
*) fail "unexpected bws call: $*" ;;
esac
STUB
	chmod +x "$TEST_TEMP_DIR/bin/bws"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export BWS_STUB_LOG="$TEST_TEMP_DIR/bws.log"
	export BWS_STUB_PROJECT="$TEST_TEMP_DIR/project.json"
	export BWS_STUB_PROJECT_ID="stub-project"
	export BWS_STUB_PROFILE="work"
	: >"$BWS_STUB_LOG"
	cat >"$BWS_STUB_PROJECT" <<'JSON'
[
  {"id": "id-1", "key": "database-password", "value": "db-value", "note": "db-note"},
  {"id": "id-2", "key": "api-key", "value": "api-value", "note": ""}
]
JSON

	unset FNOX_BWS_ACCESS_TOKEN BWS_PROJECT_ID
	export BWS_ACCESS_TOKEN="stub-token"
}

teardown() {
	_common_teardown
}

# Write a config with a provider; extra provider lines come from $1.
write_config() {
	# Bash 3.2 (macOS) keeps the backslashes of \" in a heredoc's ${1-...}, so the
	# default is set out here.
	local default='project_id = "stub-project"'
	local extra="${1-$default}"
	cat >"$FNOX_CONFIG_FILE" <<TOML
root = true

[providers.bws]
type = "bitwarden-sm"
$extra
TOML
}

# Add secret $1 with the reference $2.
add_secret() {
	cat >>"$FNOX_CONFIG_FILE" <<TOML

[secrets.$1]
provider = "bws"
value = "$2"
TOML
}

# Print field $2 of the project's secret named $1.
stored() {
	jq -r --arg key "$1" --arg field "$2" '.[] | select(.key == $key) | .[$field]' "$BWS_STUB_PROJECT"
}

@test "fnox get retrieves secret from Bitwarden Secrets Manager" {
	write_config
	add_secret DB_PASSWORD "database-password"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_success
	assert_output "db-value"

	run cat "$BWS_STUB_LOG"
	assert_output "secret list stub-project --output json"
}

@test "fnox get retrieves note field from BSM secret" {
	write_config
	add_secret DB_NOTE "database-password/note"

	run "$FNOX_BIN" get DB_NOTE
	assert_success
	assert_output "db-note"
}

@test "fnox get fails with nonexistent secret name" {
	write_config
	add_secret MISSING "this-secret-does-not-exist"

	run "$FNOX_BIN" get MISSING
	assert_failure
	assert_output --partial "this-secret-does-not-exist"
	assert_output --partial "Check that the secret name exists in the project"
}

@test "fnox get handles unknown field name" {
	write_config
	add_secret INVALID_FIELD "database-password/badfield"

	run "$FNOX_BIN" get INVALID_FIELD
	assert_failure
	assert_output --partial "Unknown field"
}

@test "fnox get reports a project that bws cannot find" {
	write_config 'project_id = "other-project"'
	add_secret DB_PASSWORD "database-password"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_failure
	assert_output --partial "Resource not found."
}

@test "fnox list shows BSM secrets without calling bws" {
	write_config
	add_secret BSM_SECRET_1 "database-password"
	add_secret BSM_SECRET_2 "api-key/note"

	run "$FNOX_BIN" list
	assert_success
	assert_output --partial "BSM_SECRET_1"
	assert_output --partial "BSM_SECRET_2"

	run cat "$BWS_STUB_LOG"
	assert_output ""
}

@test "BSM provider prefers FNOX_BWS_ACCESS_TOKEN" {
	write_config
	add_secret DB_PASSWORD "database-password"
	export BWS_ACCESS_TOKEN="other-token"
	export FNOX_BWS_ACCESS_TOKEN="stub-token"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_success
	assert_output "db-value"
}

@test "BSM provider reports a missing token without calling bws" {
	write_config
	add_secret DB_PASSWORD "database-password"
	unset BWS_ACCESS_TOKEN

	run "$FNOX_BIN" get DB_PASSWORD
	assert_failure
	assert_output --partial "Access token not found"

	run cat "$BWS_STUB_LOG"
	assert_output ""
}

@test "BSM provider reports a token that bws rejects" {
	write_config
	add_secret DB_PASSWORD "database-password"
	export BWS_ACCESS_TOKEN="other-token"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_failure
	assert_output --partial "Check your BWS_ACCESS_TOKEN is valid"
}

@test "BSM provider takes the project ID from the environment" {
	write_config ""
	add_secret DB_PASSWORD "database-password"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_failure
	assert_output --partial "Project ID not configured"

	export BWS_PROJECT_ID="stub-project"
	run "$FNOX_BIN" get DB_PASSWORD
	assert_success
	assert_output "db-value"
}

@test "BSM provider passes the profile to bws" {
	write_config 'project_id = "stub-project"
profile = "work"'
	add_secret DB_PASSWORD "database-password"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_success
	assert_output "db-value"

	run cat "$BWS_STUB_LOG"
	assert_output "--profile work secret list stub-project --output json"
}

@test "fnox set creates a new secret in BSM" {
	write_config

	run "$FNOX_BIN" set NEW_SECRET "my-new-secret-value" --provider bws --key-name new-secret
	assert_success
	assert_equal "$(stored new-secret value)" "my-new-secret-value"

	run "$FNOX_BIN" get NEW_SECRET
	assert_success
	assert_output "my-new-secret-value"
}

@test "fnox set updates an existing secret in BSM" {
	write_config
	add_secret DB_PASSWORD "database-password"

	run "$FNOX_BIN" set DB_PASSWORD "updated-value"
	assert_success

	run "$FNOX_BIN" get DB_PASSWORD
	assert_success
	assert_output "updated-value"

	# The same secret was edited, not a second one created
	assert_equal "$(jq length "$BWS_STUB_PROJECT")" 2
	assert_equal "$(stored database-password note)" "db-note"
}

@test "fnox set writes the value a name/value reference names" {
	write_config
	add_secret DB_PASSWORD "database-password/value"

	run "$FNOX_BIN" set DB_PASSWORD "updated-value"
	assert_success

	# The read goes through the same reference, so it must see the write
	run "$FNOX_BIN" get DB_PASSWORD
	assert_success
	assert_output "updated-value"

	# The config still names the same secret and field
	run grep -F 'value = "database-password/value"' "$FNOX_CONFIG_FILE"
	assert_success

	# No secret literally keyed "<name>/value" was created
	assert_equal "$(jq length "$BWS_STUB_PROJECT")" 2
}

@test "fnox set writes the note a name/note reference names" {
	write_config
	add_secret DB_NOTE "database-password/note"

	run "$FNOX_BIN" set DB_NOTE "updated-note"
	assert_success

	run "$FNOX_BIN" get DB_NOTE
	assert_success
	assert_output "updated-note"

	# Only the note changed
	assert_equal "$(stored database-password value)" "db-value"
}

@test "fnox set refuses to write a name/key reference" {
	write_config
	add_secret DB_KEY "database-password/key"

	run "$FNOX_BIN" set DB_KEY "renamed"
	assert_failure
	assert_output --partial "Cannot write the 'key' field"

	# The secret keeps its name
	run "$FNOX_BIN" get DB_KEY
	assert_success
	assert_output "database-password"
}

@test "fnox exec loads BSM secrets with one bws call" {
	write_config
	add_secret DB_PASSWORD "database-password"
	add_secret API_KEY "api-key"

	run "$FNOX_BIN" exec --no-redact -- sh -c 'echo "$DB_PASSWORD $API_KEY"'
	assert_success
	assert_output "db-value api-value"

	run cat "$BWS_STUB_LOG"
	assert_output "secret list stub-project --output json"
}
