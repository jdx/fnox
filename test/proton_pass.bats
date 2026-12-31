#!/usr/bin/env bats
#
# Proton Pass Provider Tests
#
# Uses a stub `pass-cli` on PATH, so these run without the real CLI or an
# account and never contact Proton. They cover how fnox calls `pass-cli` and
# handles its output, not the behavior of the real CLI.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	mkdir -p "$TEST_TEMP_DIR/bin"
	# Items are files at $PASS_STUB_VAULTS/<vault>/<item>/<field>.
	cat >"$TEST_TEMP_DIR/bin/pass-cli" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$PASS_STUB_LOG"

fail() {
	echo "ERROR $*" >&2
	exit 1
}

[ "$PROTON_PASS_PERSONAL_ACCESS_TOKEN" = "stub-token" ] ||
	fail "pass-cli/src/main.rs:360: Command is not logout there is no session"
[ "$PROTON_PASS_AGENT_REASON" = "$PASS_STUB_REASON" ] || fail "unexpected agent reason"

lookup() {
	[ -d "$PASS_STUB_VAULTS/$1" ] || fail "Vault not found"
	[ -d "$PASS_STUB_VAULTS/$1/$2" ] || fail "Item not found"
	[ -f "$PASS_STUB_VAULTS/$1/$2/$3" ] || fail "Field does not exist"
	cat "$PASS_STUB_VAULTS/$1/$2/$3"
}

case "$*" in
info) echo "stub account" ;;
"item view pass://"*)
	IFS=/ read -r vault item field <<<"${3#pass://}"
	lookup "$vault" "$item" "$field"
	;;
"item view --vault-name "*)
	[ "$5 $7" = "--item-id --field" ] || fail "unexpected arguments: $*"
	lookup "$4" "$6" "$8"
	;;
*) fail "unexpected pass-cli call: $*" ;;
esac
STUB
	chmod +x "$TEST_TEMP_DIR/bin/pass-cli"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export PASS_STUB_LOG="$TEST_TEMP_DIR/pass-cli.log"
	export PASS_STUB_VAULTS="$TEST_TEMP_DIR/vaults"
	export PASS_STUB_REASON=""
	: >"$PASS_STUB_LOG"

	unset "${!PROTON_PASS_@}" "${!FNOX_PROTON_PASS_@}"
	export PROTON_PASS_PERSONAL_ACCESS_TOKEN="stub-token"

	mkdir -p "$PASS_STUB_VAULTS/Work/db" "$PASS_STUB_VAULTS/Work/item-id-1"
	echo "db-pass" >"$PASS_STUB_VAULTS/Work/db/password"
	echo "db-user" >"$PASS_STUB_VAULTS/Work/db/username"
	echo "id-pass" >"$PASS_STUB_VAULTS/Work/item-id-1/password"
}

teardown() {
	_common_teardown
}

# Write a config with a provider; extra provider lines come from $1.
write_config() {
	# Bash 3.2 (macOS) keeps the backslashes of \" in a heredoc's ${1-...}, so the
	# default is set out here.
	local default='vault = "Work"'
	local extra="${1-$default}"
	cat >"$FNOX_CONFIG_FILE" <<TOML
root = true

[providers.protonpass]
type = "proton-pass"
$extra
TOML
}

# Add secret $1 with the reference $2.
add_secret() {
	cat >>"$FNOX_CONFIG_FILE" <<TOML

[secrets.$1]
provider = "protonpass"
value = "$2"
TOML
}

@test "fnox get retrieves secret from Proton Pass with full pass:// reference" {
	write_config ""
	add_secret TEST_SECRET "pass://Work/db/username"

	run "$FNOX_BIN" get TEST_SECRET
	assert_success
	assert_output "db-user"

	run cat "$PASS_STUB_LOG"
	assert_output "item view pass://Work/db/username"
}

@test "fnox get retrieves secret with vault/item/field format" {
	write_config ""
	add_secret TEST_SECRET "Work/db/password"

	run "$FNOX_BIN" get TEST_SECRET
	assert_success
	assert_output "db-pass"
}

@test "fnox get retrieves secret with item/field format when vault is configured" {
	write_config
	add_secret TEST_SECRET "db/username"

	run "$FNOX_BIN" get TEST_SECRET
	assert_success
	assert_output "db-user"
}

@test "fnox get retrieves secret with item name only when vault is configured" {
	write_config
	add_secret TEST_SECRET "db"

	run "$FNOX_BIN" get TEST_SECRET
	assert_success
	assert_output "db-pass"
}

@test "fnox get retrieves secret by item ID" {
	write_config
	add_secret TEST_SECRET "id:item-id-1"

	run "$FNOX_BIN" get TEST_SECRET
	assert_success
	assert_output "id-pass"

	run cat "$PASS_STUB_LOG"
	assert_output "item view --vault-name Work --item-id item-id-1 --field password"
}

@test "fnox get fails without vault when using item-only reference" {
	write_config ""
	add_secret TEST_SECRET "db"

	run "$FNOX_BIN" get TEST_SECRET
	assert_failure
	assert_output --partial "Unknown vault"
}

@test "fnox get fails with invalid reference format (too many slashes)" {
	write_config
	add_secret TEST_SECRET "a/b/c/d/e"

	run "$FNOX_BIN" get TEST_SECRET
	assert_failure
	assert_output --partial "Invalid secret reference format"
}

@test "fnox get fails with nonexistent item" {
	write_config
	add_secret TEST_SECRET "nonexistent"

	run "$FNOX_BIN" get TEST_SECRET
	assert_failure
	assert_output --partial "pass://Work/nonexistent/password"
	assert_output --partial "Check that the vault and item exist"
}

@test "fnox get suggests another field when the item lacks the requested one" {
	write_config
	add_secret TEST_SECRET "db/totp"

	run "$FNOX_BIN" get TEST_SECRET
	assert_failure
	assert_output --partial "This item may not have the requested field"
}

@test "fnox list shows Proton Pass secrets without calling pass-cli" {
	write_config
	add_secret PP_SECRET_1 "db"
	add_secret PP_SECRET_2 "db/username"

	run "$FNOX_BIN" list
	assert_success
	assert_output --partial "PP_SECRET_1"
	assert_output --partial "PP_SECRET_2"

	run cat "$PASS_STUB_LOG"
	assert_output ""
}

@test "Proton Pass provider reports a missing session as an auth failure" {
	write_config
	add_secret TEST_SECRET "db"
	unset PROTON_PASS_PERSONAL_ACCESS_TOKEN

	run "$FNOX_BIN" get TEST_SECRET
	assert_failure
	assert_output --partial "auth_failed"
	assert_output --partial "pass-cli login"
}

@test "Proton Pass provider passes FNOX_ variables and agent_reason to pass-cli" {
	write_config 'vault = "Work"
agent_reason = "deploy"'
	add_secret TEST_SECRET "db"
	export PROTON_PASS_PERSONAL_ACCESS_TOKEN="other-token"
	export FNOX_PROTON_PASS_PERSONAL_ACCESS_TOKEN="stub-token"
	export PASS_STUB_REASON="deploy"

	run "$FNOX_BIN" get TEST_SECRET
	assert_success
	assert_output "db-pass"
}

@test "fnox exec loads Proton Pass secrets into environment" {
	write_config
	add_secret DB_USER "db/username"
	add_secret DB_PASSWORD "db"

	run "$FNOX_BIN" exec --no-redact -- sh -c 'echo "$DB_USER $DB_PASSWORD"'
	assert_success
	assert_output "db-user db-pass"
}

@test "fnox provider test checks the Proton Pass session" {
	write_config

	run "$FNOX_BIN" provider test protonpass
	assert_success
	refute_output --partial "stub account"

	run cat "$PASS_STUB_LOG"
	assert_output "info"
}
