#!/usr/bin/env bats
#
# 1Password vault items
#
# Uses a stub `op` on PATH, so these run without the 1Password CLI or an account
# and never contact 1Password. They cover how fnox calls `op` and handles its
# output, not the behavior of the real CLI.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	mkdir -p "$TEST_TEMP_DIR/bin"
	# Items are files at $OP_STUB_VAULTS/<vault>/<item>/<field>.
	cat >"$TEST_TEMP_DIR/bin/op" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$OP_STUB_LOG"

fail() {
	echo "[ERROR] 2026/10/08 00:00:00 $*" >&2
	exit 1
}

account=""
args=()
while [ $# -gt 0 ]; do
	if [ "$1" = "--account" ]; then
		account="$2"
		shift 2
	else
		args+=("$1")
		shift
	fi
done

[ "$account" = "$OP_STUB_ACCOUNT" ] || fail "unexpected account: $account"
[ "$OP_SERVICE_ACCOUNT_TOKEN" = "$OP_STUB_TOKEN" ] || fail "You are not currently signed in."

lookup() {
	local path="${1#op://}"
	[ -d "$OP_STUB_VAULTS/${path%%/*}" ] || fail "could not read secret '$1': vault not found"
	[ -f "$OP_STUB_VAULTS/$path" ] || fail "could not read secret '$1': item or field not found"
	cat "$OP_STUB_VAULTS/$path"
}

case "${args[0]}" in
read)
	[ "${#args[@]} ${args[1]}" = "3 --no-newline" ] || fail "unexpected flags: ${args[*]}"
	lookup "${args[2]}"
	;;
inject)
	while IFS= read -r line; do
		case "$line" in
		op://*) lookup "$line" && echo ;;
		*) printf '%s\n' "$line" ;;
		esac
	done
	;;
*) fail "unexpected op call: ${args[*]}" ;;
esac
STUB
	chmod +x "$TEST_TEMP_DIR/bin/op"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export OP_STUB_LOG="$TEST_TEMP_DIR/op.log"
	export OP_STUB_VAULTS="$TEST_TEMP_DIR/vaults"
	export OP_STUB_ACCOUNT=""
	export OP_STUB_TOKEN="stub-token"
	: >"$OP_STUB_LOG"

	unset FNOX_OP_SERVICE_ACCOUNT_TOKEN
	export OP_SERVICE_ACCOUNT_TOKEN="stub-token"

	mkdir -p "$OP_STUB_VAULTS/fnox/db" "$OP_STUB_VAULTS/other/api"
	printf 'testuser' >"$OP_STUB_VAULTS/fnox/db/username"
	printf 'testpass' >"$OP_STUB_VAULTS/fnox/db/password"
	printf 'other-key' >"$OP_STUB_VAULTS/other/api/credential"
}

teardown() {
	_common_teardown
}

# Write a config with a 1Password provider; extra provider lines come from $1.
write_config() {
	cat >"$FNOX_CONFIG_FILE" <<TOML
[providers.onepass]
type = "1password"
vault = "fnox"
$1

[secrets]
PASSWORD = { provider = "onepass", value = "db", description = "Database password" }
USERNAME = { provider = "onepass", value = "db/username" }
FULL_REF = { provider = "onepass", value = "op://other/api/credential" }
MISSING = { provider = "onepass", value = "nope" }
TOO_MANY_SLASHES = { provider = "onepass", value = "invalid/format/with/slashes" }
TOML
}

@test "get reads the password field of an item by default" {
	write_config
	run "$FNOX_BIN" get PASSWORD
	assert_success
	assert_output "testpass"

	run cat "$OP_STUB_LOG"
	assert_output "read --no-newline op://fnox/db/password"
}

@test "get reads a specific field of an item" {
	write_config
	run "$FNOX_BIN" get USERNAME
	assert_success
	assert_output "testuser"
}

@test "get uses a full op:// reference instead of the configured vault" {
	write_config
	run "$FNOX_BIN" get FULL_REF
	assert_success
	assert_output "other-key"
}

@test "get fails for an item that does not exist" {
	write_config
	run "$FNOX_BIN" get MISSING
	assert_failure
	assert_output --partial "cli_failed"
	assert_output --partial "item or field not found"
}

@test "get fails for a vault that does not exist" {
	cat >"$FNOX_CONFIG_FILE" <<'TOML'
[providers.onepass]
type = "1password"
vault = "nope"

[secrets]
X = { provider = "onepass", value = "db" }
TOML
	run "$FNOX_BIN" get X
	assert_failure
	assert_output --partial "vault not found"
}

@test "get rejects an invalid reference without calling op" {
	write_config
	run "$FNOX_BIN" get TOO_MANY_SLASHES
	assert_failure
	assert_output --partial "Invalid secret reference format"

	run cat "$OP_STUB_LOG"
	assert_output ""
}

@test "get passes the configured account to op" {
	export OP_STUB_ACCOUNT="my.1password.com"
	write_config 'account = "my.1password.com"'
	run "$FNOX_BIN" get PASSWORD
	assert_success
	assert_output "testpass"
}

@test "get passes FNOX_OP_SERVICE_ACCOUNT_TOKEN to op ahead of OP_SERVICE_ACCOUNT_TOKEN" {
	write_config
	export OP_SERVICE_ACCOUNT_TOKEN="wrong-token"
	export FNOX_OP_SERVICE_ACCOUNT_TOKEN="stub-token"
	run "$FNOX_BIN" get PASSWORD
	assert_success
	assert_output "testpass"
}

@test "get passes the token from the provider config to op" {
	write_config 'token = "stub-token"'
	export OP_SERVICE_ACCOUNT_TOKEN="wrong-token"
	run "$FNOX_BIN" get PASSWORD
	assert_success
	assert_output "testpass"
}

@test "get reports an authentication failure when op is not signed in" {
	write_config
	unset OP_SERVICE_ACCOUNT_TOKEN
	run "$FNOX_BIN" get PASSWORD
	assert_failure
	assert_output --partial "auth_failed"
	assert_output --partial "not currently signed in"
}

@test "exec resolves several items with a single op inject" {
	cat >"$FNOX_CONFIG_FILE" <<'TOML'
[providers.onepass]
type = "1password"
vault = "fnox"

[secrets]
PASSWORD = { provider = "onepass", value = "db" }
USERNAME = { provider = "onepass", value = "db/username" }
FULL_REF = { provider = "onepass", value = "op://other/api/credential" }
TOML
	run "$FNOX_BIN" exec -- sh -c 'echo "$USERNAME|$PASSWORD|$FULL_REF"'
	assert_success
	assert_output --partial "testuser|testpass|other-key"

	run cat "$OP_STUB_LOG"
	assert_output "inject"
}

@test "exec still resolves the other items when one is missing" {
	write_config
	run "$FNOX_BIN" exec --if-missing ignore -- sh -c 'echo "$USERNAME|$PASSWORD|$MISSING"'
	assert_success
	assert_output --partial "testuser|testpass|"

	# The failed batch falls back to reading each item on its own.
	run grep -c '^inject' "$OP_STUB_LOG"
	assert_output "1"
	run grep -c '^read' "$OP_STUB_LOG"
	assert_output "4"
}

@test "list shows 1Password secrets without calling op" {
	write_config
	run "$FNOX_BIN" list
	assert_success
	assert_output --partial "PASSWORD"
	assert_output --partial "USERNAME"
	assert_output --partial "Database password"

	run cat "$OP_STUB_LOG"
	assert_output ""
}
