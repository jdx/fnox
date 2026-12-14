#!/usr/bin/env bats
#
# A Vault token kept in a fnox secret and replaced by `credential_command`.
#
# These tests need no Vault server: a stand-in `vault` CLI accepts one token,
# and `credential_command` prints that token and counts its runs.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	local keygen_output
	keygen_output=$(age-keygen -o key.txt 2>&1)
	AGE_PUBLIC_KEY=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	FNOX_AGE_KEY=$(grep "^AGE-SECRET-KEY" key.txt)
	export FNOX_AGE_KEY
	unset VAULT_TOKEN FNOX_VAULT_TOKEN VAULT_ADDR FNOX_VAULT_ADDR VAULT_NAMESPACE FNOX_VAULT_NAMESPACE

	export VALID_TOKEN_FILE="$TEST_TEMP_DIR/valid-token"
	export LOGIN_LOG="$TEST_TEMP_DIR/logins"
	export VAULT_LOG="$TEST_TEMP_DIR/vault-calls"
	echo "token-1" >"$VALID_TOKEN_FILE"
	: >"$LOGIN_LOG"
	: >"$VAULT_LOG"

	# Accepts only the token in $VALID_TOKEN_FILE, whose policy does not
	# cover `secret/forbidden`
	mkdir -p bin
	cat >bin/vault <<'EOF'
#!/bin/sh
echo "$*" >>"$VAULT_LOG"
denied() {
	echo "Error making API request. Code: 403. Errors: * permission denied" >&2
	exit 2
}
[ "$VAULT_TOKEN" = "$(cat "$VALID_TOKEN_FILE")" ] || denied
case "$1 $2" in
"token lookup") echo "id $VAULT_TOKEN" ;;
"kv get")
	[ "$4" = "secret/forbidden" ] && denied
	echo "value-of-$4"
	;;
esac
EOF
	chmod +x bin/vault
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
}

teardown() {
	_common_teardown
}

# Write fnox.toml with a Vault provider whose token is the secret VAULT_TOKEN.
# $1 is the `[secrets]` entry for VAULT_TOKEN, or empty to leave it out.
create_config() {
	cat >fnox.toml <<EOF
root = true

[providers.age]
type = "age"
recipients = ["$AGE_PUBLIC_KEY"]

[providers.keepass]
type = "keepass"
database = "$TEST_TEMP_DIR/tokens.kdbx"

[providers.vault]
type = "vault"
address = "http://vault.invalid:8200"
token = { secret = "VAULT_TOKEN" }
credential_command = "echo login >>\"\$LOGIN_LOG\"; cat \"\$VALID_TOKEN_FILE\""

[secrets]
DATABASE_URL = { provider = "vault", value = "database" }
API_KEY = { provider = "vault", value = "api-key" }
FORBIDDEN = { provider = "vault", value = "forbidden" }
$1
EOF
}

logins() {
	wc -l <"$LOGIN_LOG" | tr -d ' '
}

# Write the config with VAULT_TOKEN in a KeePass database that exists but has
# no entry for it yet. The entry is named $1, "vault-token" if not given.
create_keepass_config() {
	export KEEPASS_PASSWORD="fnox-test-password"
	create_config "VAULT_TOKEN = { provider = \"keepass\", value = \"${1:-vault-token}\" }"
	run "$FNOX_BIN" set UNRELATED "value" --provider keepass
	assert_success
}

@test "a token secret without a value is filled in by credential_command" {
	create_config 'VAULT_TOKEN = { provider = "age" } # filled in by fnox'

	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_line "value-of-secret/database"
	assert_output --partial "has no Vault token in secret 'VAULT_TOKEN'"
	assert_equal "$(logins)" 1

	# The token is stored encrypted, in the entry that declared the secret
	run grep -c "token-1" fnox.toml
	assert_output "0"
	run grep 'VAULT_TOKEN = { provider = "age", value = ".*" } # filled in by fnox' fnox.toml
	assert_success
	run "$FNOX_BIN" get VAULT_TOKEN
	assert_success
	assert_output "token-1"

	# and the next command uses it instead of logging in
	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_output "value-of-secret/database"
	assert_equal "$(logins)" 1
}

@test "a rejected token is replaced by credential_command and saved" {
	create_config
	run "$FNOX_BIN" set VAULT_TOKEN "expired-token" --provider age
	assert_success

	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_output "value-of-secret/database"
	assert_equal "$(logins)" 1

	run "$FNOX_BIN" get VAULT_TOKEN
	assert_success
	assert_output "token-1"

	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_equal "$(logins)" 1
}

@test "several secrets that meet a rejected token share one login" {
	create_config
	run "$FNOX_BIN" set VAULT_TOKEN "expired-token" --provider age
	assert_success

	run "$FNOX_BIN" exec -- sh -c 'echo "$DATABASE_URL $API_KEY"'
	assert_success
	assert_line "value-of-secret/database value-of-secret/api-key"
	assert_equal "$(logins)" 1
}

@test "a valid token that lacks permission does not log in again" {
	create_config
	run "$FNOX_BIN" set VAULT_TOKEN "token-1" --provider age
	assert_success
	local before
	before=$(cat fnox.toml)

	run "$FNOX_BIN" get FORBIDDEN
	assert_failure
	assert_output --partial "permission denied"
	assert_equal "$(logins)" 0
	assert_equal "$(cat fnox.toml)" "$before"
}

@test "the token is saved in the file that declares the secret" {
	create_config
	cat >fnox.local.toml <<EOF
[secrets]
VAULT_TOKEN = { provider = "age", env = false }
EOF
	local before
	before=$(cat fnox.toml)

	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_line "value-of-secret/database"
	assert_equal "$(cat fnox.toml)" "$before"
	run grep 'VAULT_TOKEN = { provider = "age", .*value = "' fnox.local.toml
	assert_success
	assert_output --partial "env = false"

	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_equal "$(logins)" 1
}

@test "a remote provider holds the token without a config change" {
	create_keepass_config
	local before
	before=$(cat fnox.toml)

	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_line "value-of-secret/database"
	assert_equal "$(logins)" 1
	assert_equal "$(cat fnox.toml)" "$before"

	run "$FNOX_BIN" get VAULT_TOKEN
	assert_success
	assert_output "token-1"

	# A new token replaces the stored one
	echo "token-2" >"$VALID_TOKEN_FILE"
	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_output "value-of-secret/database"
	assert_equal "$(logins)" 2
	run "$FNOX_BIN" get VAULT_TOKEN
	assert_output "token-2"
}

@test "a renewed token replaces a fnox sync copy of the old one" {
	create_keepass_config
	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	run "$FNOX_BIN" sync VAULT_TOKEN --provider age --force
	assert_success
	run grep -c "sync" fnox.toml
	assert_output "1"

	echo "token-2" >"$VALID_TOKEN_FILE"
	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_output "value-of-secret/database"

	run "$FNOX_BIN" get VAULT_TOKEN
	assert_success
	assert_output "token-2"
	run grep -c "sync" fnox.toml
	assert_output "0"
}

@test "a stored token that cannot be read is an error, not a login" {
	create_config
	run "$FNOX_BIN" set VAULT_TOKEN "token-1" --provider age
	assert_success
	local before
	before=$(cat fnox.toml)

	age-keygen -o other-key.txt 2>/dev/null
	FNOX_AGE_KEY=$(grep "^AGE-SECRET-KEY" other-key.txt) run "$FNOX_BIN" get DATABASE_URL
	assert_failure
	assert_output --partial "VAULT_TOKEN"
	assert_equal "$(logins)" 0
	assert_equal "$(cat fnox.toml)" "$before"
}

@test "a stored token that depends on a missing entry is an error, not a login" {
	# The second entry is named like the end of the reference it holds
	local entry
	for entry in "vault-token" "entry}"; do
		create_keepass_config "$entry"
		# The entry exists; what it refers to does not
		run "$FNOX_BIN" set VAULT_TOKEN '{REF:P@T:no-such-entry}' --provider keepass
		assert_success

		run "$FNOX_BIN" get DATABASE_URL
		assert_failure
		assert_output --partial "VAULT_TOKEN"
		assert_equal "$(logins)" 0
	done
}

@test "providers that share a login command each save the token" {
	create_config 'VAULT_TOKEN = { provider = "age", env = false }
OTHER_TOKEN = { provider = "age", env = false }
OTHER_URL = { provider = "other", value = "other" }'
	cat >>fnox.toml <<EOF

[providers.other]
type = "vault"
address = "http://vault.invalid:8200"
token = { secret = "OTHER_TOKEN" }
credential_command = "echo login >>\"\$LOGIN_LOG\"; cat \"\$VALID_TOKEN_FILE\""
EOF

	run "$FNOX_BIN" exec -- sh -c 'echo "$DATABASE_URL $OTHER_URL"'
	assert_success
	assert_line "value-of-secret/database value-of-secret/other"
	assert_equal "$(logins)" 1

	run "$FNOX_BIN" get VAULT_TOKEN
	assert_output "token-1"
	run "$FNOX_BIN" get OTHER_TOKEN
	assert_output "token-1"
}

@test "a token secret that is not declared still logs in, with a warning" {
	create_config

	run "$FNOX_BIN" get DATABASE_URL
	assert_success
	assert_line "value-of-secret/database"
	assert_output --partial "was not saved to secret 'VAULT_TOKEN'"
	assert_output --partial "not declared in the config"
	assert_equal "$(logins)" 1
}

@test "without credential_command a missing token secret is still an error" {
	create_config
	sed -i.bak '/^credential_command/d' fnox.toml

	run "$FNOX_BIN" get DATABASE_URL
	assert_failure
	assert_output --partial "VAULT_TOKEN"
	assert_equal "$(logins)" 0
}

@test "a token from the environment is not replaced" {
	create_config
	sed -i.bak 's/^token = .*$//' fnox.toml

	VAULT_TOKEN="expired-token" run "$FNOX_BIN" get DATABASE_URL
	assert_failure
	assert_output --partial "permission denied"
	assert_equal "$(logins)" 0
}
