#!/usr/bin/env bats
#
# Azure Token Lease Backend Tests
#
# A stub `az` issues the token, so these run without the Azure CLI or an
# account and never contact Azure. They cover how fnox calls `az` and handles
# its output, not the real CLI or service.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	# With any of these set, the backend would sign in without `az`.
	unset AZURE_TENANT_ID AZURE_CLIENT_ID AZURE_CLIENT_SECRET AZURE_FEDERATED_TOKEN_FILE

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/az" <<'STUB'
#!/bin/sh
echo "$*" >>"$AZ_STUB_LOG"
case "$*" in
*https://management.azure.com*)
	echo '{"accessToken":"stub-azure-token","expires_on":4102444800,"tokenType":"Bearer"}'
	;;
*)
	echo "ERROR: AADSTS500011: The resource principal was not found in the tenant." >&2
	exit 1
	;;
esac
STUB
	# The backend tries the Azure Developer CLI when `az` fails.
	printf '#!/bin/sh\necho "ERROR: not logged in" >&2\nexit 1\n' >"$TEST_TEMP_DIR/bin/azd"
	chmod +x "$TEST_TEMP_DIR/bin/az" "$TEST_TEMP_DIR/bin/azd"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export AZ_STUB_LOG="$TEST_TEMP_DIR/az.log"
	: >"$AZ_STUB_LOG"
}

teardown() {
	_common_teardown
}

# Write a config with an azure-token lease; extra lines come from $1.
create_azure_token_config() {
	cat >"$FNOX_CONFIG_FILE" <<TOML
root = true

[leases.test_azure]
type = "azure-token"
scope = "https://management.azure.com/.default"
${1:-}
TOML
}

@test "azure-token lease: create outputs credentials in json format" {
	create_azure_token_config

	run "$FNOX_BIN" lease create test_azure --format json
	assert_success
	assert_output --partial '"AZURE_ACCESS_TOKEN": "stub-azure-token"'
	assert_output --partial "lease_id"

	run cat "$AZ_STUB_LOG"
	assert_output --partial "account get-access-token"
	assert_output --partial "https://management.azure.com/.default"
}

@test "azure-token lease: create outputs credentials in env format" {
	create_azure_token_config

	run "$FNOX_BIN" lease create test_azure --format env
	assert_success
	assert_output --regexp "export AZURE_ACCESS_TOKEN=['\"]?stub-azure-token"
}

@test "azure-token lease: exec injects credentials into subprocess" {
	create_azure_token_config

	run "$FNOX_BIN" exec --no-redact -- sh -c 'echo "token=$AZURE_ACCESS_TOKEN"'
	assert_success
	assert_output --partial "token=stub-azure-token"
}

@test "azure-token lease: custom env_var name" {
	create_azure_token_config 'env_var = "MY_AZURE_TOKEN"'

	run "$FNOX_BIN" lease create test_azure --format json
	assert_success
	assert_output --partial '"MY_AZURE_TOKEN": "stub-azure-token"'
	refute_output --partial "AZURE_ACCESS_TOKEN"
}

@test "azure-token lease: list shows created lease" {
	create_azure_token_config

	run "$FNOX_BIN" lease create test_azure --format json
	assert_success

	run "$FNOX_BIN" lease list --active
	assert_success
	assert_output --partial "test_azure"
	assert_output --partial "active"
}

@test "azure-token lease: revoke is a no-op (succeeds silently)" {
	create_azure_token_config

	run "$FNOX_BIN" lease create test_azure --format json
	assert_success

	local lease_id
	lease_id=$(echo "$output" | grep -o '"lease_id"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*"lease_id"[[:space:]]*:[[:space:]]*"//;s/"$//')

	run "$FNOX_BIN" lease revoke "$lease_id"
	assert_success
	assert_output --partial "revoked"
}

@test "azure-token lease: bad scope reports the az error" {
	cat >"$FNOX_CONFIG_FILE" <<TOML
root = true

[leases.test_bad_scope]
type = "azure-token"
scope = "https://nonexistent.example.com/.default"
TOML

	run "$FNOX_BIN" lease create test_bad_scope --format json
	assert_failure
	assert_output --partial "AADSTS500011"
	assert_output --partial "check the scope"
}
