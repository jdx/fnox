#!/usr/bin/env bats
#
# Duration warnings for the azure-token lease. A stand-in `az` issues the
# token, so these run without Azure credentials.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	unset AZURE_TENANT_ID AZURE_CLIENT_ID AZURE_CLIENT_SECRET AZURE_FEDERATED_TOKEN_FILE

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/az" <<'AZ'
#!/bin/sh
echo '{"accessToken":"stand-in-token","expires_on":4102444800,"tokenType":"Bearer"}'
AZ
	chmod +x "$TEST_TEMP_DIR/bin/az"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
}

teardown() {
	_common_teardown
}

create_config() {
	cat >"$FNOX_CONFIG_FILE" <<EOF
root = true

[leases.test_azure]
type = "azure-token"
scope = "https://management.azure.com/.default"
$1
EOF
}

@test "azure-token lease: no duration warning when none is set" {
	create_config ""

	run "$FNOX_BIN" lease create test_azure
	assert_success
	assert_output --partial "AZURE_ACCESS_TOKEN"
	refute_output --partial "will be ignored"
}

@test "azure-token lease: warns when the configured duration is shorter than 1h" {
	create_config 'duration = "15m"'

	run "$FNOX_BIN" lease create test_azure
	assert_success
	assert_output --partial "requested duration 15m will be ignored"
}

@test "azure-token lease: warns when --duration is shorter than 1h" {
	create_config ""

	run "$FNOX_BIN" lease create test_azure --duration 30m
	assert_success
	assert_output --partial "requested duration 30m will be ignored"
}
