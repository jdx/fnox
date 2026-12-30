#!/usr/bin/env bats
#
# GCP IAM lease checks that happen before fnox contacts Google. The requests
# and responses are covered by unit tests in
# crates/fnox-core/src/lease_backends/gcp_iam.rs, against a local server.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	unset GCP_SERVICE_ACCOUNT_KEY
	export GOOGLE_APPLICATION_CREDENTIALS="$TEST_TEMP_DIR/gcp-creds.json"

	cat >"$FNOX_CONFIG_FILE" <<TOML
root = true

[leases.test_gcp]
type = "gcp-iam"
service_account_email = "deploy@stub.iam.gserviceaccount.com"
TOML
}

teardown() {
	_common_teardown
}

@test "gcp-iam lease: duration exceeding 1h max fails" {
	run "$FNOX_BIN" lease create test_gcp --duration 2h --format json
	assert_failure
	assert_output --partial "exceeds maximum"
}

@test "gcp-iam lease: a missing credentials file is an auth failure" {
	run "$FNOX_BIN" lease create test_gcp --duration 30m --format json
	assert_failure
	assert_output --partial "auth_failed"
	assert_output --partial "Ensure GCP credentials are configured"
}
