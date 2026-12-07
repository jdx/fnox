#!/usr/bin/env bats
#
# GitHub App Lease Backend Tests
#
# These tests verify the GitHub App installation token lease backend.
# They use a mock HTTP server to avoid requiring real GitHub credentials.

bats_require_minimum_version 1.5.0

export BATS_NO_PARALLELIZE_WITHIN_FILE=true

setup() {
	load 'test_helper/common_setup'
	_common_setup
}

teardown() {
	# Kill mock server if running
	if [[ -n ${MOCK_PID:-} ]]; then
		kill "$MOCK_PID" 2>/dev/null || true
		wait "$MOCK_PID" 2>/dev/null || true
		unset MOCK_PID
	fi
	_common_teardown
}

# Helper: generate a test RSA private key
generate_test_key() {
	openssl genrsa 2048 2>/dev/null >"$TEST_TEMP_DIR/test-app.pem"
}

# Helper: start a mock GitHub API server that returns a valid token response.
# Binds to an OS-assigned free port and exports MOCK_PORT.
start_mock_github_api() {
	local token="${1:-ghs_mock_installation_token_abc123}"
	local expires_at="${2:-2099-01-01T00:00:00Z}"

	cat >"$TEST_TEMP_DIR/mock_github.py" <<PYEOF
import http.server, json, os, sys, socket

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.dumps({
            "token": "$token",
            "expires_at": "$expires_at",
            "permissions": {"contents": "read", "metadata": "read"},
            "repository_selection": "selected",
            "repositories": [{"id": 1, "name": "my-repo", "full_name": "acme/my-repo"}]
        })
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())
    def do_DELETE(self):
        # DELETE /installation/token — revocation endpoint
        self.send_response(204)
        self.end_headers()
    def log_message(self, format, *args):
        pass

# Bind to port 0 to let the OS pick a free port
server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
port = server.server_address[1]
# Write the assigned port so the test can read it
with open("$TEST_TEMP_DIR/mock_port", "w") as f:
    f.write(str(port))
    f.flush()
    os.fsync(f.fileno())
server.serve_forever()
PYEOF

	local mock_log="$TEST_TEMP_DIR/mock_github.log"
	python3 -u "$TEST_TEMP_DIR/mock_github.py" >"$mock_log" 2>&1 &
	MOCK_PID=$!
	# Wait for the port file to appear
	for _ in $(seq 1 300); do
		if [[ -s "$TEST_TEMP_DIR/mock_port" ]]; then
			MOCK_PORT=$(cat "$TEST_TEMP_DIR/mock_port")
			export MOCK_PORT
			return 0
		fi
		local mock_state
		mock_state=$(ps -p "$MOCK_PID" -o stat= 2>/dev/null || true)
		if [[ -z "$mock_state" || $mock_state == *Z* ]]; then
			wait "$MOCK_PID" 2>/dev/null || true
			echo "mock GitHub API exited before writing port" >&2
			if [[ -s "$mock_log" ]]; then
				cat "$mock_log" >&2
			fi
			return 1
		fi
		sleep 0.1
	done
	echo "timed out waiting for mock GitHub API to write port" >&2
	if [[ -s "$mock_log" ]]; then
		cat "$mock_log" >&2
	fi
	kill "$MOCK_PID" 2>/dev/null || true
	wait "$MOCK_PID" 2>/dev/null || true
	unset MOCK_PID
	return 1
}

@test "github-app: creates installation token with private key file" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
api_base = "http://127.0.0.1:$MOCK_PORT"
EOF

	run fnox lease create github
	assert_success
	assert_output --partial "github"
}

@test "github-app: creates installation token via env var" {
	generate_test_key
	start_mock_github_api

	export FNOX_GITHUB_APP_PRIVATE_KEY
	FNOX_GITHUB_APP_PRIVATE_KEY="$(cat "$TEST_TEMP_DIR/test-app.pem")"

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
api_base = "http://127.0.0.1:$MOCK_PORT"
EOF

	run fnox lease create github
	assert_success
}

@test "github-app: token is available via fnox exec" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
api_base = "http://127.0.0.1:$MOCK_PORT"
EOF

	run fnox exec -- printenv GITHUB_TOKEN
	assert_success
	assert_line "ghs_mock_installation_token_abc123"
}

@test "github-app: custom env_var" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
env_var = "GH_TOKEN"
api_base = "http://127.0.0.1:$MOCK_PORT"
EOF

	run fnox exec -- printenv GH_TOKEN
	assert_success
	assert_line "ghs_mock_installation_token_abc123"
}

@test "github-app: lease is recorded in ledger after create" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
api_base = "http://127.0.0.1:$MOCK_PORT"
EOF

	run fnox lease create github
	assert_success

	# Verify the lease shows up as active
	run fnox lease list --active
	assert_success
	assert_output --partial "github"
}

@test "github-app: fails with missing private key" {
	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/nonexistent.pem"
EOF

	run fnox lease create github
	assert_failure
	assert_output --partial "private key"
}

@test "github-app: supports permissions config" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
api_base = "http://127.0.0.1:$MOCK_PORT"

[leases.github.permissions]
contents = "read"
pull_requests = "write"
EOF

	run fnox lease create github
	assert_success
}

@test "github-app: supports repositories config" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
api_base = "http://127.0.0.1:$MOCK_PORT"
repositories = ["my-repo"]
EOF

	run fnox lease create github
	assert_success
}

@test "github-app: lease list shows created lease" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
api_base = "http://127.0.0.1:$MOCK_PORT"
EOF

	run fnox lease create github
	assert_success

	run fnox lease list
	assert_success
	assert_output --partial "github"
}

@test "github-app: lease revoke calls DELETE /installation/token" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
api_base = "http://127.0.0.1:$MOCK_PORT"
EOF

	# Create the lease
	run fnox lease create github
	assert_success

	# Read the ledger file directly to get the full (non-truncated) lease ID
	local lease_id
	lease_id=$(grep 'lease_id' "$HOME"/.local/state/fnox/leases/*.toml | head -1 | sed 's/.*= *"//;s/".*//')

	# Revoke it (mock server returns 204 for DELETE)
	run fnox lease revoke "$lease_id"
	assert_success
	assert_output --partial "revoked"
}

@test "github-app: lease create and list report the granted permissions" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
api_base = "http://127.0.0.1:$MOCK_PORT"
repositories = ["my-repo"]

[leases.github.permissions]
contents = "read"
EOF

	run --separate-stderr fnox lease create github --format json
	assert_success
	run jq -c '.metadata' <<<"$output"
	assert_success
	assert_output '{"permissions":{"contents":"read","metadata":"read"},"repository_selection":"selected","repositories":["my-repo"]}'

	run --separate-stderr fnox lease list --json
	assert_success
	run jq -c '.[0].metadata.permissions' <<<"$output"
	assert_success
	assert_output '{"contents":"read","metadata":"read"}'

	# The metadata never becomes part of the credential environment
	run --separate-stderr fnox lease create github --format env
	assert_success
	assert_output --regexp '^export GITHUB_TOKEN=[^[:space:]]+$'
}

@test "github-app: a token variable named metadata keeps the token in create JSON" {
	generate_test_key
	start_mock_github_api

	cat >"$FNOX_CONFIG_FILE" <<EOF
[leases.github]
type = "github-app"
app_id = "12345"
installation_id = "67890"
private_key_file = "$TEST_TEMP_DIR/test-app.pem"
env_var = "metadata"
api_base = "http://127.0.0.1:$MOCK_PORT"
EOF

	run --separate-stderr fnox lease create github --format json
	assert_success
	run jq -r '.metadata' <<<"$output"
	assert_success
	assert_output "ghs_mock_installation_token_abc123"

	run --separate-stderr fnox lease list --json
	assert_success
	run jq -c '.[0].metadata.permissions' <<<"$output"
	assert_success
	assert_output '{"contents":"read","metadata":"read"}'
}
