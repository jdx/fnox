#!/usr/bin/env bats
#
# Passwordstate Provider Tests
#
# Uses a local mock server, so these run without a Passwordstate server or an
# API key. They cover the requests fnox sends and how it handles the responses,
# not the behavior of a real server.

setup() {
	load 'test_helper/common_setup'
	_common_setup
	load 'test_helper/mock_server'

	unset FNOX_PASSWORDSTATE_API_KEY PS_TEST_BASE_URL MOCK_PORT
	export PASSWORDSTATE_API_KEY="stub-key"
}

teardown() {
	stop_mock_server
	_common_teardown
}

# Serve one password list (ID 123). As on a real server, a title search also
# returns entries that only contain the title.
start_passwordstate() {
	# shellcheck disable=SC2016
	start_mock_server '
ENTRIES = [
    {"PasswordID": 8, "Title": "Database Server (old)", "UserName": "old-user", "Password": "old-pass"},
    {"PasswordID": 7, "Title": "Database Server", "UserName": "db-user", "Password": "db-pass", "URL": None},
]

def respond(method, path, body):
    if path == "/api/searchpasswords/123":
        return 200, ENTRIES
    if path == "/api/passwords/7":
        return 200, ENTRIES[1:]
    if path == "/api/passwords/123":
        return 200, ENTRIES
    if path == "/api/searchpasswords/401":
        return 401, [{"errors": [{"message": "Unauthorized"}]}]
    return 404, [{"errors": [{"message": "Not Found"}]}]
'
}

# Write a config with a provider for list $1; extra provider lines come from $2.
write_config() {
	cat >"$FNOX_CONFIG_FILE" <<TOML
root = true

[providers.ps]
type = "passwordstate"
base_url = "${PS_TEST_BASE_URL:-http://127.0.0.1:${MOCK_PORT:-9}/}"
password_list_id = "${1:-123}"
${2:-}
TOML
}

# Add secret $1 with the reference $2.
add_secret() {
	cat >>"$FNOX_CONFIG_FILE" <<TOML

[secrets.$1]
provider = "ps"
value = "$2"
TOML
}

@test "fnox list shows Passwordstate secrets without contacting the server" {
	start_passwordstate
	write_config
	add_secret DB_PASSWORD "Database Server"
	add_secret DB_USER "Database Server/username"

	run "$FNOX_BIN" list
	assert_success
	assert_output --partial "DB_PASSWORD"
	assert_output --partial "DB_USER"

	run mock_requests
	assert_output ""
}

@test "fnox get retrieves secret by title" {
	start_passwordstate
	write_config
	add_secret DB_PASSWORD "database server"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_success
	assert_output "db-pass"

	run mock_requests
	assert_output --partial '"path": "/api/searchpasswords/123?Title=database%20server"'
	assert_output --partial '"api_key": "stub-key"'
}

@test "fnox get retrieves specific field from password" {
	start_passwordstate
	write_config
	add_secret DB_USER "Database Server/username"

	run "$FNOX_BIN" get DB_USER
	assert_success
	assert_output "db-user"
}

@test "fnox get retrieves secret by password ID" {
	start_passwordstate
	write_config
	add_secret DB_PASSWORD "7"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_success
	assert_output "db-pass"

	run mock_requests
	assert_output --partial '"path": "/api/passwords/7"'
}

@test "fnox get fails when the field is empty" {
	start_passwordstate
	write_config
	add_secret DB_URL "Database Server/url"

	run "$FNOX_BIN" get DB_URL
	assert_failure
	assert_output --partial "Field 'url' not found or empty"
}

@test "fnox get fails when no title matches exactly" {
	start_passwordstate
	write_config
	add_secret DB_PASSWORD "Database"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_failure
	assert_output --partial "Database (in list 123)"
}

@test "fnox get reports a rejected API key as an auth failure" {
	start_passwordstate
	write_config 401
	add_secret DB_PASSWORD "Database Server"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_failure
	assert_output --partial "auth_failed"
	assert_output --partial "Check your API key"
}

@test "Passwordstate provider prefers the configured API key" {
	start_passwordstate
	write_config 123 'api_key = "config-key"'
	add_secret DB_PASSWORD "Database Server"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_success

	run mock_requests
	assert_output --partial '"api_key": "config-key"'
}

@test "Passwordstate provider prefers FNOX_PASSWORDSTATE_API_KEY" {
	start_passwordstate
	write_config
	add_secret DB_PASSWORD "Database Server"
	export FNOX_PASSWORDSTATE_API_KEY="fnox-key"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_success

	run mock_requests
	assert_output --partial '"api_key": "fnox-key"'
}

@test "fnox exec loads Passwordstate secrets into environment" {
	start_passwordstate
	write_config
	add_secret DB_USER "Database Server/username"
	add_secret DB_PASSWORD "7"

	run "$FNOX_BIN" exec --no-redact -- sh -c 'echo "$DB_USER $DB_PASSWORD"'
	assert_success
	assert_output "db-user db-pass"
}

@test "fnox provider test checks the password list" {
	start_passwordstate
	write_config

	run "$FNOX_BIN" provider test ps
	assert_success

	run mock_requests
	assert_output --partial '"path": "/api/passwords/123"'
}

@test "Passwordstate provider reports a server it cannot reach" {
	write_config
	add_secret DB_PASSWORD "Database Server"

	run "$FNOX_BIN" get DB_PASSWORD
	assert_failure
	assert_output --partial "Check network connectivity to the Passwordstate server"
}

@test "verify_ssl controls whether a self-signed certificate is accepted" {
	openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
		-addext "subjectAltName=IP:127.0.0.1" \
		-keyout "$TEST_TEMP_DIR/key.pem" -out "$TEST_TEMP_DIR/cert.pem" 2>/dev/null
	start_passwordstate
	# Terminate TLS in front of the mock server.
	cat >"$TEST_TEMP_DIR/tls.py" <<'PY'
import http.server, os, socketserver, ssl, urllib.request

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        data = urllib.request.urlopen("http://127.0.0.1:" + os.environ["MOCK_PORT"] + self.path).read()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        pass

# Not HTTPServer: it looks up the host name, which is slow on macOS runners.
server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("cert.pem", "key.pem")
server.socket = context.wrap_socket(server.socket, server_side=True)
with open("tls_port.tmp", "w") as f:
    f.write(str(server.server_address[1]))
os.rename("tls_port.tmp", "tls_port")
server.serve_forever()
PY
	python3 "$TEST_TEMP_DIR/tls.py" >"$TEST_TEMP_DIR/tls.log" 2>&1 3>&- &
	local tls_pid=$!
	for _ in $(seq 1 100); do
		[ -s "$TEST_TEMP_DIR/tls_port" ] && break
		sleep 0.1
	done
	local PS_TEST_BASE_URL
	PS_TEST_BASE_URL="https://127.0.0.1:$(cat "$TEST_TEMP_DIR/tls_port")"

	write_config
	add_secret DB_PASSWORD "Database Server"
	run "$FNOX_BIN" get DB_PASSWORD
	local strict_status=$status

	write_config 123 'verify_ssl = "false"'
	add_secret DB_PASSWORD "Database Server"
	run "$FNOX_BIN" get DB_PASSWORD
	kill "$tls_pid"

	assert_success
	assert_output "db-pass"
	assert_not_equal "$strict_status" 0
}
