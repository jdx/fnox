#!/usr/bin/env bats

setup() {
	load 'test_helper/common_setup'
	_common_setup

	export FNOX_NO_DAEMON=1
	export FNOX_CONFIG_DIR="$HOME/.config/fnox"

	mkdir project
	cd project || exit 1

	cat >fnox.toml <<'TOML'
root = true

[providers.plain]
type = "plain"

[secrets]
DB_PASSWORD = { provider = "plain", value = "made-up-db" }
API_KEY = { provider = "plain", value = "made-up-key", env = false }
QUOTED = { provider = "plain", value = 'a"b\c' }
CERT = { provider = "plain", value = "made-up-cert", as_file = true }
UNUSED = { if_missing = "error" }
OPTIONAL = { if_missing = "ignore" }
WARNED = { if_missing = "warn" }

[profiles.prod.secrets]
DB_PASSWORD = { provider = "plain", value = "made-up-prod" }
TOML

	cat >app.yaml.tmpl <<'TMPL'
# public settings
env: {{ fnox.profile }}
database:
  host: db.example.com
  password: {{ DB_PASSWORD }}
api_key: {{ API_KEY }}
TMPL
}

teardown() {
	_common_teardown
}

# Errors are wrapped to the terminal width, which can split a message across
# lines, so match it with the lines joined
assert_error() {
	local flat
	flat="$(printf '%s' "$output" | tr -s ' \n│' ' ')"
	[[ $flat == *"$1"* ]] || {
		echo "error does not contain '$1':"
		echo "$output"
		return 1
	}
}

mode_of() {
	stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"
}

# macOS has no coreutils `timeout`; fall back to perl's alarm so a hang stays bounded.
run_with_timeout() {
	local seconds="$1"
	shift
	if command -v timeout >/dev/null 2>&1; then
		timeout "$seconds" "$@"
	elif command -v gtimeout >/dev/null 2>&1; then
		gtimeout "$seconds" "$@"
	else
		perl -e 'alarm shift; exec @ARGV or exit 127' "$seconds" "$@"
	fi
}

@test "render: prints the template with its secrets, resolving no others" {
	# UNUSED has no value and if_missing = "error", so resolving it would fail
	run fnox render app.yaml.tmpl
	assert_success
	assert_output "# public settings
env: default
database:
  host: db.example.com
  password: made-up-db
api_key: made-up-key"
}

@test "render: uses the selected profile" {
	run fnox -P prod render app.yaml.tmpl
	assert_success
	assert_line "env: prod"
	assert_line "  password: made-up-prod"
}

@test "render: reads the template from stdin" {
	run bash -c 'printf "key={{ API_KEY }}" | fnox render -'
	assert_success
	assert_output "key=made-up-key"
}

@test "render: json_encode quotes a value, and an as_file secret is its value" {
	echo '{"q": {{ QUOTED | json_encode }}, "cert": {{ CERT | json_encode }}}' >app.json.tmpl
	run bash -c 'fnox render app.json.tmpl | jq -r ".q, .cert"'
	assert_success
	assert_line --index 0 'a"b\c'
	assert_line --index 1 'made-up-cert'
}

@test "render: --output writes a private file and leaves an unchanged one alone" {
	umask 022
	run fnox render app.yaml.tmpl -o out/app.yaml
	assert_success
	assert_output --partial "Wrote out/app.yaml"
	refute_output --partial "made-up"
	[ "$(mode_of out/app.yaml)" = "600" ]
	run grep -F "password: made-up-db" out/app.yaml
	assert_success

	run fnox render app.yaml.tmpl -o out/app.yaml
	assert_success
	assert_output --partial "out/app.yaml is up to date"

	chmod 644 out/app.yaml
	run fnox -P prod render app.yaml.tmpl -o out/app.yaml
	assert_success
	assert_output --partial "Updated out/app.yaml"
	[ "$(mode_of out/app.yaml)" = "600" ]
}

@test "render: --output replaces a symlink instead of writing through it" {
	echo "keep me" >target.txt
	ln -s target.txt app.yaml
	run fnox render app.yaml.tmpl -o app.yaml
	assert_success
	[ ! -L app.yaml ]
	run cat target.txt
	assert_output "keep me"
}

@test "render: refuses to replace the template or a directory" {
	cp app.yaml.tmpl before
	run fnox render app.yaml.tmpl -o ./app.yaml.tmpl
	assert_failure
	assert_error "is the template itself"
	ln -s app.yaml.tmpl link
	run fnox render app.yaml.tmpl -o link
	assert_failure
	ln app.yaml.tmpl hardlink
	run fnox render app.yaml.tmpl -o hardlink
	assert_failure
	assert_error "is the template itself"
	run bash -c 'fnox render - -o app.yaml.tmpl <app.yaml.tmpl'
	assert_failure
	assert_error "is the template itself"
	run cmp before app.yaml.tmpl
	assert_success

	# An output that can't be compared with the template is refused too
	ln -s loop loop
	run fnox render app.yaml.tmpl -o loop
	assert_failure
	assert_error "Failed to check that --output"
	run bash -c 'fnox render - -o loop <app.yaml.tmpl'
	assert_failure
	assert_error "Failed to check that --output"

	mkdir dir
	run fnox render app.yaml.tmpl -o dir
	assert_failure
	assert_error "is a directory"

	# A pipe is refused without waiting for something to write to it
	mkfifo pipe
	ln -s pipe pipelink
	run run_with_timeout 20 fnox render app.yaml.tmpl -o pipelink
	assert_failure
	assert_error "is not a regular file"
	[ -L pipelink ]
}

@test "render: refuses a template that is moved onto the output while secrets resolve" {
	cat >>fnox.toml <<'TOML'

[providers.slow]
type = "password-store"

[secrets.SLOW]
provider = "slow"
value = "made-up/slow"
TOML
	mkdir bin
	cat >bin/pass <<'SH'
#!/bin/sh
[ -e moved.tmpl ] && mv moved.tmpl out
echo made-up-slow
SH
	chmod +x bin/pass
	echo "slow: {{ SLOW }}" >moved.tmpl
	PATH="$PWD/bin:$PATH" run fnox render moved.tmpl -o out
	assert_failure
	assert_error "is the template itself"
	run cat out
	assert_output "slow: {{ SLOW }}"
}

@test "render: a secret with no value fails whatever its if_missing, and writes nothing" {
	echo "a={{ OPTIONAL }} b={{ WARNED }} c={{ DB_PASSWORD }}" >t.tmpl
	echo "old" >out
	run fnox render t.tmpl -o out
	assert_failure
	assert_error "No value for OPTIONAL, WARNED"
	refute_output --partial "made-up"
	run cat out
	assert_output "old"

	run fnox render t.tmpl
	assert_failure
	refute_output --partial "a="
}

@test "render: gives a provider's failure as the reason, or says how to see an ignored one" {
	cat >>fnox.toml <<'TOML'

[providers.age]
type = "age"
recipients = ["age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"]

[secrets.BROKEN_WARN]
provider = "age"
value = "not-age-ciphertext"
if_missing = "warn"

[secrets.BROKEN_IGNORE]
provider = "age"
value = "not-age-ciphertext"
if_missing = "ignore"
TOML
	echo "{{ DB_PASSWORD }}{{ BROKEN_WARN }}" >t.tmpl
	run fnox render t.tmpl
	assert_failure
	assert_error "No value for BROKEN_WARN, which the template needs"
	assert_error "BROKEN_WARN: "
	assert_error "age"
	refute_output --partial "made-up"

	echo "{{ DB_PASSWORD }}{{ BROKEN_IGNORE }}" >t.tmpl
	run fnox render t.tmpl
	assert_failure
	assert_error "No value for BROKEN_IGNORE, which the template needs"
	assert_error "add \`--if-missing warn\` to see it"
	refute_output --partial "made-up"

	run fnox render t.tmpl --if-missing warn
	assert_failure
	assert_error "BROKEN_IGNORE: "
	assert_error "age"
	refute_output --partial "made-up"
}

@test "render: an unknown secret fails with a suggestion" {
	echo "{{ DB_PASWORD }}" >t.tmpl
	run fnox render t.tmpl
	assert_failure
	assert_error "Secret 'DB_PASWORD' not found"
	assert_error "DB_PASSWORD"

	# A name in a condition or behind `default` would otherwise render as a blank
	echo '{% if TYPO %}x{% endif %}{{ TYPO | default(value="") }}' >t.tmpl
	run fnox render t.tmpl
	assert_failure
	assert_error "Secret 'TYPO' not found"
}

@test "render: a template error does not show a secret" {
	echo '{{ throw(message=DB_PASSWORD) }}' >t.tmpl
	FNOX_LOG=trace run fnox render t.tmpl
	assert_failure
	assert_error "Failed to render template t.tmpl"
	refute_output --partial "made-up-db"
}

@test "render: --dry-run lists the secrets without resolving them" {
	echo "{{ UNUSED }}{{ API_KEY }}" >t.tmpl
	run fnox render t.tmpl -o out --dry-run
	assert_success
	assert_output "[dry-run] Would render t.tmpl to out with 2 secrets
  API_KEY
  UNUSED"
	[ ! -e out ]
}

@test "render: a missing template names the file" {
	run fnox render nope.tmpl
	assert_failure
	assert_error "Failed to read template nope.tmpl"
}
