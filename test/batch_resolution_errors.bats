#!/usr/bin/env bats
#
# A provider batch that fails while each secret resolves on its own (jdx/fnox#1277).
# The stub `doppler` CLI serves single-name lookups but rejects every
# multi-name request, the call `fnox exec` makes for a provider's secrets.
#

bats_require_minimum_version 1.5.0

setup() {
	load 'test_helper/common_setup'
	_common_setup
	export XDG_RUNTIME_DIR="$TEST_TEMP_DIR/runtime"
	mkdir -p "$XDG_RUNTIME_DIR"

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/doppler" <<'STUB'
#!/usr/bin/env bash
shift 2 # secrets get
names=()
json=
for arg in "$@"; do
	case "$arg" in
	--json) json=1 ;;
	--*) ;;
	*) names+=("$arg") ;;
	esac
done
if [ "${#names[@]}" -gt 1 ]; then
	echo '{"error":"batch requests are unavailable"}' >&2
	exit 1
fi
name=${names[0]}
case "$name" in
APP_TOKEN) value=token-value ;;
APP_PASSWORD) value=password-value ;;
GATED)
	# Only readable once `get` has exposed the access token
	if [ -n "${DOPPLER_TOKEN:-}" ]; then
		value=gated-value
	else
		echo "Doppler Error: Could not find requested secret: GATED" >&2
		exit 1
	fi
	;;
*)
	echo "Doppler Error: Could not find requested secret: $name" >&2
	exit 1
	;;
esac
if [ -n "$json" ]; then
	printf '{"%s":{"computed":"%s","raw":"%s"}}\n' "$name" "$value" "$value"
else
	echo "$value"
fi
STUB
	chmod +x "$TEST_TEMP_DIR/bin/doppler"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
}

teardown() {
	"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
	_common_teardown
}

write_config() {
	cat >fnox.toml <<EOF
root = true

$1

[providers.doppler]
type = "doppler"

[secrets]
APP_TOKEN = { provider = "doppler", value = "APP_TOKEN" }
APP_PASSWORD = { provider = "doppler", value = "APP_PASSWORD" }
OPTIONAL_HOST = { provider = "doppler", value = "OPTIONAL_HOST", if_missing = "ignore" }
EOF
}

@test "exec warns about each secret a failed batch leaves unset" {
	write_config ""

	run --separate-stderr "$FNOX_BIN" --non-interactive --no-daemon exec -- sh -c 'echo "${APP_TOKEN:-unset}"'
	assert_success
	assert_output "unset"
	[[ $stderr == *"Error resolving secret 'APP_TOKEN'"*"batch requests are unavailable"* ]]
}

@test "check --all --strict fails when exec's batch would leave secrets unset" {
	write_config ""

	run "$FNOX_BIN" --non-interactive --no-daemon check --all --strict
	assert_failure
	assert_output --partial "Secret 'APP_TOKEN'"
	assert_output --partial "Secret 'APP_PASSWORD'"
	assert_output --partial "batch requests are unavailable"
	refute_output --partial "OPTIONAL_HOST"
	refute_output --partial "Configuration is healthy"
}

@test "check --all warns when exec's batch would leave secrets unset" {
	write_config ""

	run "$FNOX_BIN" --non-interactive --no-daemon check --all
	assert_success
	assert_output --partial "warning(s)"
	assert_output --partial "Secret 'APP_TOKEN'"
	assert_output --partial "batch requests are unavailable"
}

@test "check fails when exec's batch would not resolve required secrets" {
	cat >fnox.toml <<'EOF'
root = true

[providers.doppler]
type = "doppler"

[secrets]
APP_TOKEN = { provider = "doppler", value = "APP_TOKEN", if_missing = "error" }
APP_PASSWORD = { provider = "doppler", value = "APP_PASSWORD", if_missing = "error" }
EOF

	run "$FNOX_BIN" --non-interactive --no-daemon check
	assert_failure
	assert_output --partial "batch requests are unavailable"
	refute_output --partial "Configuration is healthy"
}

@test "check passes when the batch resolves" {
	cat >fnox.toml <<'EOF'
root = true

[providers.plain]
type = "plain"

[secrets]
A = { provider = "plain", value = "a" }
B = { provider = "plain", value = "b", if_missing = "error" }
EOF

	run "$FNOX_BIN" --non-interactive --no-daemon check --all --strict
	assert_success
	assert_output --partial "Configuration is healthy"
}

@test "exec through the daemon prints the warnings the daemon hit" {
	write_config $'[daemon]\nenabled = true'

	run --separate-stderr "$FNOX_BIN" --non-interactive exec -- sh -c 'echo "${APP_TOKEN:-unset}"'
	assert_success
	assert_output "unset"
	[[ $stderr == *"Error resolving secret 'APP_TOKEN'"*"batch requests are unavailable"* ]]
	[[ $stderr == *"Error resolving secret 'APP_PASSWORD'"* ]]
	[[ $stderr != *"OPTIONAL_HOST"* ]]
}

@test "exec through the daemon keeps the warnings when a required secret fails" {
	cat >fnox.toml <<'EOF2'
root = true

[daemon]
enabled = true

[providers.doppler]
type = "doppler"

[secrets]
MISSING_WARN = { provider = "doppler", value = "MISSING_WARN" }
REQUIRED = { if_missing = "error" }
EOF2

	run --separate-stderr "$FNOX_BIN" --non-interactive exec -- true
	assert_failure
	[[ $stderr == *"REQUIRED"* ]]
	[[ $stderr == *"Warning: Error resolving secret 'MISSING_WARN'"* ]]
}

@test "check through the daemon reports a warning once" {
	cat >fnox.toml <<'EOF2'
root = true

[daemon]
enabled = true

[providers.doppler]
type = "doppler"

[secrets]
MISSING_WARN = { provider = "doppler", value = "MISSING_WARN" }
EOF2

	run --separate-stderr "$FNOX_BIN" --non-interactive check --all
	assert_success
	[[ $stderr == *"Secret 'MISSING_WARN' failed to resolve: Doppler"* ]]
	[ "$(grep -c MISSING_WARN <<<"$stderr")" -eq 1 ]
}

@test "check still prints the warning for a provider that failed while a default supplied the value" {
	cat >fnox.toml <<'EOF2'
root = true

[providers.doppler]
type = "doppler"

[secrets]
MISSING_DEFAULT = { provider = "doppler", value = "MISSING_DEFAULT", default = "fallback", if_missing = "error" }
EOF2

	run --separate-stderr "$FNOX_BIN" --non-interactive --no-daemon check
	assert_success
	[[ $stderr == *"Falling back to default value for secret 'MISSING_DEFAULT'"* ]]
}

@test "get through the daemon stays quiet when the retry with the access token finds the value" {
	cat >fnox.toml <<'EOF2'
root = true

[daemon]
enabled = true

[providers.plain]
type = "plain"

[providers.doppler]
type = "doppler"

[secrets]
DOPPLER_TOKEN = { provider = "plain", value = "service-token" }
GATED = { provider = "doppler", value = "GATED" }
EOF2

	unset DOPPLER_TOKEN FNOX_DOPPLER_TOKEN
	run --separate-stderr "$FNOX_BIN" --non-interactive get GATED
	assert_success
	[ "$output" = "gated-value" ]
	[[ $stderr != *"GATED"* ]]
}
