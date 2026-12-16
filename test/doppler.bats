#!/usr/bin/env bats
#
# Doppler provider tests against a stub `doppler` CLI. Like the real CLI, the
# stub rejects a whole `secrets get` request when any requested name is missing.
#

setup() {
	load 'test_helper/common_setup'
	_common_setup

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/doppler" <<'STUB'
#!/usr/bin/env bash
# Known secrets: APP_TOKEN=token-value, APP_PASSWORD=password-value
printf '%s\n' "$*" >>"$DOPPLER_CALLS"
shift 2 # secrets get
names=()
mode=plain
for arg in "$@"; do
	case "$arg" in
	--json) mode=json ;;
	--plain) mode=plain ;;
	--*) ;;
	*) names+=("$arg") ;;
	esac
done
value_of() {
	case "$1" in
	APP_TOKEN) echo token-value ;;
	APP_PASSWORD) echo password-value ;;
	SPACED) echo "  spaced value  " ;;
	*) return 1 ;;
	esac
}
missing=()
for n in "${names[@]}"; do
	value_of "$n" >/dev/null || missing+=("$n")
done
if [ "${#missing[@]}" -gt 0 ]; then
	list=$(printf '%s, ' "${missing[@]}")
	list=${list%, }
	if [ "$mode" = json ]; then
		printf '{"error":"Could not find requested secrets: %s"}\n' "$list" >&2
	else
		printf 'Doppler Error: Could not find requested secret: %s\n' "$list" >&2
	fi
	exit 1
fi
if [ "$mode" = json ]; then
	out="{"
	sep=""
	for n in "${names[@]}"; do
		out+="$sep\"$n\":{\"computed\":\"$(value_of "$n")\"}"
		sep=","
	done
	echo "$out}"
else
	value_of "${names[0]}"
fi
STUB
	chmod +x "$TEST_TEMP_DIR/bin/doppler"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export DOPPLER_CALLS="$TEST_TEMP_DIR/doppler-calls"
}

teardown() {
	_common_teardown
}

@test "doppler resolves present secrets when an if_missing=ignore secret is absent" {
	cat >fnox.toml <<'EOF'
root = true

[providers.doppler]
type = "doppler"
project = "myproject"
config = "prd"

[secrets]
APP_TOKEN = { provider = "doppler", value = "APP_TOKEN" }
APP_PASSWORD = { provider = "doppler", value = "APP_PASSWORD" }
OPTIONAL_HOST = { provider = "doppler", value = "OPTIONAL_HOST", if_missing = "ignore" }
OPTIONAL_KEY = { provider = "doppler", value = "OPTIONAL_KEY", if_missing = "ignore" }
EOF

	run "$FNOX_BIN" --non-interactive --no-daemon exec -- sh -c 'echo "${APP_TOKEN}:${APP_PASSWORD}:${OPTIONAL_HOST:-unset}:${OPTIONAL_KEY:-unset}"'
	assert_success
	assert_output "token-value:password-value:unset:unset"

	# One batch with all four names, then one retry without the two missing ones
	run wc -l <"$DOPPLER_CALLS"
	assert_output --regexp '^ *2$'
}

@test "doppler keeps whitespace when a retry leaves one secret" {
	cat >fnox.toml <<'EOF'
root = true

[providers.doppler]
type = "doppler"

[secrets]
SPACED = { provider = "doppler", value = "SPACED" }
OPTIONAL_HOST = { provider = "doppler", value = "OPTIONAL_HOST", if_missing = "ignore" }
EOF

	run "$FNOX_BIN" --non-interactive --no-daemon exec -- sh -c 'printf "[%s]\n" "$SPACED"'
	assert_success
	assert_output "[  spaced value  ]"
}

@test "doppler keeps whitespace when it is the only Doppler secret" {
	cat >fnox.toml <<'EOF'
root = true

[providers.doppler]
type = "doppler"

[secrets]
SPACED = { provider = "doppler", value = "SPACED" }
EOF

	run "$FNOX_BIN" --non-interactive --no-daemon exec -- sh -c 'printf "[%s]\n" "$SPACED"'
	assert_success
	assert_output "[  spaced value  ]"

	run "$FNOX_BIN" --non-interactive --no-daemon get SPACED
	assert_success
	assert_output "  spaced value  "
}

@test "doppler fails only the missing required secret in a batch" {
	cat >fnox.toml <<'EOF'
root = true

[providers.doppler]
type = "doppler"

[secrets]
APP_TOKEN = { provider = "doppler", value = "APP_TOKEN" }
APP_PASSWORD = { provider = "doppler", value = "APP_PASSWORD" }
REQUIRED_MISSING = { provider = "doppler", value = "REQUIRED_MISSING", if_missing = "error" }
EOF

	run "$FNOX_BIN" --non-interactive --no-daemon exec -- true
	assert_failure
	assert_output --partial "REQUIRED_MISSING"
	refute_output --partial "APP_TOKEN"
	refute_output --partial "APP_PASSWORD"
}
