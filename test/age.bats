#!/usr/bin/env bats

setup() {
	load 'test_helper/common_setup'
	_common_setup
}

teardown() {
	_common_teardown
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

@test "quiet interpolated fallback tries the unavailable age secret once" {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	local readwrite_keygen_output readonly_keygen_output
	readwrite_keygen_output=$(age-keygen -o readwrite-key.txt 2>&1)
	readonly_keygen_output=$(age-keygen -o readonly-key.txt 2>&1)
	local readwrite_public readonly_public readwrite_private readonly_private
	readwrite_public=$(echo "$readwrite_keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	readonly_public=$(echo "$readonly_keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	readwrite_private=$(grep "^AGE-SECRET-KEY" readwrite-key.txt)
	readonly_private=$(grep "^AGE-SECRET-KEY" readonly-key.txt)

	cat >fnox.toml <<EOF
root = true

[providers.readwrite]
type = "age"
recipients = ["$readwrite_public"]
key_file = "missing-readwrite-key.txt"

[providers.readonly]
type = "age"
recipients = ["$readonly_public"]
key_file = "readonly-key.txt"

[secrets]
EOF

	export FNOX_AGE_KEY=$readwrite_private
	run "$FNOX_BIN" set AZURE_STORAGE_SAS_TOKEN readwrite --provider readwrite \
		--default '${DVC_READONLY_SAS_TOKEN}' --if-missing ignore
	assert_success

	export FNOX_AGE_KEY=$readonly_private
	run "$FNOX_BIN" set DVC_READONLY_SAS_TOKEN readonly --provider readonly
	assert_success
	unset FNOX_AGE_KEY

	run env FNOX_DAEMON=off "$FNOX_BIN" get AZURE_STORAGE_SAS_TOKEN
	assert_success
	assert_output "readonly"

	run env FNOX_DAEMON=off RUST_LOG=debug "$FNOX_BIN" get AZURE_STORAGE_SAS_TOKEN
	assert_success
	[[ $(grep -c "Falling back to default value for secret 'AZURE_STORAGE_SAS_TOKEN'" <<<"$output") -eq 1 ]]
}

@test "decrypts using FNOX_AGE_KEY environment variable" {
	# Skip if age not installed
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	# Generate age key
	local keygen_output
	keygen_output=$(age-keygen -o key.txt 2>&1)
	local public_key
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	local private_key
	private_key=$(grep "^AGE-SECRET-KEY" key.txt)

	# Create config with single provider
	cat >fnox.toml <<EOF
root = true

[providers.age]
type = "age"
recipients = ["$public_key"]

[secrets]
EOF

	# Set a secret without specifying provider - should use the only one available
	run "$FNOX_BIN" set MY_SECRET "secret-value"
	assert_success

	# Verify the secret was encrypted with the age provider
	assert_config_contains "MY_SECRET"
	assert_config_not_contains "secret-value"

	# Should be able to get it back
	export FNOX_AGE_KEY=$private_key
	run "$FNOX_BIN" get MY_SECRET
	assert_success
	assert_output "secret-value"
}

@test "named recipients table encrypts to every listed key" {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	local laptop_output desktop_output
	laptop_output=$(age-keygen -o laptop.txt 2>&1)
	desktop_output=$(age-keygen -o desktop.txt 2>&1)
	local laptop_public desktop_public
	laptop_public=$(echo "$laptop_output" | grep "^Public key:" | cut -d' ' -f3)
	desktop_public=$(echo "$desktop_output" | grep "^Public key:" | cut -d' ' -f3)

	cat >fnox.toml <<EOF
root = true

[providers.age]
type = "age"

[providers.age.recipients]
laptop = "$laptop_public"
desktop = "$desktop_public"

[secrets]
EOF

	run "$FNOX_BIN" set MY_SECRET "secret-value"
	assert_success
	assert_config_not_contains "secret-value"

	FNOX_AGE_KEY=$(grep "^AGE-SECRET-KEY" laptop.txt)
	export FNOX_AGE_KEY
	run "$FNOX_BIN" get MY_SECRET
	assert_success
	assert_output "secret-value"

	FNOX_AGE_KEY=$(grep "^AGE-SECRET-KEY" desktop.txt)
	run "$FNOX_BIN" get MY_SECRET
	assert_success
	assert_output "secret-value"
}

@test "decrypts using provider-backed identity" {
	# Skip if age not installed
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	# Generate age key
	local keygen_output
	keygen_output=$(age-keygen -o key.txt 2>&1)
	local public_key
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	local private_key
	private_key=$(grep "^AGE-SECRET-KEY" key.txt)

	# Use plain as a deterministic stand-in for keychain so this test does not
	# depend on OS keychain access in CI.
	cat >fnox.toml <<EOF
root = true

[providers.plain]
type = "plain"

[providers.age]
type = "age"
recipients = ["$public_key"]
identity = { provider = "plain", value = "$private_key" }

[secrets]
EOF

	run "$FNOX_BIN" set MY_SECRET "secret-value" --provider age
	assert_success

	run "$FNOX_BIN" get MY_SECRET
	assert_success
	assert_output "secret-value"
}

@test "decrypts using relative key_file from declaring config" {
	# Skip if age not installed
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	mkdir -p project/services/worker

	local keygen_output
	keygen_output=$(age-keygen -o project/age.txt 2>&1)
	local public_key
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)

	cat >project/fnox.toml <<EOF
[providers.age]
type = "age"
recipients = ["$public_key"]
key_file = "./age.txt"
EOF

	cat >project/services/worker/fnox.toml <<EOF
[secrets]
API_KEY = { provider = "age", value = "test" }
EOF

	cd project/services/worker
	run "$FNOX_BIN" set API_KEY "relative-age-value" --provider age
	assert_success

	run "$FNOX_BIN" get API_KEY
	assert_success
	assert_output "relative-age-value"
}

@test "decrypts multiple provider-backed identity secrets in exec" {
	# Skip if age not installed
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	# Generate age key
	local keygen_output
	keygen_output=$(age-keygen -o key.txt 2>&1)
	local public_key
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	local private_key
	private_key=$(grep "^AGE-SECRET-KEY" key.txt)

	cat >fnox.toml <<EOF
root = true

[providers.plain]
type = "plain"

[providers.age]
type = "age"
recipients = ["$public_key"]
identity = { provider = "plain", value = "$private_key" }

[secrets]
EOF

	run "$FNOX_BIN" set FIRST_SECRET "first-value" --provider age
	assert_success

	run "$FNOX_BIN" set SECOND_SECRET "second-value" --provider age
	assert_success

	run "$FNOX_BIN" exec -- sh -c 'echo "$FIRST_SECRET|$SECOND_SECRET"'
	assert_success
	assert_output "first-value|second-value"
}

@test "provider-backed identity is not resolved during encryption" {
	# Skip if age not installed
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	# Generate age key
	local keygen_output
	keygen_output=$(age-keygen -o key.txt 2>&1)
	local public_key
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)

	cat >fnox.toml <<EOF
root = true

[providers.age]
type = "age"
recipients = ["$public_key"]
identity = { provider = "missing-provider", value = "age-key" }

[secrets]
EOF

	run "$FNOX_BIN" set MY_SECRET "secret-value" --provider age
	assert_success

	run "$FNOX_BIN" get MY_SECRET
	assert_failure
	assert_output --partial "missing-provider"
}

@test "decrypts using nested provider-backed age identity" {
	# Skip if age not installed
	if ! command -v age-keygen >/dev/null 2>&1 || ! command -v age >/dev/null 2>&1; then
		skip "age tools not installed"
	fi

	# Generate bootstrap age key
	local bootstrap_keygen_output
	bootstrap_keygen_output=$(age-keygen -o bootstrap-key.txt 2>&1)
	local bootstrap_public_key
	bootstrap_public_key=$(echo "$bootstrap_keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	local bootstrap_private_key
	bootstrap_private_key=$(grep "^AGE-SECRET-KEY" bootstrap-key.txt)

	# Generate main age key
	local main_keygen_output
	main_keygen_output=$(age-keygen -o main-key.txt 2>&1)
	local main_public_key
	main_public_key=$(echo "$main_keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	local main_private_key
	main_private_key=$(grep "^AGE-SECRET-KEY" main-key.txt)

	local encrypted_main_private_key
	encrypted_main_private_key=$(printf "%s" "$main_private_key" | age -r "$bootstrap_public_key" | base64 | tr -d '\n')

	# The main age provider gets its identity from another age provider. That
	# nested age provider gets its own identity from plain, which stands in for
	# keychain without requiring OS keychain access in CI.
	cat >fnox.toml <<EOF
root = true

[providers.plain]
type = "plain"

[providers.bootstrap-age]
type = "age"
recipients = ["$bootstrap_public_key"]
identity = { provider = "plain", value = "$bootstrap_private_key" }

[providers.age]
type = "age"
recipients = ["$main_public_key"]
identity = { provider = "bootstrap-age", value = "$encrypted_main_private_key" }

[secrets]
EOF

	run "$FNOX_BIN" set MY_SECRET "secret-value" --provider age
	assert_success

	run "$FNOX_BIN" get MY_SECRET
	assert_success
	assert_output "secret-value"
}

@test "named age identities accept provider-backed references" {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	local keygen1 keygen2
	keygen1=$(age-keygen -o key1.txt 2>&1)
	keygen2=$(age-keygen -o key2.txt 2>&1)
	local public1 public2 private1
	public1=$(echo "$keygen1" | grep "^Public key:" | cut -d' ' -f3)
	public2=$(echo "$keygen2" | grep "^Public key:" | cut -d' ' -f3)
	private1=$(grep "^AGE-SECRET-KEY" key1.txt)
	rm key1.txt
	# A file-backed lookup, so decrypting proves the provider was called.
	echo "YK1_KEY=$private1" >identities.env

	# plain stands in for a FIDO2 provider that unlocks the identity.
	cat >fnox.toml <<EOF2
root = true

[providers.plain]
type = "plain"
file = "identities.env"
format = "env"

[providers.age]
type = "age"
recipients = ["$public1", "$public2"]
default_identity = "yk1"

[providers.age.identities]
yk1 = { provider = "plain", value = "YK1_KEY" }
recovery = "key2.txt"
broken = { provider = "missing-provider", value = "unused" }

[secrets]
EOF2

	run "$FNOX_BIN" set MY_SECRET "secret-value" --provider age
	assert_success

	run "$FNOX_BIN" get MY_SECRET
	assert_success
	assert_output "secret-value"

	FNOX_AGE_IDENTITY=recovery run "$FNOX_BIN" get MY_SECRET
	assert_success
	assert_output "secret-value"

	FNOX_AGE_IDENTITY=broken run "$FNOX_BIN" get MY_SECRET
	assert_failure
	assert_output --partial "missing-provider"
}

@test "mutual provider-backed age identities fail with cycle error" {
	cat >fnox.toml <<EOF
root = true

[providers.age-a]
type = "age"
recipients = ["age1test"]
identity = { provider = "age-b", value = "unused" }

[providers.age-b]
type = "age"
recipients = ["age1test"]
identity = { provider = "age-a", value = "unused" }

[secrets]
MY_SECRET = { provider = "age-a", value = "unused" }
EOF

	run "$FNOX_BIN" get MY_SECRET
	assert_failure
	assert_output --partial "Circular dependency detected in provider configuration"
	assert_output --partial "age-a -> age-b -> age-a"
}

@test "age identity cycle back to the same value fails instead of hanging" {
	cat >fnox.toml <<EOF
root = true

[providers.age-a]
type = "age"
recipients = ["age1test"]
identity = { provider = "age-b", value = "identity-for-a" }

[providers.age-b]
type = "age"
recipients = ["age1test"]
identity = { provider = "age-a", value = "secret-value" }

[secrets]
MY_SECRET = { provider = "age-a", value = "secret-value" }
EOF

	run run_with_timeout 30 "$FNOX_BIN" get MY_SECRET
	assert_failure
	[ "$status" -ne 124 ]
	assert_output --partial "Circular dependency detected in provider configuration"
}

@test "repeated age value with provider-backed identity decrypts once per command" {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	local keygen_output public_key
	keygen_output=$(age-keygen -o key.txt 2>&1)
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/pass" <<'EOF'
#!/bin/sh
echo call >>"$PASS_CALLS"
cat "$PASS_KEY_FILE"
EOF
	chmod +x "$TEST_TEMP_DIR/bin/pass"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export PASS_CALLS="$TEST_TEMP_DIR/pass-calls"
	export PASS_KEY_FILE="$TEST_TEMP_DIR/key.txt"

	cat >fnox.toml <<EOF
root = true
if_missing = "error"

[providers.pass]
type = "password-store"

[providers.age]
type = "age"
recipients = ["$public_key"]
identity = { provider = "pass", value = "age-key" }

[secrets]
EOF

	run "$FNOX_BIN" set FIRST "shared-value" --provider age
	assert_success
	local ciphertext
	ciphertext=$(sed -n 's/^FIRST *= *{ provider = "age", value = "\([^"]*\)" }$/\1/p' fnox.toml)
	[ -n "$ciphertext" ]
	echo "SECOND = { provider = \"age\", value = \"$ciphertext\" }" >>fnox.toml

	rm -f "$PASS_CALLS"
	run "$FNOX_BIN" exec -- sh -c 'echo "$FIRST|$SECOND"'
	assert_success
	assert_output "shared-value|shared-value"
	assert_equal "$(wc -l <"$PASS_CALLS" | tr -d ' ')" "1"

	rm -f "$PASS_CALLS"
	run "$FNOX_BIN" check
	assert_success
	assert_equal "$(wc -l <"$PASS_CALLS" | tr -d ' ')" "1"
}

@test "identity stored under the same ciphertext it unlocks does not hang" {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi

	local a_public b_public ciphertext
	a_public=$(age-keygen -o a.txt 2>&1 | grep "^Public key:" | cut -d' ' -f3)
	b_public=$(age-keygen -o b.txt 2>&1 | grep "^Public key:" | cut -d' ' -f3)
	ciphertext=$(age -r "$a_public" -r "$b_public" <a.txt | base64 | tr -d '\n')

	cat >fnox.toml <<EOF
root = true

[providers.age-b]
type = "age"
recipients = ["$b_public"]
key_file = "b.txt"

[providers.age-a]
type = "age"
recipients = ["$a_public"]
identity = { provider = "age-b", value = "$ciphertext" }

[secrets]
A_KEY = { provider = "age-a", value = "$ciphertext" }
EOF

	run run_with_timeout 30 "$FNOX_BIN" get A_KEY
	[ "$status" -ne 124 ]
	assert_success
	assert_output --partial "AGE-SECRET-KEY-"
}

@test "post-quantum age keys encrypt, decrypt and interoperate with age" {
	if ! command -v age-keygen >/dev/null 2>&1 || ! age-keygen -pq -o pq.txt >/dev/null 2>&1; then
		skip "age-keygen with post-quantum support not installed"
	fi

	local public_key
	public_key=$(age-keygen -y pq.txt)
	[[ $public_key == age1pq1* ]]

	cat >fnox.toml <<EOF
root = true

[providers.age]
type = "age"
recipients = ["$public_key"]
key_file = "pq.txt"

[secrets]
EOF

	run "$FNOX_BIN" set FROM_FNOX "from-fnox" --provider age
	assert_success
	assert_config_not_contains "from-fnox"
	run "$FNOX_BIN" get FROM_FNOX
	assert_success
	assert_output "from-fnox"

	# fnox decrypts what age wrote, with the key supplied inline
	local ciphertext
	ciphertext=$(printf 'from-age' | age -r "$public_key" | base64 | tr -d '\n')
	cat >fnox.toml <<EOF
root = true

[providers.age]
type = "age"
recipients = ["$public_key"]

[secrets]
FROM_AGE = { provider = "age", value = "$ciphertext" }
EOF
	run env FNOX_AGE_KEY="$(grep '^AGE-SECRET-KEY-PQ-' pq.txt)" "$FNOX_BIN" get FROM_AGE
	assert_success
	assert_output "from-age"
}
