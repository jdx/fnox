#!/usr/bin/env bats

setup() {
	load 'test_helper/common_setup'
	_common_setup
}

teardown() {
	_common_teardown
}

@test "fnox base64 encode / decode returns correct string" {
	# Create config with plain provider
	cat >fnox.toml <<'EOF'
root = true

[providers.plain]
type = "plain"

[secrets]
EOF

	# Set a secret with plain provider
	run "$FNOX_BIN" set --base64-encode MY_SECRET "test-value" --provider plain
	assert_success

	# Verify the secret was stored in plain text
	assert_config_contains "MY_SECRET"
	assert_config_contains "dGVzdC12YWx1ZQ=="

	# Should be able to get encoded secret
	run "$FNOX_BIN" get MY_SECRET
	assert_success
	assert_output "dGVzdC12YWx1ZQ=="

	# Should be able to get decoded secret
	run "$FNOX_BIN" get --base64-decode MY_SECRET
	assert_success
	assert_output "test-value"
}

@test "fnox base64 decode returns errors" {
	# Create config with plain provider
	cat >fnox.toml <<'EOF'
root = true

[providers.plain]
type = "plain"

[secrets]
EOF

	# Set a secret with plain provider
	run "$FNOX_BIN" set MY_SECRET "!!!" --provider plain
	assert_success

	# Verify the secret was stored in plain text
	assert_config_contains "MY_SECRET"
	assert_config_contains "!!!"

	# Should fail when decoding non base64 secret
	run "$FNOX_BIN" get --base64-decode MY_SECRET
	assert_failure
	assert_output --partial "× Failed to decode secret: Failed to base64 decode secret"
}

@test "fnox base64 roundtrips binary data from a file" {
	cat >fnox.toml <<'EOF2'
root = true

[providers.plain]
type = "plain"

[secrets]
EOF2

	# Bytes that are not valid UTF-8, including NUL and a trailing newline
	printf '\x00\xff\xfe\x10binary\n' >keystore.bin

	run "$FNOX_BIN" set KEYSTORE --from-file keystore.bin --base64-encode --provider plain
	assert_success
	assert_config_contains "AP/+EGJpbmFyeQo="

	"$FNOX_BIN" get KEYSTORE --base64-decode >decoded.bin
	cmp keystore.bin decoded.bin
}

@test "fnox base64 roundtrips binary data from stdin" {
	cat >fnox.toml <<'EOF2'
root = true

[providers.plain]
type = "plain"

[secrets]
EOF2

	printf '\x00\xff\xfe\x10binary\n' >keystore.bin

	run bash -c "\"$FNOX_BIN\" set KEYSTORE --base64-encode --provider plain <keystore.bin"
	assert_success
	assert_config_contains "AP/+EGJpbmFyeQo="

	"$FNOX_BIN" get KEYSTORE --base64-decode >decoded.bin
	cmp keystore.bin decoded.bin
}

@test "fnox base64 decode writes binary data to an as_file secret" {
	cat >fnox.toml <<'EOF2'
root = true

[providers.plain]
type = "plain"

[secrets]
KEYSTORE = { provider = "plain", value = "AP/+EGJpbmFyeQo=", as_file = true }
EOF2

	printf '\x00\xff\xfe\x10binary\n' >keystore.bin

	run "$FNOX_BIN" get KEYSTORE --base64-decode
	assert_success
	cmp keystore.bin "$output"
}

@test "fnox set rejects binary data without --base64-encode" {
	cat >fnox.toml <<'EOF2'
root = true

[providers.plain]
type = "plain"

[secrets]
EOF2

	printf '\x00\xff\xfe\x10binary\n' >keystore.bin

	run "$FNOX_BIN" set KEYSTORE --from-file keystore.bin --provider plain
	assert_failure
	assert_output --partial "is not valid UTF-8"

	run bash -c "\"$FNOX_BIN\" set KEYSTORE --provider plain <keystore.bin"
	assert_failure
	assert_output --partial "is not valid UTF-8"
}

@test "fnox base64 still trims piped text" {
	cat >fnox.toml <<'EOF2'
root = true

[providers.plain]
type = "plain"

[secrets]
EOF2

	run bash -c "printf 'test-value\n' | \"$FNOX_BIN\" set MY_SECRET --base64-encode --provider plain"
	assert_success
	assert_config_contains "dGVzdC12YWx1ZQ=="
}

@test "fnox base64 keeps binary data that is valid UTF-8 byte for byte" {
	cat >fnox.toml <<'EOF2'
root = true

[providers.plain]
type = "plain"

[secrets]
EOF2

	# Control bytes make this binary data even though it is valid UTF-8
	printf '\x00\x01\n' >payload.bin

	run bash -c "\"$FNOX_BIN\" set PAYLOAD --base64-encode --provider plain <payload.bin"
	assert_success
	assert_config_contains "AAEK"

	"$FNOX_BIN" get PAYLOAD --base64-decode >decoded.bin
	cmp payload.bin decoded.bin
}

@test "fnox get keeps the newline for a plain value with control characters" {
	cat >fnox.toml <<'EOF2'
root = true

[providers.plain]
type = "plain"

[secrets]
EOF2

	printf 'a\x1bb' | "$FNOX_BIN" set ESCAPED --provider plain
	"$FNOX_BIN" get ESCAPED >out.txt
	printf 'a\x1bb\n' >expected.txt
	cmp expected.txt out.txt
}
