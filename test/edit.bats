#!/usr/bin/env bats

load 'test_helper/bats-support/load'
load 'test_helper/bats-assert/load'

setup() {
	load 'test_helper/setup_helpers'
	# Create a temporary test directory
	TEST_DIR="$(mktemp -d)"
	cd "$TEST_DIR" || exit 1

	# Generate age key for testing
	AGE_KEY_FILE="$TEST_DIR/age-key.txt"
	age-keygen -o "$AGE_KEY_FILE" 2>/dev/null
	# Export the actual key content, not the file path
	FNOX_AGE_KEY="$(grep 'AGE-SECRET-KEY' "$AGE_KEY_FILE")"
	export FNOX_AGE_KEY

	# Create a minimal fnox config with age provider (no fnox init to avoid default secrets)
	cat >fnox.toml <<EOF
[providers.age]
type = "age"
recipients = ["$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"]

[secrets]
EOF

	# Add some test secrets
	echo "secret123" | fnox set TEST_SECRET --provider age
	echo "password456" | fnox set TEST_PASSWORD --provider age
}

teardown() {
	# Clean up test directory
	if [ -n "$TEST_DIR" ] && [ -d "$TEST_DIR" ]; then
		rm -rf "$TEST_DIR"
	fi
}

@test "edit command with non-interactive editor (modify secret)" {
	# Create a Python script that modifies a secret
	cat >"$TEST_DIR/test-editor.py" <<'EDITOR_SCRIPT'
#!/usr/bin/env python3
import sys
import re

with open(sys.argv[1], 'r') as f:
    content = f.read()

# Replace TEST_SECRET value with new plaintext
# The temporary file should have plaintext values
# Note: inline table format is "KEY= { ... }" with no space before =
content = re.sub(
    r'TEST_SECRET= \{ provider = "age", value = "[^"]*" \}',
    r'TEST_SECRET= { provider = "age", value = "newsecret789" }',
    content
)

with open(sys.argv[1], 'w') as f:
    f.write(content)
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.py"

	# Set the test editor
	export EDITOR="$TEST_DIR/test-editor.py"

	# Run edit command
	run fnox edit
	assert_success

	# Verify the secret was changed and re-encrypted
	run fnox get TEST_SECRET
	assert_success
	assert_output "newsecret789"
}

@test "edit command preserves unchanged secrets" {
	skip "Debugging - need to check why edit breaks the config"

	# Get original values before edit
	original_secret=$(fnox get TEST_SECRET)
	original_password=$(fnox get TEST_PASSWORD)

	echo "Original TEST_SECRET: $original_secret" >&3
	echo "Original TEST_PASSWORD: $original_password" >&3

	# Show config before edit
	echo "Config before edit:" >&3
	cat fnox.toml >&3

	# Create a script that doesn't change anything (just exits)
	cat >"$TEST_DIR/test-editor.sh" <<'EDITOR_SCRIPT'
#!/bin/bash
# This script does nothing - just exits
echo "Editor called with file: $1" >&2
cat "$1" >&2
exit 0
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.sh"

	# Set the test editor
	export EDITOR="$TEST_DIR/test-editor.sh"

	# Run edit command
	run fnox edit
	echo "Edit command output: $output" >&3
	assert_success

	# Show config after edit
	echo "Config after edit:" >&3
	cat fnox.toml >&3

	# Verify secrets are unchanged
	run fnox get TEST_SECRET
	echo "TEST_SECRET after edit: $output" >&3
	assert_success
	assert_output "$original_secret"

	run fnox get TEST_PASSWORD
	echo "TEST_PASSWORD after edit: $output" >&3
	assert_success
	assert_output "$original_password"
}

@test "edit command decrypts secrets in temporary file" {
	# Create a script that captures the decrypted content
	# Use double quotes to allow $TEST_DIR to be expanded
	cat >"$TEST_DIR/test-editor.sh" <<EDITOR_SCRIPT
#!/bin/bash
# Capture the decrypted content
cp "\$1" "$TEST_DIR/decrypted-content.txt"
exit 0
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.sh"

	# Set the test editor
	export EDITOR="$TEST_DIR/test-editor.sh"

	# Run edit command
	run fnox edit
	assert_success

	# Verify the temporary file contained plaintext secrets
	assert [ -f "$TEST_DIR/decrypted-content.txt" ]

	# The decrypted file should contain the plaintext values
	run grep -q "secret123" "$TEST_DIR/decrypted-content.txt"
	assert_success

	run grep -q "password456" "$TEST_DIR/decrypted-content.txt"
	assert_success
}

@test "edit command handles editor failure" {
	# Create a script that fails
	cat >"$TEST_DIR/test-editor.sh" <<'EDITOR_SCRIPT'
#!/bin/bash
exit 1
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.sh"

	# Set the test editor
	export EDITOR="$TEST_DIR/test-editor.sh"

	# Run edit command - should fail
	run fnox edit
	assert_failure
}

@test "edit command works with multiple secrets" {
	# Add more secrets
	echo "value1" | fnox set SECRET1 --provider age
	echo "value2" | fnox set SECRET2 --provider age
	echo "value3" | fnox set SECRET3 --provider age

	# Create a script that modifies multiple secrets
	# Note: inline table format is "KEY= { ... }" with no space before =
	cat >"$TEST_DIR/test-editor.sh" <<'EDITOR_SCRIPT'
#!/bin/bash
sed -i.bak 's/SECRET1= { provider = "age", value = "[^"]*" }/SECRET1= { provider = "age", value = "modified1" }/' "$1"
sed -i.bak 's/SECRET2= { provider = "age", value = "[^"]*" }/SECRET2= { provider = "age", value = "modified2" }/' "$1"
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.sh"

	# Set the test editor
	export EDITOR="$TEST_DIR/test-editor.sh"

	# Run edit command
	run fnox edit
	assert_success

	# Verify secrets were updated correctly
	run fnox get SECRET1
	assert_success
	assert_output "modified1"

	run fnox get SECRET2
	assert_success
	assert_output "modified2"

	# SECRET3 should be unchanged
	run fnox get SECRET3
	assert_success
	assert_output "value3"
}

@test "edit command: create, edit, and remove encrypted secrets" {
	# Setup: Start with one existing secret
	echo "original-value" | fnox set EXISTING_SECRET --provider age

	# Create an editor script that:
	# 1. Creates a new secret (NEW_SECRET)
	# 2. Edits the existing secret (EXISTING_SECRET)
	# 3. Removes TEST_SECRET (from setup)
	cat >"$TEST_DIR/test-editor.py" <<'EDITOR_SCRIPT'
#!/usr/bin/env python3
import sys
import re

with open(sys.argv[1], 'r') as f:
    content = f.read()

# 1. Edit existing secret - change EXISTING_SECRET value
content = re.sub(
    r'EXISTING_SECRET= \{ provider = "age", value = "[^"]*" \}',
    r'EXISTING_SECRET= { provider = "age", value = "edited-value" }',
    content
)

# 2. Add a new secret - append to the [secrets] section
# Find the end of the secrets section and add new secret
if '[secrets]' in content:
    # Add new secret after [secrets] section
    content = re.sub(
        r'(\[secrets\]\n)',
        r'\1NEW_SECRET= { provider = "age", value = "new-secret-value" }\n',
        content
    )

# 3. Remove TEST_SECRET - delete the line
content = re.sub(
    r'TEST_SECRET= \{[^}]*\}\n',
    '',
    content
)

with open(sys.argv[1], 'w') as f:
    f.write(content)
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.py"

	export EDITOR="$TEST_DIR/test-editor.py"

	# Run edit command
	run fnox edit
	assert_success

	# Verify: NEW_SECRET was created and encrypted
	run fnox get NEW_SECRET
	assert_success
	assert_output "new-secret-value"

	# Verify: EXISTING_SECRET was edited and re-encrypted
	run fnox get EXISTING_SECRET
	assert_success
	assert_output "edited-value"

	# Verify: TEST_SECRET was removed (should fail)
	run fnox get TEST_SECRET
	assert_failure
}

@test "edit command: create, edit, and remove keychain secrets" {
	skip_unless_keychain_tests
	# Skip if keychain is not available (CI environments)
	if ! command -v security &>/dev/null && ! command -v secret-tool &>/dev/null; then
		skip "Keychain/secret-tool not available"
	fi

	# Add keychain provider to config
	cat >>fnox.toml <<EOF

[providers.keychain]
type = "keychain"
service = "fnox-test"
prefix = "test-$$/"
EOF

	# Setup: Create initial keychain secrets. A keychain CLI can be present in
	# headless CI while its backing keychain is still unavailable.
	run fnox set KC_EXISTING "kc-original" --provider keychain
	if [ "$status" -ne 0 ] && [[ "$output" == *"User interaction is"* ]] && [[ "$output" == *"not allowed"* ]]; then
		skip "Keychain not accessible in this environment"
	fi
	assert_success
	echo "kc-to-delete" | fnox set KC_DELETE --provider keychain

	# Verify setup
	run fnox get KC_EXISTING
	if [ "$status" -ne 0 ]; then
		skip "Keychain not accessible in this environment"
	fi

	# Create an editor script that:
	# 1. Creates a new keychain secret
	# 2. Edits existing keychain secret
	# 3. Removes a keychain secret
	cat >"$TEST_DIR/test-editor.py" <<'EDITOR_SCRIPT'
#!/usr/bin/env python3
import sys
import re

with open(sys.argv[1], 'r') as f:
    content = f.read()

# 1. Edit existing keychain secret
content = re.sub(
    r'KC_EXISTING= \{ provider = "keychain", value = "[^"]*" \}',
    r'KC_EXISTING= { provider = "keychain", value = "kc-edited" }',
    content
)

# 2. Add new keychain secret
if '[secrets]' in content:
    content = re.sub(
        r'(\[secrets\]\n)',
        r'\1KC_NEW= { provider = "keychain", value = "kc-new-value" }\n',
        content
    )

# 3. Remove KC_DELETE secret
content = re.sub(
    r'KC_DELETE= \{[^}]*\}\n',
    '',
    content
)

with open(sys.argv[1], 'w') as f:
    f.write(content)
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.py"

	export EDITOR="$TEST_DIR/test-editor.py"

	# Run edit command
	run fnox edit
	assert_success

	# Verify: KC_NEW was created in keychain
	run fnox get KC_NEW
	assert_success
	assert_output "kc-new-value"

	# Verify: KC_EXISTING was edited in keychain
	run fnox get KC_EXISTING
	assert_success
	assert_output "kc-edited"

	# Verify: KC_DELETE was removed (should fail)
	run fnox get KC_DELETE
	assert_failure

	# Cleanup: manually remove keychain entries
	if command -v security &>/dev/null; then
		# macOS keychain
		security delete-generic-password -s "fnox-test" -a "test-$$/KC_NEW" 2>/dev/null || true
		security delete-generic-password -s "fnox-test" -a "test-$$/KC_EXISTING" 2>/dev/null || true
	elif command -v secret-tool &>/dev/null; then
		# Linux secret-service
		secret-tool clear service "fnox-test" account "test-$$/KC_NEW" 2>/dev/null || true
		secret-tool clear service "fnox-test" account "test-$$/KC_EXISTING" 2>/dev/null || true
	fi
}

@test "edit command persists default_provider and provider changes (issue #118)" {
	# Create an editor script that adds default_provider
	cat >"$TEST_DIR/test-editor.py" <<'EDITOR_SCRIPT'
#!/usr/bin/env python3
import sys

with open(sys.argv[1], 'r') as f:
    content = f.read()

# Add default_provider at the top (after the header comments)
if 'default_provider' not in content:
    # Find where [providers.age] starts and add default_provider before it
    content = content.replace('[providers.age]', 'default_provider = "age"\n\n[providers.age]')

with open(sys.argv[1], 'w') as f:
    f.write(content)
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.py"

	export EDITOR="$TEST_DIR/test-editor.py"

	# Run edit command
	run fnox edit
	assert_success

	# Verify default_provider was persisted in the config file
	run grep 'default_provider = "age"' fnox.toml
	assert_success
}

@test "edit command preserves comments added during edit" {
	# Create an editor script that adds a comment
	cat >"$TEST_DIR/test-editor.py" <<'EDITOR_SCRIPT'
#!/usr/bin/env python3
import sys

with open(sys.argv[1], 'r') as f:
    content = f.read()

# Add a custom comment before the [providers.age] section
content = content.replace('[providers.age]', '# My custom comment\n[providers.age]')

with open(sys.argv[1], 'w') as f:
    f.write(content)
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.py"

	export EDITOR="$TEST_DIR/test-editor.py"

	# Run edit command
	run fnox edit
	assert_success

	# Verify the custom comment was preserved
	run grep '# My custom comment' fnox.toml
	assert_success
}

@test "edit command respects provider removal from existing secret" {
	# Setup: Create a config with default_provider and a secret with explicit provider
	cat >fnox.toml <<EOF
default_provider = "age"

[providers.age]
type = "age"
recipients = ["$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"]

[secrets]
EOF

	# Add a secret with explicit provider
	echo "mysecret" | fnox set MY_SECRET --provider age

	# Verify the secret has explicit provider
	run grep 'provider = "age"' fnox.toml
	assert_success

	# Create an editor script that removes the provider field from the secret
	cat >"$TEST_DIR/test-editor.py" <<'EDITOR_SCRIPT'
#!/usr/bin/env python3
import sys
import re

with open(sys.argv[1], 'r') as f:
    content = f.read()

# Change from { provider = "age", value = "..." } to just { value = "..." }
# This simulates the user removing the explicit provider
content = re.sub(
    r'MY_SECRET= \{ provider = "age", value = "([^"]*)" \}',
    r'MY_SECRET= { value = "\1" }',
    content
)

with open(sys.argv[1], 'w') as f:
    f.write(content)
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.py"

	export EDITOR="$TEST_DIR/test-editor.py"

	# Run edit command
	run fnox edit
	assert_success

	# The secret should still work (using default provider)
	run fnox get MY_SECRET
	assert_success
	assert_output "mysecret"

	# The config should no longer have explicit provider for MY_SECRET
	# (it should use default_provider instead)
	run grep 'MY_SECRET.*provider = "age"' fnox.toml
	assert_failure "Provider field should have been removed"
}

@test "edit command recognizes new providers added during edit (issue #118)" {
	# Start with a config that only has age provider
	# Create an editor script that adds a new plain provider and uses it for a secret
	cat >"$TEST_DIR/test-editor.py" <<'EDITOR_SCRIPT'
#!/usr/bin/env python3
import sys
import re

with open(sys.argv[1], 'r') as f:
    content = f.read()

# Add a new plain provider before [secrets]
# This is safer than trying to insert after [providers.age]
content = content.replace(
    '[secrets]',
    '[providers.plain]\ntype = "plain"\n\n[secrets]'
)

# Add a new secret that uses the newly added plain provider
content = re.sub(
    r'(\[secrets\]\n)',
    r'\1PLAIN_SECRET= { provider = "plain", value = "my-plain-value" }\n',
    content
)

with open(sys.argv[1], 'w') as f:
    f.write(content)
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.py"

	export EDITOR="$TEST_DIR/test-editor.py"

	# Run edit command
	run fnox edit
	assert_success

	# Verify the new provider was recognized and the secret works
	run fnox get PLAIN_SECRET
	assert_success
	assert_output "my-plain-value"

	# Verify the provider was persisted in the config
	run grep '\[providers.plain\]' fnox.toml
	assert_success
}

@test "edit command: move secret to new profile section (issue #105)" {
	# Setup: Start with a secret in the default [secrets] section
	echo "my-secret-value" | fnox set MY_SECRET --provider age

	# Verify initial state
	run fnox get MY_SECRET
	assert_success
	assert_output "my-secret-value"

	# Show initial config
	echo "Initial config:" >&3
	cat fnox.toml >&3

	# Create an editor script that:
	# 1. Creates a new [profiles.production] section
	# 2. Moves MY_SECRET from [secrets] to [profiles.production.secrets]
	cat >"$TEST_DIR/test-editor.py" <<'EDITOR_SCRIPT'
#!/usr/bin/env python3
import sys
import re

with open(sys.argv[1], 'r') as f:
    content = f.read()

# Extract the MY_SECRET line from [secrets]
secret_match = re.search(r'MY_SECRET= \{ provider = "age", value = "([^"]*)" \}', content)
if secret_match:
    secret_value = secret_match.group(1)

    # Remove MY_SECRET from [secrets] section
    content = re.sub(
        r'MY_SECRET= \{[^}]*\}\n',
        '',
        content
    )

    # Add new [profiles.production] section with the secret
    # Add it after the [secrets] section
    profile_section = f'''
[profiles.production]

[profiles.production.secrets]
MY_SECRET= {{ provider = "age", value = "{secret_value}" }}
'''
    content = content.rstrip() + profile_section + '\n'

with open(sys.argv[1], 'w') as f:
    f.write(content)
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/test-editor.py"

	export EDITOR="$TEST_DIR/test-editor.py"

	# Run edit command
	run fnox edit
	echo "Edit output: $output" >&3
	assert_success

	# Show config after edit
	echo "Config after edit:" >&3
	cat fnox.toml >&3

	# Verify: MY_SECRET should no longer be in default profile
	run fnox get MY_SECRET
	echo "Getting MY_SECRET from default profile: status=$status output=$output" >&3
	assert_failure

	# Verify: MY_SECRET should now be in production profile
	run fnox get MY_SECRET --profile production
	echo "Getting MY_SECRET from production profile: status=$status output=$output" >&3
	assert_success
	assert_output "my-secret-value"

	# Verify the config file actually contains the production profile
	run grep -q '\[profiles.production\]' fnox.toml
	assert_success "Config should contain [profiles.production] section"

	run grep -q '\[profiles.production.secrets\]' fnox.toml
	assert_success "Config should contain [profiles.production.secrets] section"
}

@test "edit re-encrypts secrets when the provider comes from an import" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	cat >age.toml <<EOT
[providers.age]
type = "age"
recipients = ["$recipient"]
EOT
	printf 'import = ["age.toml"]\n\n[secrets]\n' >fnox.toml
	printf 'line one' | fnox set V --provider age
	run fnox get V
	assert_success
	assert_output "line one"

	printf '#!/bin/sh\nsed -i.bak "s/one/ONE/" "$1"\n' >editor.sh
	chmod +x editor.sh
	EDITOR=./editor.sh run fnox edit
	assert_success

	run grep -c 'line ONE' fnox.toml
	assert_output "0"
	run fnox get V
	assert_success
	assert_output "line ONE"
}

@test "edit does not encrypt with a provider removed in the editor" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	cat >fnox.toml <<EOT
default_provider = "age"

[providers.age]
type = "age"
recipients = ["$recipient"]

[providers.plain]
type = "plain"

[secrets]
EOT
	cat >editor.sh <<'EOT'
#!/bin/sh
printf '[providers.plain]\ntype = "plain"\n\n[secrets]\nNEW = { value = "hello" }\n' >"$1"
EOT
	chmod +x editor.sh
	EDITOR=./editor.sh run fnox edit
	assert_success
	run fnox get NEW
	assert_success
	assert_output "hello"
}

@test "edit re-encrypts with a provider from the global config" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	export FNOX_CONFIG_DIR="$TEST_DIR/global"
	mkdir -p "$FNOX_CONFIG_DIR"
	cat >"$FNOX_CONFIG_DIR/config.toml" <<EOT
[providers.age]
type = "age"
recipients = ["$recipient"]
EOT
	printf '[secrets]\n' >fnox.toml
	printf 'line one' | fnox set V --provider age
	run fnox get V
	assert_success
	assert_output "line one"

	printf '#!/bin/sh\nsed -i.bak "s/one/ONE/" "$1"\n' >editor.sh
	chmod +x editor.sh
	EDITOR=./editor.sh run fnox edit
	assert_success

	run grep -c 'line ONE' fnox.toml
	assert_output "0"
	run fnox get V
	assert_success
	assert_output "line ONE"
}

@test "edit does not encrypt with a provider from an import removed in the editor" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	cat >age.toml <<EOT
[providers.age]
type = "age"
recipients = ["$recipient"]
EOT
	printf 'import = ["age.toml"]\n\n[providers.plain]\ntype = "plain"\n\n[secrets]\nV = { provider = "plain", value = "x" }\n' >fnox.toml
	cat >editor.sh <<'EOT'
#!/bin/sh
printf '[providers.plain]\ntype = "plain"\n\n[secrets]\nV = { provider = "age", value = "changed" }\n' >"$1"
EOT
	chmod +x editor.sh
	EDITOR=./editor.sh run fnox edit
	assert_failure
	run grep -c 'changed' fnox.toml
	assert_output "0"
}

@test "edit uses the default provider inherited from the global config" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	export FNOX_CONFIG_DIR="$TEST_DIR/global"
	mkdir -p "$FNOX_CONFIG_DIR"
	cat >"$FNOX_CONFIG_DIR/config.toml" <<EOT
default_provider = "age"

[providers.plain]
type = "plain"
EOT
	cat >fnox.toml <<EOT
[providers.age]
type = "age"
recipients = ["$recipient"]

[secrets]
EOT
	printf 'line one' | fnox set V --provider age
	# Drop the explicit provider so editing V must fall back to the inherited default
	sed -i.bak 's/provider = "age", //' fnox.toml
	run grep -c 'provider = "age"' fnox.toml
	assert_output "0"
	printf '#!/bin/sh\nsed -i.bak "s/one/ONE/" "$1"\n' >editor.sh
	chmod +x editor.sh
	EDITOR=./editor.sh run fnox edit
	assert_success
	run grep -c 'line ONE' fnox.toml
	assert_output "0"
	run fnox get V
	assert_output "line ONE"
}

@test "edit command accepts an editor command with arguments" {
	cat >"$TEST_DIR/args-editor.sh" <<'EDITOR_SCRIPT'
#!/bin/sh
[ "$1" = "--wait" ] || exit 3
printf '%s\n' '# edited with args' >>"$2"
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/args-editor.sh"

	export EDITOR="$TEST_DIR/args-editor.sh --wait"
	run fnox edit
	assert_success
	run grep -q 'edited with args' fnox.toml
	assert_success
}

@test "edit command skips an empty EDITOR and uses VISUAL" {
	printf '#!/bin/sh\nexit 0\n' >"$TEST_DIR/noop-editor.sh"
	chmod +x "$TEST_DIR/noop-editor.sh"

	export EDITOR=""
	export VISUAL="$TEST_DIR/noop-editor.sh"
	run fnox edit
	assert_success
}

@test "edit KEY opens only that secret's raw value" {
	cat >"$TEST_DIR/key-editor.sh" <<'EDITOR_SCRIPT'
#!/bin/sh
[ "$(cat "$1")" = "secret123" ] || exit 3
printf 'line one\nline two\n' >"$1"
EDITOR_SCRIPT
	chmod +x "$TEST_DIR/key-editor.sh"

	export EDITOR="$TEST_DIR/key-editor.sh"
	run fnox edit TEST_SECRET
	assert_success

	run fnox get TEST_SECRET
	assert_success
	assert_output $'line one\nline two'
	# The other secret is untouched
	run fnox get TEST_PASSWORD
	assert_output "password456"
	# Stays encrypted with its provider
	run grep -q 'line one' fnox.toml
	assert_failure
	run grep -q 'TEST_SECRET.*provider = "age"' fnox.toml
	assert_success
}

@test "edit KEY ignores an editor-added trailing newline" {
	printf '#!/bin/sh\nprintf "\\n" >>"$1"\n' >"$TEST_DIR/newline-editor.sh"
	chmod +x "$TEST_DIR/newline-editor.sh"

	before="$(cat fnox.toml)"
	export EDITOR="$TEST_DIR/newline-editor.sh"
	run fnox edit TEST_SECRET
	assert_success
	assert_output --partial "unchanged"
	assert_equal "$(cat fnox.toml)" "$before"
}

@test "edit KEY fails for an unknown secret" {
	export EDITOR=true
	run fnox edit NOPE
	assert_failure
}

@test "edit KEY edits the full value of a secret with json_path" {
	cat >fnox.toml <<EOF2
[providers.plain]
type = "plain"

[secrets]
CREDS = { provider = "plain", value = '{"user":"admin"}', json_path = "user" }
EOF2
	printf '#!/bin/sh\n[ "$(cat "$1")" = %s ] || exit 3\nprintf %s >"$1"\n' "'{\"user\":\"admin\"}'" "'{\"user\":\"alice\"}'" >"$TEST_DIR/json-editor.sh"
	chmod +x "$TEST_DIR/json-editor.sh"

	export EDITOR="$TEST_DIR/json-editor.sh"
	run fnox edit CREDS
	assert_success
	run fnox get CREDS
	assert_output "alice"
}

@test "edit KEY resolves secrets referenced by its default" {
	cat >fnox.toml <<EOF2
[providers.plain]
type = "plain"

[secrets]
BASE = { provider = "plain", value = "base-value" }
DERIVED = { default = "\${BASE}/x" }
EOF2
	printf '#!/bin/sh\n[ "$(cat "$1")" = "base-value/x" ] || exit 3\n' >"$TEST_DIR/ref-editor.sh"
	chmod +x "$TEST_DIR/ref-editor.sh"

	export EDITOR="$TEST_DIR/ref-editor.sh"
	run fnox edit DERIVED
	assert_success
}

@test "edit KEY in a profile keeps settings of an inherited secret" {
	cat >fnox.toml <<EOF2
[providers.plain]
type = "plain"

[secrets]
KEY = { provider = "plain", value = "old", description = "keep me", as_file = true }

[profiles.work]
EOF2
	printf '#!/bin/sh\nprintf new >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"

	export EDITOR="$TEST_DIR/new-editor.sh"
	run fnox -P work edit KEY
	assert_success
	run grep -A4 'profiles.work' fnox.toml
	assert_output --partial 'keep me'
	assert_output --partial 'as_file = true'
}

@test "edit KEY writes to the global config that defines the secret" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	export FNOX_CONFIG_DIR="$TEST_DIR/global"
	mkdir -p "$FNOX_CONFIG_DIR"
	cat >"$FNOX_CONFIG_DIR/config.toml" <<EOT
[providers.age]
type = "age"
recipients = ["$recipient"]

[profiles.work.secrets]
EOT
	printf 'old value' | fnox -P work set WORKRC --provider age --global
	mkdir project
	cd project || exit 1

	printf '#!/bin/sh\nprintf "new value" >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"
	EDITOR="$TEST_DIR/new-editor.sh" run fnox -P work edit WORKRC
	assert_success

	[ ! -e fnox.toml ]
	cd "$TEST_DIR" || exit 1
	run fnox -P work get WORKRC
	assert_success
	assert_output "new value"
}

@test "edit KEY encrypts with the providers of the file that defines the secret" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	other_key="$TEST_DIR/other-key.txt"
	age-keygen -o "$other_key" 2>/dev/null
	other_recipient="$(grep 'public key:' "$other_key" | cut -d: -f2- | xargs)"
	export FNOX_CONFIG_DIR="$TEST_DIR/global"
	mkdir -p "$FNOX_CONFIG_DIR"
	cat >"$FNOX_CONFIG_DIR/config.toml" <<EOT
[providers.age]
type = "age"
recipients = ["$recipient"]

[secrets]
EOT
	printf 'old value' | fnox set SHARED --provider age --global
	mkdir project
	cd project || exit 1
	# The project overrides the provider with recipients that cannot be read elsewhere
	cat >fnox.toml <<EOT
[providers.age]
type = "age"
recipients = ["$other_recipient"]
EOT

	printf '#!/bin/sh\nprintf "new value" >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"
	EDITOR="$TEST_DIR/new-editor.sh" run fnox edit SHARED
	assert_success

	cd "$TEST_DIR" || exit 1
	run fnox get SHARED
	assert_success
	assert_output "new value"
}

@test "edit KEY updates the shared definition of a locally synced secret" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	cat >fnox.toml <<EOT
root = true

[providers.age]
type = "age"
recipients = ["$recipient"]

[providers.source-age]
type = "age"
recipients = ["$recipient"]

[secrets]
EOT
	printf 'old value' | fnox set SYNCED --provider source-age
	run fnox sync -p age --local-file --force
	assert_success

	printf '#!/bin/sh\nprintf "new value" >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"
	EDITOR="$TEST_DIR/new-editor.sh" run fnox edit SYNCED
	assert_success

	# The old cache must not keep shadowing the shared value
	run fnox get SYNCED
	assert_success
	assert_output "new value"
	run grep -c SYNCED fnox.local.toml
	assert_output "0"
	mv fnox.local.toml fnox.local.toml.off
	run fnox get SYNCED
	assert_success
	assert_output "new value"
}

@test "edit KEY with --write-profile leaves the profile file that defines the secret" {
	cat >fnox.toml <<'EOT'
[providers.plain]
type = "plain"

[profiles.dev.secrets]
OTHER = { provider = "plain", value = "x" }
EOT
	cat >fnox.prod.toml <<'EOT'
[secrets]
KEY = { provider = "plain", value = '{"a":"1"}', json_path = "a", description = "keep" }
EOT
	printf '#!/bin/sh\nprintf "{\\"a\\":\\"2\\"}" >"$1"\n' >"$TEST_DIR/json-editor.sh"
	chmod +x "$TEST_DIR/json-editor.sh"

	EDITOR="$TEST_DIR/json-editor.sh" run fnox -P prod -P dev --write-profile dev edit KEY
	assert_success

	run grep -F 'json_path = "a"' fnox.prod.toml
	assert_success
	run grep -F '"a":"1"' fnox.prod.toml
	assert_success
	run grep -A3 'profiles.dev.secrets' fnox.toml
	assert_output --partial '"a":"2"'
}

@test "edit KEY keeps providers from a parent config for a secret in a subdirectory" {
	mkdir app
	cd app || exit 1
	printf '[secrets]\n' >fnox.toml
	printf 'old value' | fnox set NESTED --provider age
	printf '#!/bin/sh\nprintf "new value" >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"

	EDITOR="$TEST_DIR/new-editor.sh" run fnox edit NESTED
	assert_success

	run fnox get NESTED
	assert_success
	assert_output "new value"
	run grep -c 'providers' fnox.toml
	assert_output "0"
}

@test "edit KEY encrypts a parent project's secret with the parent's providers" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	other_key="$TEST_DIR/other-key.txt"
	age-keygen -o "$other_key" 2>/dev/null
	other_recipient="$(grep 'public key:' "$other_key" | cut -d: -f2- | xargs)"
	printf 'old value' | fnox set SHARED --provider age
	mkdir app
	cat >app/fnox.toml <<EOT
[providers.age]
type = "age"
recipients = ["$other_recipient"]
EOT
	cd app || exit 1

	printf '#!/bin/sh\nprintf "new value" >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"
	EDITOR="$TEST_DIR/new-editor.sh" run fnox edit SHARED
	assert_success

	cd "$TEST_DIR" || exit 1
	run grep -c "$other_recipient" fnox.toml
	assert_output "0"
	run fnox get SHARED
	assert_success
	assert_output "new value"
}

@test "edit KEY writes to a parent project's profile file for its profile" {
	cat >fnox.toml <<'EOT'
[providers.plain]
type = "plain"
EOT
	cat >fnox.prod.toml <<'EOT'
[secrets]
KEY = { provider = "plain", value = "old" }
EOT
	mkdir app
	printf '[secrets]\n' >app/fnox.toml
	cd app || exit 1

	printf '#!/bin/sh\nprintf new >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"
	EDITOR="$TEST_DIR/new-editor.sh" run fnox -P prod edit KEY
	assert_success

	[ ! -e fnox.prod.toml ]
	run grep -F 'value = "new"' ../fnox.prod.toml
	assert_success
}

@test "edit KEY with an explicit config keeps that file's loading rules" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	other_key="$TEST_DIR/other-key.txt"
	age-keygen -o "$other_key" 2>/dev/null
	other_recipient="$(grep 'public key:' "$other_key" | cut -d: -f2- | xargs)"
	printf 'old value' | fnox set SHARED --provider age
	# A local override in the project that an explicit -c read does not load
	cat >fnox.local.toml <<EOT
[providers.age]
type = "age"
recipients = ["$other_recipient"]
EOT
	mkdir app
	cd app || exit 1

	printf '#!/bin/sh\nprintf "new value" >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"
	EDITOR="$TEST_DIR/new-editor.sh" run fnox -c "$TEST_DIR/fnox.toml" edit SHARED
	assert_success

	run grep -c "$other_recipient" ../fnox.toml
	assert_output "0"
	run fnox -c "$TEST_DIR/fnox.toml" get SHARED
	assert_success
	assert_output "new value"
}

@test "edit KEY in a profile drops the inherited sync cache that would shadow its value" {
	recipient="$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"
	cat >fnox.toml <<EOT
root = true

[providers.age]
type = "age"
recipients = ["$recipient"]

[providers.source-age]
type = "age"
recipients = ["$recipient"]

[secrets]

[profiles.work]
EOT
	printf 'old value' | fnox set SYNCED --provider source-age
	run fnox sync -p age --local-file --force
	assert_success

	printf '#!/bin/sh\nprintf "new value" >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"
	EDITOR="$TEST_DIR/new-editor.sh" run fnox -P work edit SYNCED
	assert_success

	# The default profile's cache would still shadow the work profile's value
	run fnox -P work get SYNCED
	assert_output "new value"
	# The default profile's shared value is unchanged and still resolves
	run fnox get SYNCED
	assert_output "old value"
}

@test "edit KEY encrypts a parent profile file's secret with the parent's providers" {
	other_key="$TEST_DIR/other-key.txt"
	age-keygen -o "$other_key" 2>/dev/null
	other_recipient="$(grep 'public key:' "$other_key" | cut -d: -f2- | xargs)"
	printf '[secrets]\n' >fnox.prod.toml
	printf 'old value' | fnox -P prod set SHARED --provider age
	mkdir app
	cat >app/fnox.toml <<EOT
[providers.age]
type = "age"
recipients = ["$other_recipient"]
EOT
	cd app || exit 1

	printf '#!/bin/sh\nprintf "new value" >"$1"\n' >"$TEST_DIR/new-editor.sh"
	chmod +x "$TEST_DIR/new-editor.sh"
	EDITOR="$TEST_DIR/new-editor.sh" run fnox -P prod edit SHARED
	assert_success

	cd "$TEST_DIR" || exit 1
	run fnox -P prod get SHARED
	assert_success
	assert_output "new value"
}

# A root config whose secrets a no-op `fnox edit` must leave alone
write_plain_config() {
	cat >fnox.toml <<'EOT'
root = true

[providers.plain]
type = "plain"

[secrets]
EOT
	cat >>fnox.toml
}

assert_edit_leaves_file_unchanged() {
	cp fnox.toml fnox.toml.orig
	EDITOR=true run fnox edit "$@"
	assert_success
	run diff fnox.toml.orig fnox.toml
	assert_success
}

@test "edit keeps the stored value of a secret that a local file gives only a default" {
	write_plain_config <<'EOT'
TOKEN = { provider = "plain", value = "stored" }
EOT
	printf '[secrets]\nTOKEN = { default = "local-default" }\n' >fnox.local.toml

	assert_edit_leaves_file_unchanged
}

@test "edit keeps stored values that a local file overrides, in every profile" {
	write_plain_config <<'EOT'
TOKEN = { provider = "plain", value = "stored" }

[secrets.TABLE]
provider = "plain"
value = "stored-table"

[profiles.prod.secrets]
TOKEN = { provider = "plain", value = "stored-prod" }
EOT
	cat >fnox.local.toml <<'EOT'
[secrets]
TOKEN = { provider = "plain", value = "local" }
TABLE = { default = "local-default" }

[profiles.prod.secrets]
TOKEN = { provider = "plain", value = "local-prod" }
EOT

	assert_edit_leaves_file_unchanged
}

@test "edit does not store the default of a secret without a value" {
	write_plain_config <<'EOT'
ONLY_DEFAULT = { default = "fallback" }
WITH_PROVIDER = { provider = "plain", default = "other" }

[secrets.TABLE]
default = "table-default"
EOT

	assert_edit_leaves_file_unchanged
}

@test "edit stores a value added to a secret that only had a default" {
	write_plain_config <<'EOT'
ONLY_DEFAULT = { default = "fallback" }
EOT
	cat >"$TEST_DIR/editor.sh" <<'EOT'
#!/bin/sh
sed 's/default = "fallback"/default = "fallback", provider = "plain", value = "added"/' "$1" >"$1.new" && cat "$1.new" >"$1"
rm "$1.new"
EOT
	chmod +x "$TEST_DIR/editor.sh"

	EDITOR="$TEST_DIR/editor.sh" run fnox edit
	assert_success
	run fnox get ONLY_DEFAULT
	assert_success
	assert_output "added"
}

@test "edit leaves a stored value that does not resolve under --if-missing warn" {
	write_plain_config <<'EOT'
BROKEN = { provider = "missing", value = "stored" }
EOT

	assert_edit_leaves_file_unchanged --if-missing warn
}

@test "edit leaves an overridden secret alone when the override replaces its provider" {
	write_plain_config <<'EOT'
TOKEN = { provider = "plain", value = "stored" }

[profiles.prod.secrets]
TOKEN = { provider = "plain", value = "stored-prod" }
EOT
	cat >fnox.local.toml <<EOT
[providers.plain]
type = "age"
recipients = ["$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"]

[secrets]
TOKEN = { default = "local-default" }

[profiles.prod.providers.plain]
type = "age"
recipients = ["$(grep 'public key:' "$AGE_KEY_FILE" | cut -d: -f2- | xargs)"]

[profiles.prod.secrets]
TOKEN = { default = "local-default" }
EOT

	assert_edit_leaves_file_unchanged
}

# Run `fnox edit` with the given `sed` script applied, and expect a refusal
assert_edit_refuses() {
	cp fnox.toml fnox.toml.orig
	printf '%s\n' "$1" >"$TEST_DIR/script.sed"
	printf '#!/bin/sh\nsed -f "%s/script.sed" "$1" >"$1.new" && cat "$1.new" >"$1"\n' "$TEST_DIR" >"$TEST_DIR/editor.sh"
	chmod +x "$TEST_DIR/editor.sh"

	EDITOR="$TEST_DIR/editor.sh" run fnox edit
	assert_failure
	assert_output --partial "Cannot change the value or provider of secret 'TOKEN'"
	run diff fnox.toml.orig fnox.toml
	assert_success
}

write_overridden_config() {
	write_plain_config
	printf '[secrets]\nTOKEN = { default = "local-default" }\n' >fnox.local.toml
}

@test "edit refuses to change the value of an overridden secret" {
	write_overridden_config <<'EOT'
TOKEN = { provider = "plain", value = "stored" }
EOT
	assert_edit_refuses 's/"stored"/"changed"/'
}

@test "edit refuses to change the provider of an overridden secret" {
	write_overridden_config <<'EOT'
TOKEN = { value = "stored" }
EOT
	assert_edit_refuses 's/{ value/{ provider = "plain", value/'
}

@test "edit refuses to remove or add the value of an overridden secret" {
	write_overridden_config <<'EOT'
TOKEN = { provider = "plain", value = "stored" }
EOT
	assert_edit_refuses 's/, value = "stored"//'

	write_overridden_config <<'EOT'
TOKEN = { default = "shared" }
EOT
	assert_edit_refuses 's/"shared"/"shared", value = "added"/'
}

@test "edit refuses to add a provider to an overridden secret without a value" {
	write_overridden_config <<'EOT'
TOKEN = { default = "shared" }
EOT
	assert_edit_refuses 's/"shared"/"shared", provider = "plain"/'
}

@test "edit saves other changes to a file with an overridden secret" {
	write_overridden_config <<'EOT'
TOKEN = { provider = "plain", value = "stored" }
OTHER = { provider = "plain", value = "before" }
EOT
	printf '#!/bin/sh\nsed -e \047s/"before"/"after"/\047 -e \047s/value = "stored"/value = "stored", description = "d"/\047 "$1" >"$1.new" && cat "$1.new" >"$1"\n' >"$TEST_DIR/editor.sh"
	chmod +x "$TEST_DIR/editor.sh"

	EDITOR="$TEST_DIR/editor.sh" run fnox edit
	assert_success
	run grep 'value = "stored", description = "d"' fnox.toml
	assert_success
	run grep 'value = "after"' fnox.toml
	assert_success
}

@test "edit shows and saves the full value of a secret with json_path" {
	cat >fnox.toml <<'TOML'
root = true

[providers.plain]
type = "plain"

[secrets]
CREDS = { provider = "plain", value = '{"user":"admin","password":"keep"}', json_path = "user" }
TOML
	cat >"$TEST_DIR/full-editor.sh" <<'SH'
#!/usr/bin/env bash
sed 's/admin/alice/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_DIR/full-editor.sh"

	EDITOR="$TEST_DIR/full-editor.sh" VISUAL="" run fnox edit
	assert_success
	run fnox get CREDS
	assert_output "alice"
	run cat fnox.toml
	assert_output --partial '"password":"keep"'
	assert_output --partial 'json_path = "user"'
}

@test "edit opens a secret whose json_path selection fails" {
	cat >fnox.toml <<'TOML'
root = true

[providers.plain]
type = "plain"

[secrets]
CREDS = { provider = "plain", value = '{"name":"admin"}', json_path = "user" }
TOML
	cat >"$TEST_DIR/repair-editor.sh" <<'SH'
#!/usr/bin/env bash
sed 's/"name"/"user"/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_DIR/repair-editor.sh"

	EDITOR="$TEST_DIR/repair-editor.sh" VISUAL="" run fnox edit
	assert_success
	run fnox get CREDS
	assert_output "admin"
}

# Usage: write_synced <live password> <cached password>
write_synced() {
	cat >fnox.toml <<TOML
root = true

[providers.plain]
type = "plain"

[secrets]
CREDS = { provider = "plain", value = '{"user":"admin","pw":"$1"}', json_path = "user", sync = { provider = "plain", value = '{"user":"admin","pw":"$2"}' } }
TOML
	cat >"$TEST_DIR/user-editor.sh" <<'SH'
#!/usr/bin/env bash
sed 's/admin/alice/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_DIR/user-editor.sh"
}

@test "edit does not save a change made to an outdated sync cache" {
	write_synced new old
	cp fnox.toml before.toml

	EDITOR="$TEST_DIR/user-editor.sh" VISUAL="" run fnox edit
	assert_failure
	assert_output --partial "out of date"
	run diff before.toml fnox.toml
	assert_success
}

@test "edit drops the sync cache of a secret it changes" {
	write_synced same same

	EDITOR="$TEST_DIR/user-editor.sh" VISUAL="" run fnox edit
	assert_success
	run fnox get CREDS
	assert_output "alice"
	run grep -F '"pw":"same"' fnox.toml
	assert_success
	refute_output --partial "sync"
}

@test "edit can repair default_provider and change a synced secret at once" {
	write_synced same same
	sed -e 's/^root = true/&\ndefault_provider = "missing"/' -e 's/CREDS = { provider = "plain", /CREDS = { /' fnox.toml >new.toml
	mv new.toml fnox.toml
	echo 'default_provider = "plain"' >fnox.local.toml
	cat >"$TEST_DIR/user-editor.sh" <<'SH'
#!/usr/bin/env bash
sed -e 's/admin/alice/' -e 's/"missing"/"plain"/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH

	EDITOR="$TEST_DIR/user-editor.sh" VISUAL="" run fnox edit
	assert_success
	rm fnox.local.toml
	run fnox get CREDS
	assert_output "alice"
}

@test "edit opens a profile whose default references a global secret" {
	write_plain_config <<'EOT'
DEMO_HOST = { provider = "plain", value = "example.test" }

[profiles.dev.secrets]
URL = { default = "https://${DEMO_HOST}" }
EOT

	assert_edit_leaves_file_unchanged
	assert_edit_leaves_file_unchanged -P dev
}

@test "edit opens a profile whose default references an inherited secret" {
	write_plain_config <<'EOT'

[profiles.base.secrets]
DEMO_HOST = { provider = "plain", value = "example.test" }
DEMO_ORIGIN = { default = "https://${DEMO_HOST}" }

[profiles.dev]
inherits = ["base"]

[profiles.dev.secrets]
URL = { default = "${DEMO_ORIGIN}/path" }
EOT

	assert_edit_leaves_file_unchanged
	assert_edit_leaves_file_unchanged -P dev
}

@test "edit saves a global secret that a profile default references" {
	write_plain_config <<'EOT'
DEMO_HOST = { provider = "plain", value = "example.test" }

[profiles.dev.secrets]
URL = { default = "https://${DEMO_HOST}" }
TOKEN = { provider = "plain", value = "dev-token" }
EOT
	cat >"$TEST_DIR/host-editor.sh" <<'SH'
#!/usr/bin/env bash
cp "$1" "$TEST_DIR/shown.toml"
sed 's/example\.test/changed.test/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_DIR/host-editor.sh"
	export TEST_DIR

	EDITOR="$TEST_DIR/host-editor.sh" VISUAL="" run fnox edit
	assert_success
	# The default is shown as written, not as the value it resolves to
	run grep -F 'URL = { default = "https://${DEMO_HOST}" }' "$TEST_DIR/shown.toml"
	assert_success
	run fnox -P dev get URL
	assert_output "https://changed.test"
	run fnox -P dev get TOKEN
	assert_output "dev-token"
}

@test "edit --no-defaults leaves out global secrets as get does" {
	write_plain_config <<'EOT'
DEMO_HOST = { provider = "plain", value = "example.test" }

[profiles.dev.secrets]
URL = { default = "https://${DEMO_HOST}" }
EOT

	run fnox -P dev --no-defaults get URL
	assert_failure
	assert_output --partial "references undefined secret"
	EDITOR=true run fnox -P dev --no-defaults edit
	assert_failure
	assert_output --partial "references undefined secret"
}

@test "edit still fails when a profile default references an undefined secret" {
	write_plain_config <<'EOT'

[profiles.dev.secrets]
URL = { default = "https://${DEMO_HOST}" }
EOT

	EDITOR=true run fnox edit
	assert_failure
	assert_output --partial "references undefined secret"
	assert_output --partial "DEMO_HOST"
}

@test "edit opens a config with an invalid secret name so it can be renamed" {
	write_plain_config <<'EOT'
my-secret = { provider = "plain", value = "stored" }
DEMO_HOST = { provider = "plain", value = "example.test" }

[profiles.dev.secrets]
URL = { default = "https://${DEMO_HOST}" }
EOT
	cat >"$TEST_DIR/rename-editor.sh" <<'SH'
#!/usr/bin/env bash
sed 's/my-secret/MY_SECRET/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_DIR/rename-editor.sh"

	EDITOR="$TEST_DIR/rename-editor.sh" VISUAL="" run fnox edit
	assert_success
	run fnox get MY_SECRET
	assert_success
	assert_output "stored"
}

@test "edit ignores a broken inherited secret that only an unused default references" {
	write_plain_config <<'EOT'

[providers.other]
type = "plain"

[profiles.base.secrets]
HOST = { provider = "other", value = "example.test" }

[profiles.dev]
inherits = ["base"]

[profiles.dev.providers.other]
type = "age"
recipients = []

[profiles.dev.secrets]
TOKEN = { provider = "plain", value = "stored", default = "${HOST}" }
EOT

	# HOST does not resolve in this profile
	run fnox -P dev --if-missing error get HOST
	assert_failure
	assert_edit_leaves_file_unchanged
}

@test "edit saves with the credentials that opening resolved for the profile" {
	write_plain_config <<'EOT'
HOST = { default = "global" }
KEEPASS_PASSWORD = { default = "${HOST}" }

[providers.kp]
type = "keepass"
database = "child.kdbx"

[profiles.child.secrets]
HOST = { default = "child" }
EOT
	unset KEEPASS_PASSWORD FNOX_KEEPASS_PASSWORD
	printf 'before' | KEEPASS_PASSWORD=child fnox -P child set ENTRY --provider kp
	cat >"$TEST_DIR/entry-editor.sh" <<'SH'
#!/usr/bin/env bash
sed 's/value = "before"/value = "after"/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_DIR/entry-editor.sh"

	EDITOR="$TEST_DIR/entry-editor.sh" VISUAL="" run fnox edit
	assert_success
	run fnox -P child get ENTRY
	assert_success
	assert_output "after"
}

@test "edit uses a fallback that references a global secret when the provider fails" {
	write_plain_config <<'EOT'
HOST = { provider = "plain", value = "example.test" }

[providers.kp]
type = "keepass"
database = "missing.kdbx"

[profiles.dev.secrets]
TOKEN = { provider = "kp", value = "entry", default = "${HOST}" }
EOT
	export KEEPASS_PASSWORD=unused

	run fnox -P dev --if-missing error get TOKEN
	assert_success
	assert_output --partial "example.test"
	assert_edit_leaves_file_unchanged
}

@test "edit decrypts and keeps secrets under quoted TOML names" {
	for profile in demo demo-prod demo.prod; do
		echo "value-$profile" | fnox -P "$profile" set TOKEN --provider age
	done
	# Quote every name, including those that TOML allows bare
	sed -e 's/^\[profiles\.demo\.secrets\]/[profiles."demo".secrets]/' \
		-e 's/^\[profiles\.demo-prod\.secrets\]/[profiles."demo-prod".secrets]/' \
		-e 's/^TEST_SECRET *=/"TEST_SECRET" =/' fnox.toml >new.toml
	mv new.toml fnox.toml
	run grep -cE '^(\[profiles\."(demo|demo-prod|demo\.prod)"\.secrets\]|"TEST_SECRET" =)' fnox.toml
	assert_output "4"
	cp fnox.toml before.toml
	cat >"$TEST_DIR/user-editor.sh" <<SH
#!/usr/bin/env bash
cp "\$1" "$TEST_DIR/shown.toml"
SH
	chmod +x "$TEST_DIR/user-editor.sh"

	EDITOR="$TEST_DIR/user-editor.sh" VISUAL="" run fnox edit
	assert_success
	run cat shown.toml
	for value in value-demo value-demo-prod value-demo.prod secret123; do
		assert_output --partial "\"$value\""
	done
	run diff before.toml fnox.toml
	assert_success
}

@test "edit saves a changed secret in a quoted TOML profile name" {
	echo "old-value" | fnox -P demo.prod set TOKEN --provider age
	echo "kept-value" | fnox -P demo.prod set OTHER --provider age
	other="$(grep '^OTHER' fnox.toml)"
	cat >"$TEST_DIR/user-editor.sh" <<'SH'
#!/usr/bin/env bash
sed -e 's/old-value/new-value/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_DIR/user-editor.sh"

	EDITOR="$TEST_DIR/user-editor.sh" VISUAL="" run fnox edit
	assert_success
	run fnox -P demo.prod get TOKEN
	assert_output "new-value"
	run grep '^OTHER' fnox.toml
	assert_output "$other"
}

@test "edit opens when an unused fallback makes a cycle with an inherited credential" {
	write_plain_config <<'EOT'
TOKEN = { default = "stored" }
KEEPASS_PASSWORD = { default = "${TOKEN}" }

[providers.kp]
type = "keepass"
database = "dev.kdbx"

[profiles.dev.secrets]
TOKEN = { provider = "plain", value = "stored", default = "${KEEPASS_PASSWORD}" }
EOT
	unset KEEPASS_PASSWORD FNOX_KEEPASS_PASSWORD
	printf 'entry' | KEEPASS_PASSWORD=stored fnox -P dev set ENTRY --provider kp

	assert_edit_leaves_file_unchanged
}

@test "edit opens when a profile default references a json_path selection of a variable" {
	write_plain_config <<'EOT'
CREDS_PASSWORD = { json_path = "pw" }

[profiles.dev.secrets]
TOKEN = { default = "${CREDS_PASSWORD}" }
EOT
	export CREDS_PASSWORD='{"pw":"password"}'

	run fnox -P dev get TOKEN
	assert_success
	assert_output "password"
	assert_edit_leaves_file_unchanged
}

@test "edit opens a json_path entry whose provider reads a json_path credential" {
	write_plain_config <<'EOT'
KEEPASS_PASSWORD = { json_path = "pw" }

[providers.kp]
type = "keepass"
database = "dev.kdbx"

[profiles.dev.secrets]
EOT
	unset FNOX_KEEPASS_PASSWORD
	for name in ENTRY OTHER; do
		printf '{"user":"alice","id":"%s"}' "$name" | KEEPASS_PASSWORD=password fnox -P dev set "$name" --provider kp --json-path user
	done
	export KEEPASS_PASSWORD='{"pw":"password"}'
	cat >"$TEST_DIR/show-editor.sh" <<SH
#!/usr/bin/env bash
cp "\$1" "$TEST_DIR/shown.toml"
SH
	chmod +x "$TEST_DIR/show-editor.sh"

	run fnox -P dev get ENTRY
	assert_success
	assert_output "alice"
	EDITOR="$TEST_DIR/show-editor.sh" VISUAL="" run fnox edit
	assert_success
	run cat shown.toml
	assert_output --partial '{"user":"alice","id":"ENTRY"}'
	assert_output --partial '{"user":"alice","id":"OTHER"}'
}
