#!/usr/bin/env bats
#
# fnox renew tests
#
# A stub `gh` records its arguments and stdin, so no account is required, and a
# stub browser launcher keeps the tests from opening pages.
#

setup() {
	load 'test_helper/common_setup'
	_common_setup

	STUB_DIR="$BATS_TEST_TMPDIR/stub"
	export STUB_LOG="$BATS_TEST_TMPDIR/stub.log"
	mkdir -p "$STUB_DIR"
	# STUB_FAIL makes calls whose arguments contain it fail
	cat >"$STUB_DIR/gh" <<'STUB'
#!/usr/bin/env bash
if [ -n "$STUB_FAIL" ] && [[ "$*" == *"$STUB_FAIL"* ]]; then
	echo "HTTP 403: refused" >&2
	# STUB_RECOVERS makes only the first such call fail
	[ -z "$STUB_RECOVERS" ] || [ -e "$STUB_LOG.failed" ] || { touch "$STUB_LOG.failed" && exit 1; }
	[ -n "$STUB_RECOVERS" ] || exit 1
fi
printf '%s|%s\n' "$*" "$(cat)" >>"$STUB_LOG"
STUB
	printf '#!/bin/sh\nexit 0\n' >"$STUB_DIR/xdg-open"
	cp "$STUB_DIR/xdg-open" "$STUB_DIR/open"
	chmod +x "$STUB_DIR"/*
	export PATH="$STUB_DIR:$PATH"
}

teardown() {
	_common_teardown
}

days_from_today() {
	local n=$1
	[[ $n == -* ]] || n="+$n"
	date -d "$n days" +%F 2>/dev/null || date -v"$n"d +%F
}

write_config() {
	cat >fnox.toml <<TOML
root = true

[providers.plain]
type = "plain"

[targets.gh]
type = "github-actions"
repo = "jdx/fnox"

[targets.gh-prod]
type = "github-actions"
repo = "jdx/fnox"
environment = "production"

[secrets]
$1
TOML
}

# Run fnox in a pseudo-terminal and type each remaining argument as one answer,
# the next one when fnox has asked again
in_terminal() {
	python3 "$BATS_TEST_DIRNAME/scripts/answer-prompts.py" "$FNOX_BIN" "$@"
}

@test "renew pushes a piped value to every target and keeps no copy" {
	write_config "API_KEY = { expires = $(days_from_today 3), push = [\"gh\", \"gh-prod\"] }"

	run "$FNOX_BIN" renew API_KEY --expires 2099-01-01 <<<"new-s3cret"
	assert_success
	refute_output --partial "new-s3cret"
	assert_output --partial "The old value of 'API_KEY' may still work"

	run cat "$STUB_LOG"
	assert_line --partial "secret set API_KEY"
	assert_line --partial "production"
	assert_equal "$(grep -c '|new-s3cret$' "$STUB_LOG")" 2

	run cat fnox.toml
	refute_output --partial "new-s3cret"
	assert_output --partial "expires = 2099-01-01"
	assert_output --partial "revoke_old = true"
}

@test "renew keeps the lines of a piped value" {
	write_config 'GPG_KEY = { push = ["gh"] }'

	run "$FNOX_BIN" renew GPG_KEY --expires 2099-01-01 < <(printf 'line one\nline two\n')
	assert_success
	run cat "$STUB_LOG"
	assert_output --partial "|line one
line two"
}

@test "renew leaves the date alone when a target refuses the value" {
	write_config "API_KEY = { expires = 2098-01-01, push = [\"gh\", \"gh-prod\"] }"

	STUB_FAIL=production run "$FNOX_BIN" renew API_KEY --expires 2099-01-01 <<<"new-s3cret"
	assert_failure
	assert_output --partial "the date is unchanged"
	assert_output --partial "not fully renewed: API_KEY"
	run cat fnox.toml
	assert_output --partial "expires = 2098-01-01"
	refute_output --partial "revoke_old"
}

@test "renew stores a value that fnox already keeps" {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi
	local keygen_output public_key
	keygen_output=$(age-keygen -o key.txt 2>&1)
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	FNOX_AGE_KEY=$(grep "^AGE-SECRET-KEY" key.txt)
	export FNOX_AGE_KEY
	cat >fnox.toml <<TOML
root = true

[providers.age]
type = "age"
recipients = ["$public_key"]

[targets.gh]
type = "github-actions"
repo = "jdx/fnox"

[secrets]
TOML
	assert_fnox_success set API_KEY old-value --provider age </dev/null
	sed -i.bak 's/^\(API_KEY *= *{\)/\1 push = ["gh"],/' fnox.toml

	run "$FNOX_BIN" renew API_KEY --expires 2099-01-01 <<<"new-s3cret"
	assert_success
	assert_output --partial "API_KEY stored"
	assert_fnox_success get API_KEY
	assert_output "new-s3cret"
	run grep -c '|new-s3cret$' "$STUB_LOG"
	assert_output 1
	run cat fnox.toml
	refute_output --partial "new-s3cret"
	assert_output --partial "expires = 2099-01-01"
}

@test "renew refuses to store a value in plain text" {
	write_config 'API_KEY = { provider = "plain", value = "old" }'

	run "$FNOX_BIN" renew API_KEY --expires 2099-01-01 <<<"new-s3cret"
	assert_failure
	run cat fnox.toml
	refute_output --partial "new-s3cret"
}

@test "renew needs a terminal, or one named secret and a date" {
	write_config "API_KEY = { expires = $(days_from_today 3), push = [\"gh\"] }"

	run "$FNOX_BIN" renew <<<"new-s3cret"
	assert_failure
	assert_output --partial "needs an interactive terminal"

	run "$FNOX_BIN" renew API_KEY <<<"new-s3cret"
	assert_failure
	assert_output --partial "--expires is required"

	run "$FNOX_BIN" renew MISSING --expires 2099-01-01 <<<"new-s3cret"
	assert_failure
	assert_output --partial "secret 'MISSING' is not defined"
	[ ! -e "$STUB_LOG" ]
}

@test "renew --dry-run lists due secrets and their targets" {
	write_config "LATER = { expires = 2099-01-01, push = [\"gh\"] }
API_KEY = { expires = $(days_from_today 3), push = [\"gh-prod\"] }"

	run "$FNOX_BIN" renew --dry-run
	assert_success
	assert_output --partial "API_KEY: expires in 3 days"
	assert_output --partial "API_KEY → gh-prod"
	refute_output --partial "LATER"
}

@test "renew says when nothing is due" {
	write_config 'API_KEY = { expires = 2099-01-01, push = ["gh"] }'

	assert_fnox_success renew
	assert_output "Nothing to renew"
}

@test "renew checks targets before it asks for anything" {
	write_config 'API_KEY = { push = ["nope"] }'

	run "$FNOX_BIN" renew API_KEY --expires 2099-01-01 <<<"new-s3cret"
	assert_failure
	assert_output --partial "pushes to unknown target 'nope'"
}

@test "an old value is reported until it is revoked" {
	write_config 'API_KEY = { url = "https://example.com/keys", expires = 2099-01-01, revoke_old = true, push = ["gh"] }'

	assert_fnox_success check
	assert_output --partial "The old value of 'API_KEY' may still work; revoke it at https://example.com/keys"
	run "$FNOX_BIN" list --due
	assert_success
	assert_output --partial "fnox renew API_KEY --revoked"

	run "$FNOX_BIN" renew API_KEY --expires 2099-02-01 <<<"newer"
	assert_failure
	[ ! -e "$STUB_LOG" ]

	assert_fnox_success renew API_KEY --revoked
	run cat fnox.toml
	refute_output --partial "revoke_old"
	assert_fnox_success list --due
	assert_output --partial "No secrets are due"
}

@test "renew writes to the profile that defines the secret" {
	write_config 'OTHER = { push = ["gh"] }

[profiles.production.secrets]
API_KEY = { expires = 2027-01-01, push = ["gh-prod"] }'

	run "$FNOX_BIN" -P production renew API_KEY --expires 2099-01-01 <<<"new-s3cret"
	assert_success
	assert_output --partial "fnox -P production renew API_KEY --revoked"
	run grep -A1 'profiles.production.secrets' fnox.toml
	assert_output --partial "expires = 2099-01-01"
}

@test "due secrets without a stored value point to renew" {
	write_config "API_KEY = { url = \"https://example.com/keys\", expires = $(days_from_today 3), push = [\"gh\"] }"

	assert_fnox_success check
	assert_output --partial "renew it with \`fnox renew API_KEY\`"
	refute_output --partial "fnox set"
}

@test "renew goes through the due secrets in a terminal" {
	write_config "BY_HAND = { url = \"https://example.com/steps\", expires = $(days_from_today 5) }
API_KEY = { url = \"https://example.com/keys\", expires = $(days_from_today 3), push = [\"gh\"] }
SKIPPED = { expires = $(days_from_today 7), push = [\"gh\"] }"

	# API_KEY: value, suggested date, old one not revoked yet; BY_HAND: done, own
	# date; SKIPPED: no value
	run in_terminal renew -- "new-s3cret" "" "n" "y" "=2099-05-06" ""
	assert_success
	refute_output --partial "new-s3cret"
	assert_output --partial "Renewed 2 secrets"

	run cat "$STUB_LOG"
	assert_output --partial "secret set API_KEY"
	assert_output --partial "|new-s3cret"
	refute_output --partial "SKIPPED"
	run grep API_KEY fnox.toml
	assert_output --partial "revoke_old = true"
	refute_output --partial "expires = $(days_from_today 3)"
	run grep BY_HAND fnox.toml
	assert_output --partial "expires = 2099-05-06"
	refute_output --partial "revoke_old"
	run grep SKIPPED fnox.toml
	assert_output --partial "expires = $(days_from_today 7)"
}

@test "renew can repeat only the writes that failed" {
	write_config "API_KEY = { expires = $(days_from_today 3), push = [\"gh\", \"gh-prod\"] }"

	# Value, date, try again, old one revoked
	export STUB_FAIL=production STUB_RECOVERS=1
	run in_terminal renew -- "new-s3cret" "=2099-05-06" "y" "y"
	assert_success
	assert_output --partial "Renewed 1 secrets"
	assert_equal "$(grep -c '|new-s3cret$' "$STUB_LOG")" 2
	assert_equal "$(grep -c 'production' "$STUB_LOG")" 1
	run cat fnox.toml
	assert_output --partial "expires = 2099-05-06"
	refute_output --partial "revoke_old"
}

@test "renew refuses a pasted value with several lines" {
	write_config "API_KEY = { expires = $(days_from_today 3), push = [\"gh\"] }"
	cp fnox.toml before.toml

	# With and without a line break at the end, and after a blank first line.
	# fnox asks again each time, and an empty answer skips the secret.
	run in_terminal renew -- "$(printf 'line one\rline two')" "$(printf '=one\rtwo\rlast')" "$(printf '=\rtwo')" ""
	assert_success
	assert_equal "$(grep -c 'the prompt takes one line' <<<"$output")" 3
	assert_output --partial "Renewed 0 secrets"

	[ ! -e "$STUB_LOG" ]
	run diff before.toml fnox.toml
	assert_success
}

@test "renew leaves a value that is only a default alone" {
	write_config "MODE = { default = \"old\", expires = $(days_from_today 3), push = [\"gh\"] }"

	assert_fnox_success renew
	assert_output --partial "skipping 'MODE': its value is a plain \`default\`"
	assert_output --partial "Nothing to renew"
	refute_output --partial "No secrets are due"

	run "$FNOX_BIN" renew MODE --expires 2099-01-01 <<<"new"
	assert_failure
	[ ! -e "$STUB_LOG" ]
}

@test "a removed target does not block the question about an old value" {
	write_config 'API_KEY = { expires = 2099-01-01, revoke_old = true, push = ["gone"] }'

	run in_terminal renew -- "y"
	assert_success
	run cat fnox.toml
	refute_output --partial "revoke_old"
}

@test "renew hints name the active profile" {
	write_config 'API_KEY = { push = ["gh"] }

[profiles.production]'

	STUB_FAIL=API_KEY run "$FNOX_BIN" -P production renew API_KEY --expires 2099-01-01 <<<"new"
	assert_failure
	assert_output --partial "run \`fnox -P production renew API_KEY\` again"
}

@test "renew hints work for the default profile while FNOX_PROFILE names another" {
	write_config 'API_KEY = { push = ["gh"] }

[profiles.production]'

	FNOX_PROFILE=production STUB_FAIL=API_KEY run "$FNOX_BIN" -P default renew API_KEY --expires 2099-01-01 <<<"new"
	assert_failure
	assert_output --partial "run \`fnox -P default renew API_KEY\` again"
}

@test "renew suggests recording a date where the secret is defined" {
	write_config 'GPG_KEY = { url = "https://example.com" }

[profiles.production]

[profiles.staging]'

	# Defined in the default profile, whichever profiles are active
	run "$FNOX_BIN" -P production -P staging renew GPG_KEY --expires 2099-01-01 <<<"new"
	assert_failure
	assert_output --partial "record its new date with \`fnox set GPG_KEY --expires 2099-01-01\`"

	assert_fnox_success set GPG_KEY --expires 2099-01-01 </dev/null
	run grep GPG_KEY fnox.toml
	assert_output --partial "2099-01-01"
}
