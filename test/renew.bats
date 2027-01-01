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
	export BROWSER_LOG="$BATS_TEST_TMPDIR/browser.log"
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
	cat >"$STUB_DIR/xdg-open" <<'STUB'
#!/bin/sh
printf '%s|%s\n' "$#" "$1" >>"$BROWSER_LOG"
STUB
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

@test "renew opens each distinct page once even for nonadjacent secrets" {
	local url='https://example.com/tokens?name=Deploy%20bot&scope=read%2Bwrite#new'
	write_config "ACCESS_KEY = { url = \"$url\" }
OTHER_KEY = { url = \"https://example.org/tokens\" }
SECRET_KEY = { url = \"$url\" }"
	cp fnox.toml before.toml

	# Decline every manual renewal: no values, dates or targets change.
	run in_terminal renew ACCESS_KEY OTHER_KEY SECRET_KEY -- "n" "n" "n"
	assert_success
	assert_equal "$(cat "$BROWSER_LOG")" "1|$url
1|https://example.org/tokens"
	cmp fnox.toml before.toml
	[ ! -e "$STUB_LOG" ]
}

@test "renew builds GitHub links and keeps renewal settings after writing a date" {
	write_config 'TOKEN = { renew = { type = "github", name = "Deploy bot", expires_in = 30, permissions = { contents = "read" } } }'

	run in_terminal renew TOKEN --expires 2099-01-01 -- "y"
	assert_success
	assert_equal "$(cat "$BROWSER_LOG")" '1|https://github.com/settings/personal-access-tokens/new?name=Deploy+bot&expires_in=30&contents=read'
	run cat fnox.toml
	assert_output --partial 'expires = 2099-01-01'
	assert_output --partial 'type = "github"'
	assert_output --partial 'contents = "read"'
	assert_fnox_success renew TOKEN --dry-run
	[ ! -e "$STUB_LOG" ]
}

@test "renew shows R2 settings as manual instructions and opens the shared account form once" {
	write_config 'ACCESS_KEY = { renew = { type = "cloudflare-r2", name = "Example storage", bucket = "example-assets", permission = "object-read-write", ttl_days = 90 } }
SECRET_KEY = { renew = { type = "cloudflare-r2", name = "Example storage", bucket = "example-assets", permission = "object-read-write", ttl_days = 90 } }'

	run in_terminal renew ACCESS_KEY SECRET_KEY -- "n" "n"
	assert_success
	assert_output --partial 'Fill in the R2 account token form manually:'
	assert_output --partial 'Name: Example storage'
	assert_output --partial 'Permission: Object Read & Write'
	assert_output --partial 'Apply to specific buckets only: example-assets'
	assert_output --partial 'TTL: 90 days'
	assert_equal "$(cat "$BROWSER_LOG")" '1|https://dash.cloudflare.com/?to=%2F%3Aaccount%2Fr2%2Fapi-tokens%2Fcreate&type=account'
	[ ! -e "$STUB_LOG" ]
}

@test "renew uses creation settings and keeps the existing URL for revocation" {
	write_config 'TOKEN = { url = "https://example.com/runbook", renew = { type = "github", name = "Example token" } }'
	run in_terminal renew TOKEN -- "n"
	assert_success
	assert_equal "$(cat "$BROWSER_LOG")" '1|https://github.com/settings/personal-access-tokens/new?name=Example+token'
}

@test "renew opens separate forms for different R2 tokens with the same URL" {
	write_config 'ACCESS_KEY = { renew = { type = "cloudflare-r2", name = "Example storage", bucket = "example-assets", permission = "object-read-write", ttl_days = 90 } }
OTHER_TOKEN = { renew = { type = "cloudflare-r2", name = "Other storage", bucket = "example-assets", permission = "object-read-write", ttl_days = 90 } }
SECRET_KEY = { renew = { type = "cloudflare-r2", name = "Example storage", bucket = "example-assets", permission = "object-read-write", ttl_days = 90 } }'
	run in_terminal renew ACCESS_KEY OTHER_TOKEN SECRET_KEY -- "n" "n" "n"
	assert_success
	local url='https://dash.cloudflare.com/?to=%2F%3Aaccount%2Fr2%2Fapi-tokens%2Fcreate&type=account'
	assert_equal "$(cat "$BROWSER_LOG")" "1|$url
1|$url"
	[ ! -e "$STUB_LOG" ]
}

@test "renew dry-run previews generated links and R2 instructions without opening pages" {
	write_config 'TOKEN = { renew = { type = "cloudflare-r2", name = "Example storage", bucket = "example-assets", permission = "object-read-write", ttl_days = 90 } }'
	assert_fnox_success renew TOKEN --dry-run
	assert_output --partial 'Open: https://dash.cloudflare.com/?to=%2F%3Aaccount%2Fr2%2Fapi-tokens%2Fcreate&type=account'
	assert_output --partial 'Apply to specific buckets only: example-assets'
	assert_output --partial 'TTL: 90 days'
	[ ! -e "$BROWSER_LOG" ]
	[ ! -e "$STUB_LOG" ]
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

# A stub `pass` that keeps each value in a file, so what a read returns shows
# where a write went. PASS_FAIL_ONCE makes the first write fail.
stub_pass() {
	export PASS_DIR="$BATS_TEST_TMPDIR/pass"
	mkdir -p "$PASS_DIR"
	cat >"$STUB_DIR/pass" <<'STUB'
#!/usr/bin/env bash
file="$PASS_DIR/$(printf '%s' "${!#}" | tr / _)"
case "$1" in
show) cat "$file" ;;
insert)
	if [ -n "$PASS_FAIL_ONCE" ] && [ ! -e "$PASS_DIR.failed" ]; then
		touch "$PASS_DIR.failed"
		echo "store is locked" >&2
		exit 1
	fi
	cat >"$file"
	;;
esac
STUB
	chmod +x "$STUB_DIR/pass"
}

write_pass_config() {
	stub_pass
	cat >fnox.toml <<TOML
root = true

[providers.pass]
type = "password-store"
prefix = "dev/"

[secrets]
TOKEN = { provider = "pass", value = "mail", url = "https://example.com" }
$1
TOML
}

@test "renew stores a secret only with the profile that defines it" {
	write_pass_config '
[profiles.prod.secrets]
OWN = { provider = "pass", value = "own" }'
	cp fnox.toml before.toml

	run "$FNOX_BIN" -P prod renew TOKEN --expires 2099-01-01 <<<"new"
	assert_failure
	assert_output --partial "stored by profile 'default'; run \`fnox renew TOKEN\`"
	run diff before.toml fnox.toml
	assert_success
	assert_equal "$(ls "$PASS_DIR")" ""

	run "$FNOX_BIN" -P prod renew OWN --expires 2099-01-01 <<<"new"
	assert_success
	assert_fnox_success -P prod get OWN
	assert_output "new"
}

@test "renew refuses a secret that the current directory reads from another place" {
	write_pass_config ''
	mkdir child
	cat >child/fnox.toml <<'TOML'
[providers.pass]
type = "password-store"
prefix = "child/"
TOML
	cd child

	run "$FNOX_BIN" renew TOKEN --expires 2099-01-01 <<<"new"
	assert_failure
	assert_output --partial "overrides the provider"
	assert_equal "$(ls "$PASS_DIR")" ""
}

@test "renew refuses a secret whose provider means another file or secret here" {
	cat >fnox.toml <<'TOML'
[providers.vault]
type = "keepass"
database = "vault.kdbx"
password = "example"

[providers.pass]
type = "password-store"
store_dir = { secret = "STORE" }

[secrets]
STORE = { default = "${BASE}/store" }
BASE = { default = "one" }
IN_VAULT = { provider = "vault", value = "mail" }
IN_PASS = { provider = "pass", value = "mail" }
TOML
	mkdir same child
	cat >child/fnox.toml <<'TOML'
[providers.vault]
type = "keepass"
database = "vault.kdbx"
password = "example"

[secrets]
BASE = { default = "two" }
TOML
	# The same settings, but the path starts at another directory
	cd child
	for key in IN_VAULT IN_PASS; do
		run "$FNOX_BIN" renew "$key" --dry-run
		assert_failure
		assert_output --partial "overrides the provider"
	done

	# The same reference, and the path in the secret starts at another directory
	cat >fnox.toml <<'TOML'
[providers.pass]
type = "password-store"
store_dir = { secret = "STORE" }
TOML
	run "$FNOX_BIN" renew IN_PASS --dry-run
	assert_failure
	assert_output --partial "overrides the provider"

	# Settings that don't affect the value are no override
	cd ../same
	cat >fnox.toml <<'TOML'
env = false

[secrets]
BASE = { default = "one", description = "Where the store is" }
TOML
	run "$FNOX_BIN" renew IN_PASS --dry-run
	assert_success
	rm fnox.toml

	# A directory that overrides nothing renews both
	for key in IN_VAULT IN_PASS; do
		run "$FNOX_BIN" renew "$key" --dry-run
		assert_success
	done
}

@test "renew stores a secret that a profile file defines" {
	write_pass_config ''
	cat >fnox.prod.toml <<'TOML'
[secrets]
PROD_TOKEN = { provider = "pass", value = "prod_mail" }
TOML

	run "$FNOX_BIN" -P prod renew PROD_TOKEN --expires 2099-01-01 <<<"new"
	assert_success
	run grep PROD_TOKEN fnox.prod.toml
	assert_output --partial "2099-01-01"
	assert_equal "$(cat "$PASS_DIR"/*prod_mail)" "new"
}

@test "renew offers to store a value again when the provider fails" {
	write_pass_config ''

	PASS_FAIL_ONCE=1 run in_terminal renew TOKEN -- "new" "=2099-01-01" "y" "y"
	assert_success
	assert_output --partial "store is locked"
	assert_output --partial "Try to store it again?"
	assert_equal "$(cat "$PASS_DIR/dev_mail")" "new"
	run cat fnox.toml
	assert_output --partial "2099-01-01"
}

@test "renew does not overwrite an entry that changed while it was asking" {
	write_pass_config ''
	# The page opens after fnox has read the config
	cat >"$STUB_DIR/xdg-open" <<'STUB'
#!/bin/sh
sed 's|value = "mail"|value = "moved"|' fnox.toml >edited.toml && mv edited.toml fnox.toml
STUB
	cp "$STUB_DIR/xdg-open" "$STUB_DIR/open"

	run in_terminal renew TOKEN -- "new" "=2099-01-01"
	assert_failure
	assert_output --partial "changed while fnox was asking"
	assert_equal "$(ls "$PASS_DIR")" ""
	run cat fnox.toml
	assert_output --partial 'value = "moved"'
	refute_output --partial "2099-01-01"
}

@test "renew does not wait for input in a terminal without prompts" {
	write_config 'API_KEY = { push = ["gh"] }'

	run in_terminal --non-interactive renew API_KEY --expires 2099-01-01 --
	assert_failure
	assert_output --partial "non-interactive mode"
	[ ! -e "$STUB_LOG" ]
}

@test "reminders name the config file and the profile of the secret" {
	write_config 'API_KEY = { expires = 2020-01-01, revoke_old = true, push = ["gh"] }

[profiles.production]'
	mv fnox.toml custom.toml

	assert_fnox_success -c custom.toml list
	assert_output --partial "\`fnox -c custom.toml renew API_KEY\`"
	assert_output --partial "\`fnox -c custom.toml renew API_KEY --revoked\`"

	mv custom.toml fnox.toml
	FNOX_PROFILE=production run "$FNOX_BIN" -P default check
	assert_output --partial "\`fnox -P default renew API_KEY --revoked\`"
}

@test "renew --revoked also clears the original of a local sync copy" {
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi
	write_pass_config ''
	age-keygen -o key.txt 2>/dev/null
	cat >>fnox.toml <<TOML

[providers.age]
type = "age"
recipients = ["$(grep "public key" key.txt | cut -d' ' -f4)"]
TOML
	FNOX_AGE_KEY=$(grep "AGE-SECRET-KEY" key.txt)
	export FNOX_AGE_KEY
	printf 'old' >"$PASS_DIR/dev_mail"
	run "$FNOX_BIN" renew TOKEN --expires 2099-01-01 <<<"new"
	assert_success
	assert_fnox_success sync --local-file -p age --force
	run cat fnox.local.toml
	assert_output --partial "revoke_old"

	assert_fnox_success renew TOKEN --revoked
	run cat fnox.toml fnox.local.toml
	refute_output --partial "revoke_old"
	assert_fnox_success sync --local-file -p age --force
	run cat fnox.toml fnox.local.toml
	refute_output --partial "revoke_old"
}

@test "renew stops when the provider or a push target changed while it was asking" {
	edit_on_open() {
		printf "#!/bin/sh\nsed '%s' fnox.toml >edited.toml && mv edited.toml fnox.toml\n" "$1" >"$STUB_DIR/xdg-open"
		cp "$STUB_DIR/xdg-open" "$STUB_DIR/open"
	}

	write_pass_config ''
	edit_on_open 's|dev/|other/|'
	run in_terminal renew TOKEN -- "new" "=2099-01-01"
	assert_failure
	assert_output --partial "changed while fnox was asking"
	assert_equal "$(ls "$PASS_DIR")" ""

	write_config 'API_KEY = { url = "https://example.com", push = ["gh"] }'
	edit_on_open 's|\["gh"\]|["gh-prod"]|'
	run in_terminal renew API_KEY -- "new" "=2099-01-01"
	assert_failure
	assert_output --partial "changed while fnox was asking"

	write_config 'API_KEY = { url = "https://example.com", push = ["gh"] }'
	edit_on_open 's|jdx/fnox|jdx/other|'
	run in_terminal renew API_KEY -- "new" "=2099-01-01"
	assert_failure
	assert_output --partial "changed while fnox was asking"
	[ ! -e "$STUB_LOG" ]
	run cat fnox.toml
	refute_output --partial "2099-01-01"
}

@test "renew stops when a secret that the provider uses is overridden while it was asking" {
	write_pass_config ''
	cat >fnox.toml <<'TOML'
[providers.pass]
type = "password-store"
store_dir = { secret = "STORE" }

[secrets]
STORE = { default = "one" }
TOKEN = { provider = "pass", value = "mail", url = "https://example.com" }
TOML
	mkdir child
	cd child
	printf '#!/bin/sh\nprintf "[secrets]\\nSTORE = { default = \\"two\\" }\\n" >fnox.toml\n' >"$STUB_DIR/xdg-open"
	cp "$STUB_DIR/xdg-open" "$STUB_DIR/open"

	run in_terminal renew TOKEN -- "new" "=2099-01-01"
	assert_failure
	assert_output --partial "changed while fnox was asking"
	run cat fnox.toml
	assert_output --partial 'default = "two"'
	assert_equal "$(ls "$PASS_DIR")" ""
}

@test "renew does not push to an old target that changed while the value was stored" {
	write_pass_config ''
	sed -i.bak 's|url = |push = ["gh"], url = |' fnox.toml
	cat >>fnox.toml <<'TOML'

[targets.gh]
type = "github-actions"
repo = "jdx/fnox"
TOML
	# Edits the target as part of the write
	sed -i.bak 's|cat >"$file"|cat >"$file"; sed "s,jdx/fnox,jdx/other," fnox.toml >edited.toml; mv edited.toml fnox.toml|' "$STUB_DIR/pass"

	run "$FNOX_BIN" renew TOKEN --expires 2099-01-01 <<<"new"
	assert_failure
	assert_output --partial 'push the stored value with `fnox push TOKEN`'
	assert_equal "$(cat "$PASS_DIR/dev_mail")" "new"
	[ ! -e "$STUB_LOG" ]

	assert_fnox_success push --force TOKEN
	run cat "$STUB_LOG"
	assert_output --partial "jdx/other"
	assert_output --partial "|new"
}

@test "renew leaves a failed push of a stored value to fnox push" {
	write_pass_config ''
	sed -i.bak 's|url = |push = ["gh"], url = |' fnox.toml
	cat >>fnox.toml <<'TOML'

[targets.gh]
type = "github-actions"
repo = "jdx/fnox"
TOML

	export STUB_FAIL=TOKEN STUB_RECOVERS=1
	run in_terminal renew TOKEN -- "new" "=2099-01-01"
	assert_failure
	refute_output --partial "Try the failed writes again?"
	assert_output --partial 'push the stored value with `fnox push TOKEN`'
	run cat fnox.toml
	assert_output --partial "2099-01-01"
	assert_output --partial "revoke_old = true"

	# It sends what is stored by then
	echo newer >"$PASS_DIR/dev_mail"
	assert_fnox_success push --force TOKEN
	run cat "$STUB_LOG"
	assert_output --partial "|newer"
}

@test "renew does not record a date when the provider changed while the value was stored" {
	write_pass_config ''
	sed -i.bak 's|cat >"$file"|cat >"$file"; sed "s,dev/,other/," fnox.toml >edited.toml; mv edited.toml fnox.toml|' "$STUB_DIR/pass"

	run "$FNOX_BIN" renew TOKEN --expires 2099-01-01 <<<"new"
	assert_failure
	assert_output --partial "changed while fnox was storing it"
	assert_output --partial 'run `fnox renew TOKEN` again'
	run cat fnox.toml
	assert_output --partial "other/"
	refute_output --partial "2099-01-01"
}

@test "renew does not store a value again over an entry edited after a failure" {
	write_pass_config ''
	# Edits the entry as part of the write that fails
	sed -i.bak 's|echo "store is locked" >&2|sed "s/value = .mail./value = \\"moved\\"/" fnox.toml >edited.toml; mv edited.toml fnox.toml|' "$STUB_DIR/pass"

	PASS_FAIL_ONCE=1 run in_terminal renew TOKEN -- "new" "=2099-01-01" "y"
	assert_failure
	assert_output --partial "Try to store it again?"
	assert_output --partial "changed while fnox was asking"
	assert_equal "$(ls "$PASS_DIR")" ""
	run cat fnox.toml
	assert_output --partial 'value = "moved"'
}

@test "renew --revoked leaves a different secret behind a local copy alone" {
	write_pass_config '
[profiles.prod.secrets]
TOKEN = { provider = "pass", value = "prod-mail", revoke_old = true }'
	cat >fnox.local.toml <<'TOML'
[secrets]
TOKEN = { provider = "pass", value = "mail", revoke_old = true, sync = { provider = "pass", value = "mail" } }
TOML

	assert_fnox_success -P prod renew TOKEN --revoked
	run grep -c revoke_old fnox.toml
	assert_output "1"
	run cat fnox.local.toml
	refute_output --partial "revoke_old"
}

@test "renew pushes under another name and retries only that write" {
	cat >fnox.toml <<'TOML'
[targets.gh]
type = "github-actions"
repo = "jdx/fnox"

[secrets]
TOKEN_FNOX = { expires = 2020-01-01, push = ["gh", { target = "gh", name = "TOKEN" }] }
TOML
	export STUB_FAIL="set TOKEN --repo" STUB_RECOVERS=1
	run in_terminal renew TOKEN_FNOX -- "new" "=2099-01-01" "y" "y"
	assert_success
	assert_output --partial "TOKEN_FNOX → gh as TOKEN"
	run cat "$STUB_LOG"
	assert_output "secret set TOKEN_FNOX --repo jdx/fnox|new
secret set TOKEN --repo jdx/fnox|new"
	run cat fnox.toml
	assert_output --partial "2099-01-01"
	assert_output --partial '{ target = "gh", name = "TOKEN" }'
}

@test "renew stops when another secret takes the same name while it asks" {
	cat >fnox.toml <<'TOML'
[targets.gh]
type = "github-actions"
repo = "jdx/fnox"

[secrets]
A = { url = "https://example.com", expires = 2020-01-01, push = [{ target = "gh", name = "TOKEN" }] }
B = { push = [{ target = "gh", name = "OTHER" }] }
TOML
	# Opening the page happens before the value is entered. The new target is
	# another name for the same place.
	cat >"$STUB_DIR/xdg-open" <<'STUB'
#!/bin/sh
sed 's/"gh", name = "OTHER"/"again", name = "TOKEN"/' fnox.toml >edited.toml
printf '[targets.again]\ntype = "github-actions"\nrepo = "jdx/fnox"\n' >>edited.toml
mv edited.toml fnox.toml
STUB
	cp "$STUB_DIR/xdg-open" "$STUB_DIR/open"

	run in_terminal renew A -- "new" "=2099-01-01"
	assert_failure
	assert_output --partial "would both be stored as 'TOKEN'"
	[ ! -e "$STUB_LOG" ]
	run cat fnox.toml
	refute_output --partial "2099-01-01"
}

@test "renew keeps a stored value but does not push it when another secret takes the same name while it is stored" {
	write_pass_config ''
	cat >fnox.toml <<'TOML'
[providers.pass]
type = "password-store"
prefix = "dev/"

[targets.gh]
type = "github-actions"
repo = "jdx/fnox"

[secrets]
A = { provider = "pass", value = "mail", push = [{ target = "gh", name = "TOKEN" }] }
B = { push = [{ target = "gh", name = "OTHER" }] }
TOML
	# Let the provider change the config when it stores the value
	mv "$STUB_DIR/pass" "$STUB_DIR/real-pass"
	cat >"$STUB_DIR/pass" <<'STUB'
#!/bin/sh
sed 's/name = "OTHER"/name = "TOKEN"/' fnox.toml >edited.toml && mv edited.toml fnox.toml
exec "$(dirname "$0")/real-pass" "$@"
STUB
	chmod +x "$STUB_DIR/pass"

	run "$FNOX_BIN" renew A --expires 2099-01-01 <<<"new"
	assert_failure
	assert_output --partial "would both be stored as 'TOKEN'"
	assert_output --partial "\`fnox push A\`"
	[ ! -e "$STUB_LOG" ]
	assert_equal "$(cat "$PASS_DIR/dev_mail")" "new"
	run cat fnox.toml
	assert_output --partial "2099-01-01"
}
