#!/usr/bin/env bats

setup() {
	load 'test_helper/common_setup'
	_common_setup
}

teardown() {
	_common_teardown
}

# The date N days from today (negative for the past), as YYYY-MM-DD
days_from_today() {
	local n=$1
	[[ $n == -* ]] || n="+$n"
	date -d "$n days" +%F 2>/dev/null || date -v"$n"d +%F
}

write_config() {
	cat >"${FNOX_CONFIG_FILE:-fnox.toml}" <<EOF
root = true
$1

[providers.plain]
type = "plain"

[secrets]
$2
EOF
}

@test "fnox check fails on an expired secret that is required" {
	write_config 'if_missing = "error"' \
		"GITHUB_TOKEN = { provider = \"plain\", value = \"x\", url = \"https://github.com/settings/tokens\", expires = $(days_from_today -3) }"

	assert_fnox_failure check
	assert_output --partial "Secret 'GITHUB_TOKEN' expired 3 days ago"
	assert_output --partial "create a new value at https://github.com/settings/tokens"
	assert_output --partial "fnox set GITHUB_TOKEN --open --expires <date>"
}

@test "fnox check warns about an expired secret that is not required" {
	write_config '' \
		"TOKEN = { provider = \"plain\", value = \"x\", expires = \"$(days_from_today -1)\" }"

	assert_fnox_success check
	assert_output --partial "Secret 'TOKEN' expired yesterday"
	assert_output --partial "store a new value with \`fnox set TOKEN\`"

	assert_fnox_failure check --strict
}

@test "expiry warnings use renew for stored secrets with token settings" {
	local extra_url command
	for extra_url in '' ', url = "https://example.com/manage"'; do
		write_config '' \
			"TOKEN = { provider = \"plain\", value = \"synthetic-value\", expires = $(days_from_today -1), renew = { type = \"github\", name = \"Example token\" }$extra_url }"
		for command in check list; do
			assert_fnox_success "$command"
			assert_output --partial 'renew it with `fnox renew TOKEN`'
			refute_output --partial 'fnox set TOKEN'
			refute_output --partial 'create a new value at https://example.com/manage'
		done
	done
}

@test "revocation reminders keep management links for renewal-only secrets" {
	write_config '' 'TOKEN = { provider = "plain", value = "synthetic-value", revoke_old = true, renew = { type = "github", name = "Example token" } }'
	local command
	for command in check list; do
		assert_fnox_success "$command"
		assert_output --partial "revoke it at https://github.com/settings/personal-access-tokens, then run"
		assert_output --partial 'fnox renew TOKEN --revoked'
	done
}

@test "expiry warnings explain unsupported renewal paths instead of suggesting renew" {
	local fields expected command
	local cases=(
		'provider = "plain", value = "synthetic", sync = { provider = "plain", value = "cached" }|store the new value with `fnox set TOKEN`, then sync again'
		'provider = "plain", value = "synthetic", read_only = true|it is read-only, so renew it where it is managed'
		'provider = "plain", value = "synthetic", read_only = true, sync = { provider = "plain", value = "cached" }|it is read-only, so renew it where it is managed'
		'provider = "plain", value = '\''{"key":"synthetic"}'\'', json_path = "key"|change that part with `fnox edit TOKEN`'
		'provider = "plain", value = "synthetic", line = 1|change that part with `fnox edit TOKEN`'
		'default = "synthetic"|change it there'
	)
	local entry
	for entry in "${cases[@]}"; do
		fields=${entry%|*}
		expected=${entry##*|}
		write_config '' \
			"TOKEN = { $fields, expires = $(days_from_today -1), renew = { type = \"github\", name = \"Example token\" } }"
		for command in check list; do
			assert_fnox_success "$command"
			assert_output --partial "$expected"
			refute_output --partial 'renew it with `fnox renew TOKEN`'
			if [[ $expected == *'fnox set TOKEN'* ]]; then
				assert_output --partial 'create a new value at https://github.com/settings/personal-access-tokens/new?name=Example+token'
				refute_output --partial -- '--open'
			fi
		done
	done
}

@test "revocation reminders prefer an explicit URL to the service management page" {
	write_config '' 'TOKEN = { provider = "plain", value = "synthetic-value", url = "https://example.com/manage", revoke_old = true, renew = { type = "github", name = "Example token" } }'
	local command
	for command in check list; do
		assert_fnox_success "$command"
		assert_output --partial 'revoke it at https://example.com/manage, then run'
		refute_output --partial 'revoke it at https://github.com/'
	done
}

@test "manual R2 expiry warnings include the token settings for every unsupported entry type" {
	local fields command
	local cases=(
		'provider = "plain", value = "synthetic", sync = { provider = "plain", value = "cached" }'
		'provider = "plain", value = "synthetic", read_only = true'
		'provider = "plain", value = '\''{"key":"synthetic"}'\'', json_path = "key"'
		'provider = "plain", value = "synthetic", line = 1'
		'default = "synthetic"'
	)
	for fields in "${cases[@]}"; do
		write_config '' \
			"TOKEN = { $fields, expires = $(days_from_today -1), renew = { type = \"cloudflare-r2\", name = \"Example storage\", bucket = \"example-assets\", permission = \"object-read-write\", ttl_days = 90 } }"
		for command in check list; do
			assert_fnox_success "$command"
			assert_output --partial 'create a new value at https://dash.cloudflare.com/?to=%2F%3Aaccount%2Fr2%2Fapi-tokens%2Fcreate&type=account'
			assert_output --partial 'Fill in the R2 account token form manually:'
			assert_output --partial 'Name: Example storage'
			assert_output --partial 'Permission: Object Read & Write'
			assert_output --partial 'Apply to specific buckets only: example-assets'
			assert_output --partial 'TTL: 90 days'
			refute_output --partial 'renew it with `fnox renew TOKEN`'
			refute_output --partial -- '--open'
		done
	done
}

@test "manual expiry warnings retain legacy URLs without suggesting set --open" {
	local fields command
	local cases=(
		'provider = "plain", value = "synthetic", read_only = true'
		'provider = "plain", value = '\''{"key":"synthetic"}'\'', json_path = "key"'
		'provider = "plain", value = "synthetic", line = 1'
		'default = "synthetic"'
	)
	for fields in "${cases[@]}"; do
		write_config '' \
			"TOKEN = { $fields, expires = $(days_from_today -1), url = \"https://example.com/create\" }"
		for command in check list; do
			assert_fnox_success "$command"
			assert_output --partial 'create a new value at https://example.com/create;'
			refute_output --partial -- '--open'
			refute_output --partial 'renew it with `fnox renew TOKEN`'
		done
	done
}

@test "fnox check warns within the warning window and not before it" {
	write_config '' \
		"SOON = { provider = \"plain\", value = \"x\", expires = $(days_from_today 5) }
LATER = { provider = \"plain\", value = \"y\", expires = $(days_from_today 30) }"

	assert_fnox_success check
	assert_output --partial "Secret 'SOON' expires in 5 days"
	refute_output --partial "LATER"
}

@test "expires_warn_days changes the warning window" {
	write_config 'expires_warn_days = 3' \
		"SOON = { provider = \"plain\", value = \"x\", expires = $(days_from_today 5) }
TODAY = { provider = \"plain\", value = \"y\", expires = $(days_from_today 0) }"

	assert_fnox_success check
	refute_output --partial "SOON"
	assert_output --partial "Secret 'TODAY' expires today"
}

@test "a secret's expires_warn_days replaces the config's" {
	write_config 'expires_warn_days = 3' \
		"EARLY = { provider = \"plain\", value = \"x\", expires = $(days_from_today 300), expires_warn_days = 365 }
OTHER = { provider = \"plain\", value = \"y\", expires = $(days_from_today 5) }
NEVER_EARLY = { provider = \"plain\", value = \"z\", expires = $(days_from_today 1), expires_warn_days = 0 }"

	assert_fnox_success check
	assert_output --partial "Secret 'EARLY' expires in 300 days"
	refute_output --partial "OTHER"
	refute_output --partial "NEVER_EARLY"

	run "$FNOX_BIN" list
	assert_success
	assert_output --partial "$(days_from_today 300) (in 300 days)"
}

@test "fnox set keeps a secret's expires_warn_days" {
	write_config '' \
		"TOKEN = { provider = \"plain\", value = \"x\", expires = $(days_from_today 100), expires_warn_days = 200 }"

	assert_fnox_success set TOKEN new-value </dev/null
	assert_output --partial "TOKEN still records expires"
	run cat "${FNOX_CONFIG_FILE:-fnox.toml}"
	assert_output --partial "expires_warn_days = 200"
	assert_output --partial "new-value"
}

@test "fnox list --due shows only due secrets, soonest first" {
	write_config '' \
		"SOON = { provider = \"plain\", value = \"x\", expires = $(days_from_today 5) }
LATER = { provider = \"plain\", value = \"y\", expires = $(days_from_today 30) }
NO_DATE = { provider = \"plain\", value = \"z\" }
OLD = { provider = \"plain\", value = \"w\", expires = $(days_from_today -2) }"

	run "$FNOX_BIN" list --due
	assert_success
	refute_output --partial "LATER"
	refute_output --partial "NO_DATE"
	assert_line --index 1 --partial "OLD"
	assert_line --index 2 --partial "SOON"
}

@test "fnox list --due says when nothing is due" {
	write_config '' 'TOKEN = { provider = "plain", value = "x", expires = 2099-01-01 }'

	assert_fnox_success list --due
	assert_output "No secrets are due in profiles 'default'"
}

@test "fnox list --due --values resolves only what it shows" {
	write_config '' \
		"DUE = { default = \"value-of-\${BASE}\", expires = $(days_from_today 1) }
BASE = { provider = \"plain\", value = \"base\" }
BROKEN = { provider = \"missing\", value = \"x\", if_missing = \"error\" }"

	run "$FNOX_BIN" list --due --values
	assert_success
	assert_output --partial "value-of-base"
	refute_output --partial "BROKEN"
}

@test "fnox check accepts secrets that only record where they are used" {
	cat >"$FNOX_CONFIG_FILE" <<EOF
[secrets]
API_KEY = { url = "https://example.com/keys", expires = 2099-01-01 }
EOF

	# An explicit path skips the parent directories, so the config stays non-root
	assert_fnox_success -c "$FNOX_CONFIG_FILE" check --strict
	assert_output --partial "Found 1 secret(s)"
	assert_output --partial "Configuration is healthy"
}

@test "fnox check asks a profile for a provider only when its secrets need one" {
	cat >"$FNOX_CONFIG_FILE" <<EOF
[profiles.dev.secrets]
API_KEY = { url = "https://example.com/keys", expires = 2099-01-01 }
EOF

	assert_fnox_success -c "$FNOX_CONFIG_FILE" -P dev check --strict
	assert_output --partial "Configuration is healthy"

	# A top-level secret that the profile inherits needs one too
	printf '[secrets]\nOTHER = { value = "x" }\n' >>"$FNOX_CONFIG_FILE"
	assert_fnox_failure -c "$FNOX_CONFIG_FILE" -P dev check
	assert_output --partial "Profile 'dev' has no providers configured"
	assert_fnox_failure -c "$FNOX_CONFIG_FILE" -P dev --no-defaults check
	assert_output --partial "Profile 'dev' has no providers configured"
}

@test "fnox check still asks for a provider when a secret has a value" {
	cat >"$FNOX_CONFIG_FILE" <<EOF
[secrets]
API_KEY = { url = "https://example.com/keys", expires = 2099-01-01 }
OTHER = { value = "x" }
EOF

	assert_fnox_failure -c "$FNOX_CONFIG_FILE" check
	assert_output --partial "No providers configured"
}

@test "fnox list shows the expires date and warns when it is due" {
	write_config '' \
		"OLD = { provider = \"plain\", value = \"x\", expires = $(days_from_today -2) }
NEW = { provider = \"plain\", value = \"y\", expires = 2099-01-01 }"

	run "$FNOX_BIN" list
	assert_success
	assert_output --partial "Expires"
	assert_output --partial "$(days_from_today -2) (expired)"
	assert_output --partial "2099-01-01"
	assert_output --partial "warning: Secret 'OLD' expired 2 days ago"
	refute_output --partial "warning: Secret 'NEW'"
}

@test "fnox list hides the Expires column when no secret has a date" {
	write_config '' 'TOKEN = { provider = "plain", value = "x" }'

	assert_fnox_success list
	refute_output --partial "Expires"
}

@test "fnox set --expires records the date" {
	echo "root = true" >"${FNOX_CONFIG_FILE:-fnox.toml}"

	assert_fnox_success set GITHUB_TOKEN --expires 2027-03-01 </dev/null
	run grep 'expires = 2027-03-01' "${FNOX_CONFIG_FILE:-fnox.toml}"
	assert_success
}

@test "fnox set --expires rejects a date it cannot read" {
	echo "root = true" >"${FNOX_CONFIG_FILE:-fnox.toml}"

	assert_fnox_failure set GITHUB_TOKEN --expires 2027-13-01 </dev/null
	assert_output --partial "expires must be a date such as 2027-03-01"
}

@test "a new value for a due secret asks for its new date" {
	write_config '' \
		"TOKEN = { provider = \"plain\", value = \"x\", expires = $(days_from_today -1) }"

	assert_fnox_success set TOKEN new-value </dev/null
	assert_output --partial "TOKEN still records expires = $(days_from_today -1) from the old value"

	assert_fnox_success set TOKEN newer-value --expires 2099-01-01 </dev/null
	refute_output --partial "still records expires"
}

@test "the reminder for a due secret names the profile that was written" {
	cat >"${FNOX_CONFIG_FILE:-fnox.toml}" <<EOF
root = true

[providers.plain]
type = "plain"

[profiles.production.secrets]
TOKEN = { provider = "plain", value = "x", expires = $(days_from_today -1) }
EOF

	assert_fnox_success -P production set TOKEN new-value </dev/null
	assert_output --partial "\`fnox -P production set TOKEN --expires <date>\`"
}

@test "the reminder selects the default profile when FNOX_PROFILE names another" {
	write_config '' \
		"TOKEN = { provider = \"plain\", value = \"x\", expires = $(days_from_today -1) }"

	FNOX_PROFILE=staging assert_fnox_success -P default set TOKEN new-value </dev/null
	assert_output --partial "\`fnox -P default set TOKEN --expires <date>\`"
}

@test "config with an expires that is not a date is rejected" {
	write_config '' 'TOKEN = { provider = "plain", value = "x", expires = 2027-03-01T10:00:00 }'

	assert_fnox_failure list
	assert_output --partial "expires must be a date such as 2027-03-01"
}
