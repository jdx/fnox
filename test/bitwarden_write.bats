#!/usr/bin/env bats
#
# Bitwarden `writable = true`
#
# Uses a stub `bw` that keeps a vault in a JSON file and logs its arguments, so
# these run without a server and can cover organizations. test/bitwarden.bats
# checks writes against a real vault.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	mkdir -p "$TEST_TEMP_DIR/bin"
	export VAULT="$TEST_TEMP_DIR/vault.json" BW_LOG="$TEST_TEMP_DIR/bw.log"
	cat >"$TEST_TEMP_DIR/bin/bw" <<'STUB'
#!/usr/bin/env bash
set -eo pipefail
echo "$*" >>"$BW_LOG"
save() {
	cat >"$VAULT.new"
	mv "$VAULT.new" "$VAULT"
}
case "$1 $2" in
"sync ") if [ -e "$VAULT.server" ]; then mv "$VAULT.server" "$VAULT"; fi ;;
"list folders") echo '[{"id": "f-prod", "name": "MyApp/Production"}, {"id": null, "name": "No Folder"}]' ;;
"list collections") echo '[{"id": "coll-1", "name": "Team", "organizationId": "org-1"}]' ;;
"list items") cat "$VAULT" ;;
"get item") jq -e --arg id "$3" '.[] | select(.id == $id)' "$VAULT" ;;
"get password") jq -er --arg id "$3" '.[] | select(.id == $id) | .login.password' "$VAULT" ;;
"get username") jq -er --arg id "$3" '.[] | select(.id == $id) | .login.username' "$VAULT" ;;
"create item")
	item=$(base64 --decode)
	touch "$VAULT.received"
	sleep "${STUB_CREATE_SECONDS:-0}"
	# Bounded, so that a failed test leaves nothing running
	for _i in $(seq 300); do
		[ -n "${STUB_CREATE_GATE:-}" ] && [ ! -e "$STUB_CREATE_GATE" ] || break
		sleep 0.1
	done
	jq --argjson item "$item" '. + [$item + {id: "new-\(length)"}]' "$VAULT" | save
	;;
"edit item")
	item=$(base64 --decode)
	jq --arg id "$3" --argjson item "$item" 'map(if .id == $id then $item else . end)' "$VAULT" | save
	;;
*)
	echo "unexpected: $*" >&2
	exit 1
	;;
esac
STUB
	chmod +x "$TEST_TEMP_DIR/bin/bw"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export FNOX_BW_SESSION=test-session
	echo '[]' >"$VAULT"
	: >"$BW_LOG"
}

teardown() {
	_common_teardown
}

# Usage: write_config [provider setting]...
write_config() {
	{
		printf 'root = true\n\n[providers.bw]\ntype = "bitwarden"\n'
		[ $# -eq 0 ] || printf '%s\n' "$@"
	} >fnox.toml
}

@test "bitwarden set creates an item and keeps the value off the command line" {
	write_config 'writable = true'
	run "$FNOX_BIN" set API_TOKEN s3cret-value --provider bw
	assert_success

	run jq -r '.[] | "\(.type) \(.name) \(.login.password) \(.organizationId) \(.folderId)"' "$VAULT"
	assert_output "1 API_TOKEN s3cret-value null null"
	run cat "$BW_LOG"
	assert_output "sync
list items --search API_TOKEN
create item"
	run cat fnox.toml
	assert_output --partial 'value = "API_TOKEN"'
	refute_output --partial "s3cret-value"

	run "$FNOX_BIN" get API_TOKEN
	assert_success
	assert_output "s3cret-value"
}

@test "bitwarden set edits only the item with the exact name" {
	write_config 'writable = true' '[secrets]' 'DB = { provider = "bw", value = "Database" }'
	echo '[{"id": "old", "type": 1, "name": "Database old", "login": {"password": "a"}},
		{"id": "db", "type": 1, "name": "Database", "notes": "keep", "login": {"username": "app", "password": "b"}}]' >"$VAULT"

	run "$FNOX_BIN" set DB new-value
	assert_success
	run jq -c '.' "$VAULT"
	assert_output '[{"id":"old","type":1,"name":"Database old","login":{"password":"a"}},{"id":"db","type":1,"name":"Database","notes":"keep","login":{"username":"app","password":"new-value"}}]'

	run "$FNOX_BIN" get DB
	assert_success
	assert_output "new-value"
}

@test "bitwarden set and get use an item ID inside a folder" {
	id=99ee88d2-6046-4ea7-92c2-acac464b1412
	write_config 'writable = true' 'folder = "MyApp/Production"' '[secrets]' "DB = { provider = \"bw\", value = \"$id\" }"
	echo '[{"id": "'"$id"'", "type": 1, "name": "Database", "folderId": "f-prod", "login": {"password": "old"}}]' >"$VAULT"

	run "$FNOX_BIN" set DB new-value
	assert_success
	: >"$BW_LOG"
	run "$FNOX_BIN" get DB
	assert_success
	assert_output "new-value"
	run cat "$BW_LOG"
	refute_output --partial "--search $id"
}

@test "fnox edit writes to the item that the secret references" {
	write_config 'writable = true' '[secrets]' 'DB = { provider = "bw", value = "Database" }'
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"password": "old-value"}}]' >"$VAULT"
	cat >"$TEST_TEMP_DIR/bin/editor" <<'SH'
#!/usr/bin/env bash
sed 's/old-value/new-value/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_TEMP_DIR/bin/editor"

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -c '.[] | [.name, .login.password]' "$VAULT"
	assert_output '["Database","new-value"]'
	run cat fnox.toml
	assert_output --partial 'value = "Database"'
}

@test "fnox edit does not name an item after the old value when the provider type changes" {
	cat >fnox.toml <<'TOML'
root = true

[providers.store]
type = "plain"

[secrets]
DB = { provider = "store", value = "old-value" }
TOML
	cat >"$TEST_TEMP_DIR/bin/editor" <<'SH'
#!/usr/bin/env bash
cat >"$1" <<'TOML'
root = true

[providers.store]
type = "bitwarden"
writable = true

[secrets]
DB = { provider = "store", value = "new-value" }
TOML
SH
	chmod +x "$TEST_TEMP_DIR/bin/editor"

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -c '.[] | [.name, .login.password]' "$VAULT"
	assert_output '["DB","new-value"]'
	run cat "$BW_LOG"
	refute_output --partial "old-value"
}

@test "fnox edit keeps the reference when another file overrides the provider" {
	write_config 'writable = true' '[secrets]' 'DB = { provider = "bw", value = "Database" }'
	printf '[providers.bw]\ntype = "plain"\n' >fnox.local.toml
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"password": "old-value"}}]' >"$VAULT"
	# The override makes the stored reference the shown value
	cat >"$TEST_TEMP_DIR/bin/editor" <<'SH'
#!/usr/bin/env bash
sed 's/value = "Database"/value = "new-value"/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_TEMP_DIR/bin/editor"

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -c '.[] | [.name, .login.password]' "$VAULT"
	assert_output '["Database","new-value"]'
}

@test "fnox edit gives a provider the selected part of its credentials" {
	write_config 'writable = true' \
		'[providers.plain]' 'type = "plain"' \
		'[secrets]' \
		"BW_SESSION = { provider = \"plain\", value = '{\"session\":\"from-json\"}', json_path = \"session\" }" \
		'DB = { provider = "bw", value = "Database" }'
	unset FNOX_BW_SESSION
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"password": "old-value"}}]' >"$VAULT"
	sed -i.bak 's/^echo "\$\*" .*/echo "$BW_SESSION" >>"$BW_LOG"/' "$TEST_TEMP_DIR/bin/bw"
	cat >"$TEST_TEMP_DIR/bin/editor" <<'SH'
#!/usr/bin/env bash
sed 's/old-value/new-value/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_TEMP_DIR/bin/editor"

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -r '.[].login.password' "$VAULT"
	assert_output "new-value"
	run sort -u "$BW_LOG"
	assert_output "from-json"
}

@test "fnox edit can repair a provider and default_provider that another file overrides" {
	cat >fnox.toml <<'TOML'
default_provider = "missing"
root = true

[providers.bw]
type = "bitwarden"
backend = "rbw"
writable = true

[secrets]
DB = { provider = "bw", value = "Database" }
OTHER = { value = "Other" }
TOML
	printf 'default_provider = "bw"\n\n[providers.bw]\ntype = "plain"\n' >fnox.local.toml
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"password": "old-value"}}]' >"$VAULT"
	cat >"$TEST_TEMP_DIR/bin/editor" <<'SH'
#!/usr/bin/env bash
sed -e 's/"missing"/"bw"/' -e '/^backend/d' -e 's/"Database"/"new-value"/' -e 's/"Other"/"other-value"/' "$1" >"$1.new"
cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_TEMP_DIR/bin/editor"

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -c '.[] | [.name, .login.password]' "$VAULT"
	assert_output '["Database","new-value"]
["OTHER","other-value"]'
}

@test "fnox edit writes with the selected credentials when every secret has a selection" {
	write_config 'writable = true' \
		'[providers.plain]' 'type = "plain"' \
		'[secrets]' \
		'DB = { provider = "bw", value = "Database", json_path = "user" }' \
		"BW_SESSION = { provider = \"plain\", value = '{\"session\":\"from-json\"}', json_path = \"session\" }"
	unset FNOX_BW_SESSION BW_SESSION
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"password": "{\"user\":\"admin\"}"}}]' >"$VAULT"
	sed -i.bak 's/^echo "\$\*" .*/echo "$BW_SESSION" >>"$BW_LOG"/' "$TEST_TEMP_DIR/bin/bw"
	cat >"$TEST_TEMP_DIR/bin/editor" <<'SH'
#!/usr/bin/env bash
sed 's/admin/alice/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
SH
	chmod +x "$TEST_TEMP_DIR/bin/editor"

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -r '.[].login.password' "$VAULT"
	assert_output '{"user":"alice"}'
	run sort -u "$BW_LOG"
	assert_output "from-json"
}

# Usage: write_editor <sed expression>
write_editor() {
	printf '#!/usr/bin/env bash\nsed %q "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"\n' "$1" >"$TEST_TEMP_DIR/bin/editor"
	chmod +x "$TEST_TEMP_DIR/bin/editor"
}

@test "fnox edit syncs the vault before it trusts a sync cache" {
	write_config 'writable = true' '[providers.plain]' 'type = "plain"' '[secrets]' \
		"DB = { provider = \"bw\", value = \"Database\", sync = { provider = \"plain\", value = 'admin old' } }"
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"password": "admin old"}}]' >"$VAULT"
	# Changed on another device
	sed 's/old/new/' "$VAULT" >"$VAULT.server"
	write_editor 's/value = "admin/value = "alice/'

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_failure
	assert_output --partial "out of date"
	run jq -r '.[].login.password' "$VAULT"
	assert_output "admin new"

	sed 's/admin old/admin new/' fnox.toml >new.toml && mv new.toml fnox.toml
	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -r '.[].login.password' "$VAULT"
	assert_output "alice new"
}

@test "fnox edit writes nothing when one of the changes cannot be saved" {
	write_config 'writable = true' '[providers.plain]' 'type = "plain"' '[secrets]' \
		'ONE = { provider = "bw", value = "One", sync = { provider = "plain", value = "admin 1" } }' \
		'TWO = { provider = "bw", value = "Two", sync = { provider = "plain", value = "admin old" } }'
	echo '[{"id": "1", "type": 1, "name": "One", "login": {"password": "admin 1"}},
		{"id": "2", "type": 1, "name": "Two", "login": {"password": "admin new"}}]' >"$VAULT"
	cp "$VAULT" before.json
	write_editor 's/value = "admin/value = "alice/'

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_failure
	assert_output --partial "Cannot save secret 'TWO'"
	run diff before.json "$VAULT"
	assert_success
}

@test "fnox edit refuses two different values for one item" {
	write_config 'writable = true' '[secrets]' \
		'DB_USER = { provider = "bw", value = "Database", json_path = "user" }' \
		'DB_PASS = { provider = "bw", value = "Database", json_path = "pw" }'
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"password": "{\"user\":\"admin\",\"pw\":\"old\"}"}}]' >"$VAULT"
	cp "$VAULT" before.json
	write_editor '/^DB_USER/s/admin/alice/; /^DB_PASS/s/old/new/'

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_failure
	assert_output --partial "Cannot save secrets 'DB_USER' and 'DB_PASS'"
	run diff before.json "$VAULT"
	assert_success

	# The same change in both is fine
	write_editor 's/admin/alice/; s/old/new/'
	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -r '.[].login.password' "$VAULT"
	assert_output '{"user":"alice","pw":"new"}'
}

@test "fnox edit uses the credentials of the profile it saves" {
	write_config 'writable = true' '[providers.plain]' 'type = "plain"' \
		'[secrets]' \
		'BW_SESSION = { provider = "plain", value = "default-session" }' \
		'DB = { provider = "bw", value = "Database", sync = { provider = "plain", value = "admin" } }' \
		'[profiles.dev.secrets]' \
		'BW_SESSION = { provider = "plain", value = "dev-session" }'
	unset FNOX_BW_SESSION BW_SESSION
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"password": "admin"}}]' >"$VAULT"
	sed -i.bak 's/^echo "\$\*" .*/echo "$BW_SESSION" >>"$BW_LOG"/' "$TEST_TEMP_DIR/bin/bw"
	write_editor 's/admin/alice/'

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -r '.[].login.password' "$VAULT"
	assert_output "alice"
	run sort -u "$BW_LOG"
	assert_output "default-session"
}

@test "fnox edit writes with the credentials that the edited profile inherits" {
	write_config 'writable = true' '[providers.plain]' 'type = "plain"' \
		'[profiles.old.secrets]' 'BW_SESSION = { provider = "plain", value = "old-session" }' \
		'[profiles.new.secrets]' 'BW_SESSION = { provider = "plain", value = "new-session" }' \
		'[profiles.dev]' 'inherits = ["old"]' \
		'[profiles.dev.secrets]' 'OTHER = { provider = "plain", value = "x" }'
	unset FNOX_BW_SESSION BW_SESSION
	sed -i.bak 's/^echo "\$\*" .*/echo "$BW_SESSION" >>"$BW_LOG"/' "$TEST_TEMP_DIR/bin/bw"
	write_editor 's/\["old"\]/["new"]/; s/^OTHER.*/DB = { provider = "bw", value = "secret" }/'

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -c '.[] | [.name, .login.password]' "$VAULT"
	assert_output '["DB","secret"]'
	run sort -u "$BW_LOG"
	assert_output "new-session"
}

@test "fnox edit sees that two references name the same field" {
	write_config 'writable = true' '[providers.same]' 'type = "bitwarden"' 'backend = "bw"' \
		'writable = true' 'cache_ttl = "1h"' '[secrets]' \
		'ONE = { provider = "bw", value = "Database" }' \
		'TWO = { provider = "same", value = "Database/password" }' \
		'NAME = { provider = "bw", value = "Database/username" }'
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"username": "admin", "password": "old"}}]' >"$VAULT"
	cp "$VAULT" before.json
	write_editor '/^ONE/s/old/1/; /^TWO/s/old/2/'
	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_failure
	assert_output --partial "Cannot save secrets 'ONE' and 'TWO'"
	run diff before.json "$VAULT"
	assert_success

	# Another field of the same item is no conflict
	write_editor '/^ONE/s/old/1/; s/admin/alice/'
	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -c '.[].login | [.username, .password]' "$VAULT"
	assert_output '["alice","1"]'
}

@test "fnox edit sees that providers with different scopes reach the same item" {
	id=11111111-2222-4333-8444-555555555555
	write_config 'writable = true' '[providers.prod]' 'type = "bitwarden"' 'folder = "MyApp/Production"' \
		'writable = true' '[secrets]' \
		'ONE = { provider = "bw", value = "Database" }' \
		'TWO = { provider = "prod", value = "Database" }' \
		"THREE = { provider = \"bw\", value = \"$id\" }"
	jq -n --arg id "$id" '[{id: $id, type: 1, name: "Database", folderId: "f-prod", login: {password: "old"}}]' >"$VAULT"
	cp "$VAULT" before.json
	for other in TWO THREE; do
		write_editor "/^ONE/s/old/1/; /^$other/s/old/2/"
		EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
		assert_failure
		assert_output --partial "Cannot save secrets 'ONE' and '$other'"
		run diff before.json "$VAULT"
		assert_success
	done
}

@test "fnox edit sees that two providers would create the same item" {
	write_config 'writable = true' 'collection = "coll-1"' 'profile = "a"' \
		'[providers.same]' 'type = "bitwarden"' 'collection = "coll-1"' 'organization_id = "org-1"' \
		'profile = "b"' 'writable = true' '[secrets]'
	write_editor '/^\[secrets\]/a\
ONE = { provider = "bw", value = "first" }\
[profiles.dev.secrets]\
ONE = { provider = "same", value = "second" }'
	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_failure
	assert_output --partial "Cannot save secrets 'ONE' and 'ONE'"
	assert_equal "$(cat "$VAULT")" "[]"
}

@test "fnox edit saves the same item name in the folder of each profile" {
	write_config 'writable = true' 'folder = { secret = "FOLDER" }' '[providers.plain]' 'type = "plain"' \
		'[secrets]' 'FOLDER = { provider = "plain", value = "One" }' \
		'[profiles.dev.secrets]' 'FOLDER = { provider = "plain", value = "Two" }' 'OTHER = { provider = "plain", value = "x" }'
	sed -i.bak 's/^"list folders").*/"list folders") echo '"'"'[{"id": "f-1", "name": "One"}, {"id": "f-2", "name": "Two"}]'"'"' ;;/' "$TEST_TEMP_DIR/bin/bw"
	write_editor '/value = "One"/a\
DB = { provider = "bw", value = "first" }
/^OTHER/a\
DB = { provider = "bw", value = "second" }'

	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_success
	run jq -c '.[] | [.name, .folderId, .login.password]' "$VAULT"
	assert_output '["DB","f-1","first"]
["DB","f-2","second"]'
}

@test "fnox edit finds a reference that cannot be written before it writes another" {
	write_config 'writable = true' '[secrets]' \
		'ONE = { provider = "bw", value = "Database" }' \
		'CODE = { provider = "bw", value = "Database/totp" }'
	echo '[{"id": "db", "type": 1, "name": "Database", "login": {"password": "old"}}]' >"$VAULT"
	cp "$VAULT" before.json
	sed -i.bak 's/^"get password")/"get totp") echo old ;;\n&/' "$TEST_TEMP_DIR/bin/bw"
	write_editor 's/old/new/'
	EDITOR="$TEST_TEMP_DIR/bin/editor" VISUAL="" run "$FNOX_BIN" edit
	assert_failure
	assert_output --partial "Cannot write the 'totp' field"
	run diff before.json "$VAULT"
	assert_success
}

@test "bitwarden set refuses to choose between items with the same name" {
	write_config 'writable = true'
	echo '[{"id": "a", "type": 1, "name": "DB", "login": {}}, {"id": "b", "type": 1, "name": "DB", "login": {}}]' >"$VAULT"
	before=$(cat "$VAULT")

	run "$FNOX_BIN" set DB new-value --provider bw
	assert_failure
	assert_output --partial "2 items are named 'DB'"
	assert_equal "$(cat "$VAULT")" "$before"
}

@test "bitwarden set stays in the configured folder" {
	write_config 'writable = true' 'folder = "MyApp/Production"'
	echo '[{"id": "a", "type": 1, "name": "DB", "folderId": "f-dev", "login": {"password": "dev"}}]' >"$VAULT"

	run "$FNOX_BIN" set DB prod --provider bw
	assert_success
	run jq -r '.[] | "\(.folderId) \(.login.password)"' "$VAULT"
	assert_output "f-dev dev
f-prod prod"
}

@test "bitwarden set fails when the folder is not an exact match" {
	write_config 'writable = true' 'folder = "production"'
	run "$FNOX_BIN" set DB prod --provider bw
	assert_failure
	assert_output --partial "folder 'production'"
	assert_equal "$(cat "$VAULT")" "[]"
}

@test "bitwarden set creates in a collection and finds its organization" {
	write_config 'writable = true' 'collection = "coll-1"'
	echo '[{"id": "a", "type": 1, "name": "DB", "organizationId": null, "collectionIds": [], "login": {"password": "mine"}}]' >"$VAULT"

	run "$FNOX_BIN" set DB team --provider bw
	assert_success
	run jq -c '.[] | [.organizationId, .collectionIds, .login.password]' "$VAULT"
	assert_output '[null,[],"mine"]
["org-1",["coll-1"],"team"]'
}

@test "bitwarden set needs a collection to create an item in an organization" {
	write_config 'writable = true' 'organization_id = "org-1"'
	run "$FNOX_BIN" set DB team --provider bw
	assert_failure
	assert_output --partial "needs a collection"
	assert_equal "$(cat "$VAULT")" "[]"
}

@test "bitwarden set creates an item once when two fnox processes write it" {
	write_config 'writable = true'
	export STUB_CREATE_SECONDS=0.5
	mkdir other
	cp fnox.toml other/
	"$FNOX_BIN" set DB one --provider bw >"$TEST_TEMP_DIR/one" 2>&1 &
	one=$!
	(cd other && "$FNOX_BIN" set DB_USER two --provider bw --key-name DB/username) >"$TEST_TEMP_DIR/two" 2>&1 &
	two=$!
	wait "$one" || fail "$(cat "$TEST_TEMP_DIR/one")"
	wait "$two" || fail "$(cat "$TEST_TEMP_DIR/two")"
	run jq -c '.[] | [.name, .login.password, .login.username]' "$VAULT"
	assert_output '["DB","one","two"]'
}

@test "bitwarden waits for a write that outlived fnox" {
	write_config 'writable = true' '[secrets]' 'DB = { provider = "bw", value = "DB" }'
	gate="$TEST_TEMP_DIR/release"
	STUB_CREATE_GATE="$gate" "$FNOX_BIN" set DB late-value >/dev/null 2>&1 3>&- &
	pid=$!
	for _i in $(seq 100); do
		[ -e "$VAULT.received" ] && break
		sleep 0.1
	done
	assert [ -e "$VAULT.received" ]
	kill -9 "$pid"
	wait "$pid" || true
	assert_equal "$(cat "$VAULT")" "[]"

	# The write finishes only after the read below has started
	(sleep 1 && touch "$gate") 3>&- &
	run "$FNOX_BIN" get DB
	assert_success
	assert_output "late-value"
}

@test "bitwarden set fails when the vault cannot be locked" {
	write_config 'writable = true'
	touch "$HOME/.local"
	# Another fnox that uses the same vault may have a different FNOX_STATE_DIR
	FNOX_STATE_DIR="$TEST_TEMP_DIR/state" run "$FNOX_BIN" set DB new-value --provider bw
	assert_failure
	assert_output --partial "Cannot lock the Bitwarden vault"
	assert_equal "$(cat "$BW_LOG")" ""
}

@test "bitwarden set runs no bw command without the command lock" {
	write_config 'writable = true'
	export FNOX_STATE_DIR="$TEST_TEMP_DIR/state"
	mkdir -p "$HOME/.local/state/fnox/bitwarden.lock"
	run "$FNOX_BIN" set DB new-value --provider bw
	assert_failure
	assert_output --partial "Cannot lock the Bitwarden vault"
	assert_equal "$(cat "$BW_LOG")" ""
}

@test "bitwarden set does not write to the vault by default" {
	write_config
	run "$FNOX_BIN" set DB Database --provider bw
	assert_success
	assert_equal "$(cat "$BW_LOG")" ""
	run cat fnox.toml
	assert_output --partial 'value = "Database"'
}

@test "bitwarden rejects writable with the rbw backend" {
	write_config 'writable = true' 'backend = "rbw"'
	run "$FNOX_BIN" set DB new-value --provider bw
	assert_failure
	assert_output --partial "needs the bw backend"
}
