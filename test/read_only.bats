#!/usr/bin/env bats

load 'test_helper/common_setup'

setup() {
	_common_setup
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi
	local keygen_output public_key
	keygen_output=$(age-keygen -o key.txt 2>&1)
	public_key=$(echo "$keygen_output" | grep "^Public key:" | cut -d' ' -f3)
	cat >fnox.toml <<EOF2
root = true
default_provider = "age"

[providers.age]
type = "age"
recipients = ["$public_key"]
key_file = "key.txt"

[secrets]
EOF2
	"$FNOX_BIN" set MANAGED original
	sed -i.bak 's/^\(MANAGED.*\) }$/\1, read_only = true }/' fnox.toml
	grep -q 'read_only = true' fnox.toml
	cp fnox.toml fnox.toml.orig
}

teardown() {
	_common_teardown
}

assert_refused() {
	assert_failure
	assert_output --partial "read-only"
}

@test "a read-only secret is still read" {
	run "$FNOX_BIN" get MANAGED
	assert_success
	assert_output "original"
}

@test "set refuses to write a read-only secret" {
	run "$FNOX_BIN" set MANAGED changed
	assert_refused
	run "$FNOX_BIN" set MANAGED --generate --force
	assert_refused
	run "$FNOX_BIN" set MANAGED --provider age
	assert_refused
	run "$FNOX_BIN" set MANAGED --key-name other
	assert_refused
	run "$FNOX_BIN" set MANAGED changed --dry-run
	assert_refused
	run sh -c 'echo changed | "$FNOX_BIN" set MANAGED --description note'
	assert_refused
	# Refused before the value is read
	run sh -c '"$FNOX_BIN" set MANAGED </dev/null'
	assert_refused
	run cmp fnox.toml fnox.toml.orig
	assert_success
}

@test "set still changes a read-only secret's metadata" {
	run sh -c '"$FNOX_BIN" set MANAGED --description "from terraform" </dev/null'
	assert_success
	run grep MANAGED fnox.toml
	assert_output --partial 'read_only = true'
	assert_output --partial 'from terraform'
}

@test "a profile override cannot lift read_only" {
	run "$FNOX_BIN" -P prod set MANAGED changed
	assert_refused

	cat >>fnox.toml <<'EOF2'

[profiles.prod.secrets]
MANAGED = { default = "prod-value" }

[profiles.dev.secrets]
MANAGED = { default = "dev-value", read_only = false }
EOF2
	run "$FNOX_BIN" -P prod set MANAGED changed
	assert_refused
	run "$FNOX_BIN" -P dev set MANAGED changed
	assert_refused
}

@test "read_only in one profile leaves other profiles writable" {
	cat >>fnox.toml <<'EOF2'

[profiles.prod.secrets]
OTHER = { default = "prod-value", read_only = true }

[profiles.dev.secrets]
OTHER = { default = "dev-value" }
EOF2
	run "$FNOX_BIN" -P prod set OTHER changed
	assert_refused
	run "$FNOX_BIN" -P dev set OTHER changed
	assert_success
}

@test "a local override file keeps read_only" {
	cat >fnox.local.toml <<'EOF2'
[secrets]
MANAGED = { default = "local-value" }
EOF2
	run "$FNOX_BIN" set MANAGED changed
	assert_refused
}

@test "import refuses to overwrite a read-only secret and imports nothing" {
	printf 'OTHER=1\nMANAGED=changed\n' >.env
	run "$FNOX_BIN" import -i .env -p age --force
	assert_refused
	assert_output --partial MANAGED
	run cmp fnox.toml fnox.toml.orig
	assert_success

	run "$FNOX_BIN" import -i .env -p age --force --filter '^OTHER$'
	assert_success
}

@test "edit KEY refuses a read-only secret without opening the editor" {
	EDITOR=false run "$FNOX_BIN" edit MANAGED
	assert_refused
}

@test "edit refuses a changed read-only value" {
	cat >editor.sh <<'EOF2'
#!/bin/sh
sed 's/original/changed/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
EOF2
	chmod +x editor.sh
	EDITOR="$PWD/editor.sh" run "$FNOX_BIN" edit
	assert_refused
	run cmp fnox.toml fnox.toml.orig
	assert_success
}

@test "edit without changes leaves a read-only secret alone" {
	EDITOR=true run "$FNOX_BIN" edit
	assert_success
	run cmp fnox.toml fnox.toml.orig
	assert_success
}

@test "edit refuses a provider change that also drops the value" {
	cat >editor.sh <<'EOF2'
#!/bin/sh
sed 's/^MANAGED.*/MANAGED = { provider = "other", read_only = true }/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
EOF2
	chmod +x editor.sh
	EDITOR="$PWD/editor.sh" run "$FNOX_BIN" edit
	assert_refused
	run cmp fnox.toml fnox.toml.orig
	assert_success
}

@test "edit does not store the default of a read-only secret as its value" {
	echo 'FALLBACK = { default = "fallback", read_only = true }' >>fnox.toml
	cp fnox.toml fnox.toml.orig
	EDITOR=true run "$FNOX_BIN" edit
	assert_success
	run cmp fnox.toml fnox.toml.orig
	assert_success
}

@test "edit keeps a read-only value that a local file overrides" {
	cat >fnox.local.toml <<'EOF2'
[secrets]
MANAGED = { default = "local-value" }
EOF2
	EDITOR=true run "$FNOX_BIN" edit
	assert_success
	run cmp fnox.toml fnox.toml.orig
	assert_success
}

@test "edit refuses to add a value over a read-only secret of a parent config" {
	mkdir project
	cd project || exit 1
	printf '[secrets]\n' >fnox.toml
	cp fnox.toml fnox.toml.orig
	cat >../editor.sh <<'EOF2'
#!/bin/sh
echo 'MANAGED = { provider = "age", value = "changed" }' >>"$1"
EOF2
	chmod +x ../editor.sh
	EDITOR="$PWD/../editor.sh" run "$FNOX_BIN" edit
	assert_refused
	run cmp fnox.toml fnox.toml.orig
	assert_success
}

@test "a write profile cannot drop read_only set by an earlier active profile" {
	cat >>fnox.toml <<'EOF2'

[profiles.a.secrets]
OTHER = { default = "a", read_only = true }

[profiles.b.secrets]
OTHER = { default = "b" }
EOF2
	cp fnox.toml fnox.toml.orig
	run "$FNOX_BIN" -P a -P b --write-profile b set OTHER changed
	assert_refused
	printf 'OTHER=changed\n' >.env
	run "$FNOX_BIN" -P a -P b --write-profile b import -i .env -p age --force
	assert_refused
	run cmp fnox.toml fnox.toml.orig
	assert_success
}

@test "edit of a profile file keeps read_only inherited by its root secrets" {
	"$FNOX_BIN" set SOURCE from-profile-file
	{
		echo '[providers.age]'
		echo 'type = "age"'
		grep '^recipients' fnox.toml
		echo "key_file = \"$PWD/key.txt\""
		echo '[secrets]'
		grep '^SOURCE' fnox.toml | sed 's/^SOURCE/OTHER/'
	} >fnox.prod.toml
	cp fnox.prod.toml fnox.prod.toml.orig
	mkdir global
	cat >global/config.toml <<'EOF2'
[profiles.prod.secrets]
OTHER = { default = "global", read_only = true }
EOF2
	export FNOX_CONFIG_DIR="$PWD/global"

	EDITOR=true run "$FNOX_BIN" -c ./fnox.prod.toml edit
	assert_success
	run cmp fnox.prod.toml fnox.prod.toml.orig
	assert_success

	cat >editor.sh <<'EOF2'
#!/bin/sh
sed 's/from-profile-file/changed/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
EOF2
	chmod +x editor.sh
	EDITOR="$PWD/editor.sh" run "$FNOX_BIN" -c ./fnox.prod.toml edit
	assert_refused
	run cmp fnox.prod.toml fnox.prod.toml.orig
	assert_success
}

# A global config holding a read-only TOKEN, and a project entry overriding it
global_read_only() {
	mkdir global
	cat >global/config.toml <<'EOF2'
[secrets]
TOKEN = { default = "global", read_only = true }
EOF2
	cp global/config.toml global.orig
	export FNOX_CONFIG_DIR="$PWD/global"
	echo "TOKEN = { default = \"project\"$1 }" >>fnox.toml
}

@test "--global writes respect read_only in the global config" {
	global_read_only ", read_only = false"
	run "$FNOX_BIN" set --global TOKEN changed --provider age
	assert_refused
	printf 'TOKEN=changed\n' >.env
	run "$FNOX_BIN" import --global -i .env -p age --force
	assert_refused
	run cmp global/config.toml global.orig
	assert_success
}

@test "a --global metadata update keeps the global read_only" {
	global_read_only ""
	run sh -c '"$FNOX_BIN" set --global TOKEN --description updated </dev/null'
	assert_success
	run grep TOKEN global/config.toml
	assert_output --partial 'updated'
	assert_output --partial 'read_only = true'
	# Nothing of the project's overriding entry is copied in
	assert_output --partial 'default = "global"'
	refute_output --partial 'provider'
}

@test "a --global metadata update keeps the global entry's source file" {
	mkdir global
	{
		echo '[providers.age]'
		echo 'type = "age"'
		grep '^recipients' fnox.toml
		echo "key_file = \"$PWD/key.txt\""
		echo '[secrets]'
	} >global/config.toml
	export FNOX_CONFIG_DIR="$PWD/global"
	"$FNOX_BIN" set --global TOKEN global-value --provider age --source token.age
	echo 'TOKEN = { default = "project" }' >>fnox.toml
	cp global/token.age token.orig

	run sh -c '"$FNOX_BIN" set --global TOKEN --description updated </dev/null'
	assert_success
	run grep TOKEN global/config.toml
	assert_output --partial 'source = "token.age"'
	assert_output --partial 'updated'
	refute_output --partial 'value ='
	run cmp global/token.age token.orig
	assert_success
}

@test "--global writes respect read_only inherited within the global config" {
	mkdir global
	cat >global/config.toml <<'EOF2'
[profiles.locked.secrets]
TOKEN = { default = "locked", read_only = true }

[profiles.prod]
inherits = ["locked"]
EOF2
	cp global/config.toml global.orig
	export FNOX_CONFIG_DIR="$PWD/global"
	cat >>fnox.toml <<'EOF2'

[profiles.prod.secrets]
TOKEN = { default = "project", read_only = false }
EOF2
	run "$FNOX_BIN" -P prod set --global TOKEN changed --provider age
	assert_refused
	run cmp global/config.toml global.orig
	assert_success
}

@test "edit of a profile file keeps read_only from global top-level secrets" {
	{
		echo '[providers.age]'
		echo 'type = "age"'
		grep '^recipients' fnox.toml
		echo "key_file = \"$PWD/key.txt\""
		echo '[secrets]'
		grep '^MANAGED' fnox.toml | sed 's/^MANAGED/TOKEN/; s/, read_only = true//'
	} >fnox.prod.toml
	cp fnox.prod.toml fnox.prod.toml.orig
	global_read_only ""
	# The global default profile needs a provider of its own
	printf '[providers.plain]\ntype = "plain"\n' >>global/config.toml
	cat >editor.sh <<'EOF2'
#!/bin/sh
sed 's/original/changed/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
EOF2
	chmod +x editor.sh
	EDITOR="$PWD/editor.sh" run "$FNOX_BIN" -c ./fnox.prod.toml edit
	assert_refused
	run cmp fnox.prod.toml fnox.prod.toml.orig
	assert_success
}

@test "a profile keeps read_only set by one it inherits" {
	cat >>fnox.toml <<'EOF2'

[profiles.locked.secrets]
OTHER = { default = "locked", read_only = true }

[profiles.app]
inherits = ["locked"]
EOF2
	run "$FNOX_BIN" -P app set OTHER changed
	assert_refused
}

@test "--no-defaults leaves top-level read_only out of a named profile write" {
	cat >>fnox.toml <<'EOF2'

[profiles.dev.secrets]
MANAGED = { provider = "age", read_only = false }
EOF2

	run "$FNOX_BIN" -P dev set MANAGED changed --provider age
	assert_refused
	run "$FNOX_BIN" --no-defaults set MANAGED changed --provider age
	assert_refused

	run "$FNOX_BIN" --no-defaults -P dev set MANAGED changed --provider age
	assert_success
}

@test "--global writes keep read_only from a global ancestor beside an unknown one" {
	mkdir global
	{
		echo '[providers.age]'
		echo 'type = "age"'
		grep '^recipients' fnox.toml
		echo "key_file = \"$PWD/key.txt\""
		echo '[profiles.prod]'
		echo 'inherits = ["locked", "shared"]'
		echo '[profiles.locked.secrets]'
		echo 'TOKEN = { default = "global", read_only = true }'
	} >global/config.toml
	cp global/config.toml global.orig
	export FNOX_CONFIG_DIR="$PWD/global"
	printf '\n[profiles.shared]\n[profiles.prod]\ninherits = []\n' >>fnox.toml

	run "$FNOX_BIN" -P prod set --global TOKEN changed --provider age
	assert_refused
	run cmp global/config.toml global.orig
	assert_success
}

@test "edit of a profile file keeps its read-only root secrets out of other profiles" {
	"$FNOX_BIN" set SOURCE from-dev
	mkdir global
	{
		echo '[providers.age]'
		echo 'type = "age"'
		grep '^recipients' fnox.toml
		echo "key_file = \"$PWD/key.txt\""
	} >global/config.toml
	{
		cat global/config.toml
		echo '[secrets]'
		grep '^MANAGED' fnox.toml
		echo '[profiles.dev.secrets]'
		grep '^SOURCE' fnox.toml | sed 's/^SOURCE/MANAGED/'
	} >fnox.prod.toml
	export FNOX_CONFIG_DIR="$PWD/global"
	cat >editor.sh <<'EOF2'
#!/bin/sh
sed "s/$FROM/changed/" "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
EOF2
	chmod +x editor.sh

	FROM=from-dev EDITOR="$PWD/editor.sh" run "$FNOX_BIN" -c ./fnox.prod.toml -P dev edit
	assert_success
	run "$FNOX_BIN" -c ./fnox.prod.toml -P dev get MANAGED
	assert_output "changed"

	cp fnox.prod.toml fnox.prod.toml.orig
	FROM=original EDITOR="$PWD/editor.sh" run "$FNOX_BIN" -c ./fnox.prod.toml -P dev edit
	assert_refused
	run cmp fnox.prod.toml fnox.prod.toml.orig
	assert_success
}

@test "edit of a profile file leaves imported top-level read_only at the top level" {
	"$FNOX_BIN" set SOURCE writable
	mkdir global
	{
		echo '[providers.age]'
		echo 'type = "age"'
		grep '^recipients' fnox.toml
		echo "key_file = \"$PWD/key.txt\""
	} >global/config.toml
	printf '[secrets]\nTOKEN = { default = "shared", read_only = true }\n' >shared.toml
	{
		echo 'import = ["shared.toml"]'
		cat global/config.toml
		echo '[secrets]'
		grep '^SOURCE' fnox.toml | sed 's/^SOURCE/TOKEN/'
	} >fnox.prod.toml
	cp fnox.prod.toml fnox.prod.toml.orig
	export FNOX_CONFIG_DIR="$PWD/global"
	cat >editor.sh <<'EOF2'
#!/bin/sh
sed 's/writable/changed/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
EOF2
	chmod +x editor.sh

	EDITOR="$PWD/editor.sh" run "$FNOX_BIN" -c ./fnox.prod.toml -P prod edit
	assert_refused
	run cmp fnox.prod.toml fnox.prod.toml.orig
	assert_success

	EDITOR="$PWD/editor.sh" run "$FNOX_BIN" --no-defaults -c ./fnox.prod.toml -P prod edit
	assert_success
	run "$FNOX_BIN" --no-defaults -c ./fnox.prod.toml -P prod get TOKEN
	assert_output "changed"
}

@test "edit saves a profile that inherits one declared only by another file" {
	"$FNOX_BIN" set SOURCE writable
	mkdir global
	printf '[profiles.shared]\n' >global/config.toml
	export FNOX_CONFIG_DIR="$PWD/global"
	local entry
	entry=$(grep '^SOURCE' fnox.toml | sed 's/^SOURCE/TOKEN/')
	printf '[profiles.dev]\ninherits = ["shared"]\n[profiles.dev.secrets]\n%s\n' "$entry" >>fnox.toml
	cat >editor.sh <<'EOF2'
#!/bin/sh
sed 's/writable/changed/' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
EOF2
	chmod +x editor.sh

	EDITOR="$PWD/editor.sh" run "$FNOX_BIN" edit
	assert_success
	run "$FNOX_BIN" -P dev get TOKEN
	assert_output "changed"
}

@test "edit honors read_only inherited through a profile added in the editor" {
	"$FNOX_BIN" set SOURCE writable
	mkdir global
	printf '[profiles.locked.secrets]\nTOKEN = { default = "global", read_only = true }\n' >global/config.toml
	export FNOX_CONFIG_DIR="$PWD/global"
	local entry
	entry=$(grep '^SOURCE' fnox.toml | sed 's/^SOURCE/TOKEN/')
	printf '[profiles.dev.secrets]\n%s\n' "$entry" >>fnox.toml
	cp fnox.toml fnox.toml.orig
	cat >editor.sh <<'EOF2'
#!/bin/sh
awk '$0 == "[profiles.dev.secrets]" { print "[profiles.dev]"; print "inherits = [\"locked\"]" }
{ sub(/writable/, "changed"); print }' "$1" >"$1.new" && cat "$1.new" >"$1" && rm "$1.new"
EOF2
	chmod +x editor.sh

	EDITOR="$PWD/editor.sh" run "$FNOX_BIN" edit
	assert_refused
	run cmp fnox.toml fnox.toml.orig
	assert_success
}

@test "writing a profile file by path respects read_only at its top level" {
	{
		echo '[providers.age]'
		echo 'type = "age"'
		grep '^recipients' fnox.toml
		echo "key_file = \"$PWD/key.txt\""
		echo '[secrets]'
		grep '^MANAGED' fnox.toml
	} >fnox.prod.toml
	cp fnox.prod.toml fnox.prod.toml.orig
	# The default write profile needs the provider too
	mkdir global
	sed -n '/^\[providers.age\]/,/^key_file/p' fnox.prod.toml |
		sed "s|^key_file.*|key_file = \"$PWD/key.txt\"|" >global/config.toml
	export FNOX_CONFIG_DIR="$PWD/global"
	run "$FNOX_BIN" -c ./fnox.prod.toml set MANAGED changed --provider age
	assert_refused
	printf 'MANAGED=changed\n' >.env
	run "$FNOX_BIN" -c ./fnox.prod.toml import -i .env -p age --force
	assert_refused
	# Another write profile still replaces the file's top-level entry
	printf '[profiles.staging]\n' >>fnox.prod.toml
	cp fnox.prod.toml fnox.prod.toml.orig
	run "$FNOX_BIN" -c ./fnox.prod.toml -P staging set MANAGED changed --provider age
	assert_refused
	run cmp fnox.prod.toml fnox.prod.toml.orig
	assert_success
}

@test "read_only set between a parent config and a local override holds" {
	mkdir project
	cd project || exit 1
	echo '[secrets]
MANAGED = { default = "project", read_only = true }' >fnox.toml
	echo '[secrets]
MANAGED = { default = "local" }' >fnox.local.toml
	# The parent defines the secret without read_only
	sed -i.bak 's/, read_only = true }/ }/' ../fnox.toml
	run "$FNOX_BIN" set MANAGED changed
	assert_refused
}

@test "remove drops a read-only entry from the config" {
	run "$FNOX_BIN" remove MANAGED
	assert_success
}
