#!/usr/bin/env bats

setup() {
	load 'test_helper/common_setup'
	_common_setup
	if ! command -v age-keygen >/dev/null 2>&1; then
		skip "age-keygen not installed"
	fi
	export FNOX_CONFIG_DIR="$PWD/user"
	unset FNOX_AGE_KEY
	mkdir -p user project/keys project/sub
	age-keygen -o user/personal.txt 2>/dev/null
	cp user/personal.txt project/keys/personal.txt
	PUBLIC=$(age-keygen -y user/personal.txt)
	PRIVATE=$(grep "^AGE-SECRET-KEY" user/personal.txt)
}

teardown() {
	_common_teardown
}

# The user keeps their identity; the global config knows nothing of recipients
write_global() {
	cat >user/config.toml <<EOF
[providers.vars]
type = "plain"

[providers.age]
type = "age"
$1
identity = { provider = "vars", value = "$PRIVATE" }
EOF
}

write_project() {
	cat >project/fnox.toml <<EOF
root = true

[providers.age]
type = "age"
recipients = ["$PUBLIC"]
$1
EOF
}

@test "a global entry with merge adds its identity to the project's recipients" {
	write_global "merge = true"
	write_project ""
	cd project

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_success get TOKEN
	assert_output "hello"
}

@test "without merge the project entry replaces the global one" {
	write_global "recipients = [\"$PUBLIC\"]"
	write_project ""
	cd project

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_failure get TOKEN
}

@test "a project cannot opt in to the fields of a global entry" {
	write_global "recipients = [\"$PUBLIC\"]"
	write_project "merge = true"
	cd project

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_failure get TOKEN
}

@test "merge = false in a later file replaces a merging global entry" {
	write_global "merge = true"
	write_project "merge = false"
	cd project

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_failure get TOKEN
}

@test "a child directory merges into the parent entry and keeps its relative paths" {
	write_project 'key_file = "keys/personal.txt"'
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
auth_command = ""
EOF
	cd project/sub

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_success get TOKEN
	assert_output "hello"
}

@test "a profile entry merges into the top-level entry" {
	write_project '
[profiles.dev.providers.age]
type = "age"
merge = true
key_file = "keys/personal.txt"'
	cd project

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_failure get TOKEN
	assert_fnox_success get TOKEN --profile dev
	assert_output "hello"
}

@test "only an entry with merge may omit age recipients" {
	write_global ""
	write_project ""
	cd project

	assert_fnox_failure list
	assert_output --partial "missing field"
}

@test "edit re-encrypts with recipients that another file supplies" {
	write_project ""
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
key_file = "../keys/personal.txt"

[secrets]
EOF
	cd project/sub
	assert_fnox_success set TOKEN hello --provider age

	EDITOR="sed -i.bak s/hello/changed/" assert_fnox_success edit
	assert_fnox_success get TOKEN
	assert_output "changed"
}

@test "a global profile entry without merge keeps its fields from a project" {
	write_global ""
	cat >user/config.toml <<EOF
[profiles.dev.providers.vars]
type = "plain"

[profiles.dev.providers.age]
type = "age"
recipients = ["$PUBLIC"]
key_file = "personal.txt"
EOF
	# Were the entries combined, the project's field would break the user's
	write_project 'merge = true
default_identity = "from-the-project"'
	cd project

	assert_fnox_success set TOKEN hello --provider age --profile dev
	assert_fnox_success get TOKEN --profile dev
	assert_output "hello"
}

@test "an empty recipients list replaces an earlier one" {
	write_project ""
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
recipients = []
EOF
	cd project/sub

	assert_fnox_failure set TOKEN hello --provider age
}

@test "saving a partial entry does not write an empty recipients list" {
	write_project ""
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
key_file = "../keys/personal.txt"
EOF
	cd project/sub

	assert_fnox_success provider add other plain
	run grep recipients fnox.toml
	assert_failure
	assert_fnox_success set TOKEN hello --provider age
}

@test "edit does not take outer fields once merge is turned off" {
	write_project ""
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
key_file = "../keys/personal.txt"

[secrets]
EOF
	cd project/sub
	assert_fnox_success set TOKEN hello --provider age

	EDITOR="sed -i.bak -e s/hello/changed/ -e s/^merge.*/merge=false/" assert_fnox_failure edit
	# The error wraps at a width that depends on the length of the paths in it
	local flat
	flat=$(printf '%s' "$output" | tr -s ' \n│' ' ')
	[[ $flat == *"missing field"* ]] || fail "$output"
}

@test "edit keeps named identities that another file supplies" {
	write_project "identities = { first = \"keys/personal.txt\" }
default_identity = \"first\""
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
identities = { second = "other.txt" }

[secrets]
EOF
	cd project/sub
	assert_fnox_success set TOKEN hello --provider age

	EDITOR="sed -i.bak s/hello/changed/" assert_fnox_success edit
	assert_fnox_success get TOKEN
	assert_output "changed"
}

@test "a path read from a secret resolves against the file that declares the field" {
	write_project 'key_file = { secret = "KEY_PATH" }
[secrets]
KEY_PATH = { default = "keys/personal.txt" }'
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
auth_command = ""
EOF
	cd project/sub

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_success get TOKEN
	assert_output "hello"
}

@test "a later merge does not bring back what merge = false replaced" {
	write_global "merge = true"
	write_project "merge = false"
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
auth_command = ""
EOF
	cd project/sub

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_failure get TOKEN
}

# The user splits one entry between their global config and a file it imports
write_global_import() {
	cat >user/identity.toml <<EOF2
[providers.vars]
type = "plain"

[providers.age]
type = "age"
merge = true
identity = { provider = "vars", value = "$PRIVATE" }
EOF2
	cat >user/config.toml <<EOF2
import = ["identity.toml"]

[providers.age]
type = "age"
recipients = ["$PUBLIC"]
EOF2
	printf 'root = true\n\n[secrets]\n' >project/fnox.toml
}

@test "the global config combines with the files it imports" {
	write_global_import
	cd project

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_success get TOKEN
	assert_output "hello"
}

@test "an explicitly loaded global config combines with the files it imports" {
	write_global_import

	assert_fnox_success -c "$FNOX_CONFIG_DIR/config.toml" set TOKEN hello --provider age
	assert_fnox_success -c "$FNOX_CONFIG_DIR/config.toml" get TOKEN
	assert_output "hello"

	EDITOR="sed -i.bak s/hello/changed/" assert_fnox_success -c "$FNOX_CONFIG_DIR/config.toml" edit
	assert_fnox_success -c "$FNOX_CONFIG_DIR/config.toml" get TOKEN
	assert_output "changed"
}

@test "edit encrypts to the recipients of a local override" {
	age-keygen -o project/sub/local.txt 2>/dev/null
	age-keygen -o project/sub/unused.txt 2>/dev/null
	write_project ""
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
recipients = ["$(age-keygen -y project/sub/unused.txt)"]

[secrets]
EOF
	cat >project/sub/fnox.local.toml <<EOF
[providers.age]
type = "age"
merge = true
recipients = ["$(age-keygen -y project/sub/local.txt)"]
key_file = "local.txt"
EOF
	cd project/sub
	assert_fnox_success set TOKEN hello --provider age

	EDITOR="sed -i.bak s/hello/changed/" assert_fnox_success edit
	assert_fnox_success get TOKEN
	assert_output "changed"
}

@test "edit encrypts a provider it adds to the recipients of a local override" {
	age-keygen -o project/sub/local.txt 2>/dev/null
	age-keygen -o project/sub/unused.txt 2>/dev/null
	write_project "key_file = \"$PWD/project/keys/personal.txt\""
	cat >project/sub/fnox.toml <<EOF
[secrets]
TOKEN = { provider = "age", value = "" }
EOF
	cat >project/sub/fnox.local.toml <<EOF
import = ["local-providers.toml"]
EOF
	cat >project/sub/local-providers.toml <<EOF
[providers.other]
type = "age"
merge = true
recipients = ["$(age-keygen -y project/sub/local.txt)"]
key_file = "local.txt"
EOF
	cd project/sub
	assert_fnox_success set TOKEN hello --provider age
	cat >add.sh <<EOF
#!/bin/sh
sed -i.bak -e 's/hello/changed/' -e 's/"age"/"other"/' "\$1"
printf '\\n[providers.other]\\ntype = "age"\\nrecipients = ["$(age-keygen -y unused.txt)"]\\n' >>"\$1"
EOF
	chmod +x add.sh

	EDITOR="$PWD/add.sh" assert_fnox_success edit
	assert_fnox_success get TOKEN
	assert_output "changed"
}

@test "edit keeps a parent below a local override that imports the same file" {
	age-keygen -o project/added.txt 2>/dev/null
	cat >project/shared.toml <<EOF
[providers.age]
type = "age"
merge = true
key_file = "added.txt"
EOF
	cat >project/fnox.toml <<EOF
root = true
import = ["shared.toml"]

[providers.age]
type = "age"
recipients = ["$PUBLIC"]
EOF
	cat >project/sub/fnox.toml <<EOF
[providers.vars]
type = "plain"

[secrets]
TOKEN = { provider = "vars", value = "hello" }
EOF
	echo 'import = ["../shared.toml"]' >project/sub/fnox.local.toml
	cd project/sub
	cat >add.sh <<EOF
#!/bin/sh
sed -i.bak -e '/^TOKEN/s/"vars"/"age"/' -e 's/hello/changed/' "\$1"
printf '\\n[providers.age]\\ntype = "age"\\nrecipients = ["$(age-keygen -y ../added.txt)"]\\n' >>"\$1"
EOF
	chmod +x add.sh

	EDITOR="$PWD/add.sh" assert_fnox_success edit
	assert_fnox_success get TOKEN
	assert_output "changed"
}

@test "edit does not reuse its old entry when a local override imports the edited file" {
	age-keygen -o project/added.txt 2>/dev/null
	write_project 'merge = true
key_file = "added.txt"'
	cat >project/sub/fnox.toml <<EOF
[providers.vars]
type = "plain"

[providers.age]
type = "age"
merge = true
recipients = ["$PUBLIC"]

[secrets]
TOKEN = { provider = "vars", value = "hello" }
EOF
	echo 'import = ["fnox.toml"]' >project/sub/fnox.local.toml
	cd project/sub
	cat >change.sh <<EOF
#!/bin/sh
sed -i.bak -e '/^TOKEN/s/"vars"/"age"/' -e 's/hello/changed/' -e 's/$PUBLIC/$(age-keygen -y ../added.txt)/' "\$1"
EOF
	chmod +x change.sh

	EDITOR="$PWD/change.sh" assert_fnox_success edit
	assert_fnox_success get TOKEN
	assert_output "changed"
}

@test "edit drops the fields of a removed entry from what a local override keeps" {
	age-keygen -o project/sub/unused.txt 2>/dev/null
	write_project "key_file = \"$PWD/project/keys/personal.txt\""
	cat >project/sub/fnox.toml <<EOF
[providers.vars]
type = "plain"

[providers.age]
type = "age"
merge = true
recipients = ["$(age-keygen -y project/sub/unused.txt)"]

[secrets]
TOKEN = { provider = "vars", value = "hello" }
EOF
	cat >project/sub/fnox.local.toml <<EOF
[providers.age]
type = "age"
merge = true
EOF
	cd project/sub
	cat >remove.sh <<EOF
#!/bin/sh
sed -i.bak -e '/^\[providers.age\]/,/^recipients/d' -e '/^TOKEN/s/"vars"/"age"/' -e 's/hello/changed/' "\$1"
EOF
	chmod +x remove.sh

	EDITOR="$PWD/remove.sh" assert_fnox_success edit
	assert_fnox_success get TOKEN
	assert_output "changed"
}

@test "edit keeps an inherited global entry's fields out of a profile entry" {
	write_global "recipients = [\"$PUBLIC\"]"
	cat >project/fnox.toml <<EOF
root = true

[providers.plain]
type = "plain"

[profiles.dev.providers.age]
type = "age"
merge = true

[profiles.dev.secrets]
TOKEN = { provider = "plain", value = "hello" }
EOF
	cd project
	cat >change.sh <<EOF
#!/bin/sh
sed -i.bak -e '/^TOKEN/s/"plain"/"age"/' -e 's/hello/changed/' "\$1"
EOF
	chmod +x change.sh

	EDITOR="$PWD/change.sh" assert_fnox_failure edit
}

@test "edit keeps a parent's import when the edited file drops the same one" {
	cat >project/shared.toml <<EOF
[providers.age]
type = "age"
recipients = ["$PUBLIC"]
key_file = "keys/personal.txt"
EOF
	cat >project/fnox.toml <<EOF
root = true
import = ["shared.toml"]
EOF
	cat >project/sub/fnox.toml <<EOF
import = ["../shared.toml"]

[secrets]
TOKEN = { provider = "age", value = "" }
EOF
	cat >project/sub/fnox.local.toml <<EOF
[providers.age]
type = "age"
merge = true
EOF
	cd project/sub
	assert_fnox_success set TOKEN hello --provider age

	EDITOR="sed -i.bak -e /^import/d -e s/hello/changed/" assert_fnox_success edit
	assert_fnox_success get TOKEN
	assert_output "changed"
}

@test "an empty identities table keeps the identities of an earlier file" {
	write_project 'identities = { first = "keys/personal.txt" }
default_identity = "first"'
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
identities = {}
EOF
	cd project/sub

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_success get TOKEN
	assert_output "hello"
}

@test "an identity read from a secret resolves against the file that names it" {
	write_project 'identities = { first = { secret = "ID_PATH" } }
default_identity = "first"
[secrets]
ID_PATH = { default = "keys/personal.txt" }'
	cat >project/sub/fnox.toml <<EOF
[providers.age]
type = "age"
merge = true
identities = { second = "other.txt" }
EOF
	cd project/sub

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_success get TOKEN
	assert_output "hello"
}

@test "every global declaration of an entry must opt in to share it" {
	write_global_import
	sed -i.bak 's/^recipients/merge = true\nrecipients/' user/config.toml
	sed -i.bak "s/^merge.*/recipients = [\"$PUBLIC\"]/" user/identity.toml
	printf 'root = true\n\n[providers.age]\ntype = "age"\nrecipients = ["%s"]\n' "$PUBLIC" >project/fnox.toml
	cd project

	assert_fnox_success set TOKEN hello --provider age
	assert_fnox_failure get TOKEN
}
