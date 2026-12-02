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
