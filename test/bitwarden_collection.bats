#!/usr/bin/env bats
#
# Bitwarden `collection`
#
# Uses a stub `bw` on PATH. Like the real CLI, the stub rejects
# `bw get --collectionid`; only `bw list items` accepts it.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/bw" <<'STUB'
#!/usr/bin/env bash
args="$*"
case "$args" in
"list items --collectionid coll-1 --search Database "*)
	echo '[{"id": "item-1", "name": "Database", "collectionIds": ["coll-1"]}]'
	;;
"get "*--collectionid*)
	echo "error: unknown option '--collectionid'" >&2
	exit 1
	;;
"get password item-1 "*) echo "from-collection" ;;
*)
	echo "unexpected: $args" >&2
	exit 1
	;;
esac
STUB
	chmod +x "$TEST_TEMP_DIR/bin/bw"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	export BW_SESSION=test-session

	cat >fnox.toml <<'TOML'
[providers.bw]
type = "bitwarden"
collection = "coll-1"

[secrets]
DATABASE_PASSWORD = { provider = "bw", value = "Database" }
TOML
}

teardown() {
	_common_teardown
}

@test "bitwarden reads an item from a collection" {
	run "$FNOX_BIN" get DATABASE_PASSWORD
	assert_success
	assert_output "from-collection"
}
