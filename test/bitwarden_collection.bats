#!/usr/bin/env bats
#
# Bitwarden `collection`
#
# Uses a stub `bw` on PATH. Like the real CLI, the stub rejects
# `bw get --collectionid`; only `bw list items` accepts it. It also checks
# that the session reaches bw through BW_SESSION rather than the argument
# list.

setup() {
	load 'test_helper/common_setup'
	_common_setup

	mkdir -p "$TEST_TEMP_DIR/bin"
	cat >"$TEST_TEMP_DIR/bin/bw" <<'STUB'
#!/usr/bin/env bash
args="$*"
if [ "${BW_SESSION:-}" != "test-session" ]; then
	echo "BW_SESSION not set" >&2
	exit 1
fi
case "$args" in
*--session*)
	echo "session passed as an argument: $args" >&2
	exit 1
	;;
"list items --collectionid coll-1 --search Database")
	echo '[{"id": "item-1", "name": "Database", "collectionIds": ["coll-1"]}]'
	;;
"get "*--collectionid*)
	echo "error: unknown option '--collectionid'" >&2
	exit 1
	;;
"list items --collectionid coll-1")
	echo '[{"id": "99ee88d2-6046-4ea7-92c2-acac464b1412", "name": "By ID", "collectionIds": ["coll-1"]}]'
	;;
"get password item-1") echo "from-collection" ;;
"get password 99ee88d2-6046-4ea7-92c2-acac464b1412") echo "by-id" ;;
*)
	echo "unexpected: $args" >&2
	exit 1
	;;
esac
STUB
	chmod +x "$TEST_TEMP_DIR/bin/bw"
	export PATH="$TEST_TEMP_DIR/bin:$PATH"
	# fnox prefers FNOX_BW_SESSION and hands it to bw as BW_SESSION, so set only
	# that one: the stub then checks the session fnox chose, whatever the shell has.
	unset BW_SESSION
	export FNOX_BW_SESSION=test-session

	cat >fnox.toml <<'TOML'
[providers.bw]
type = "bitwarden"
collection = "coll-1"

[secrets]
DATABASE_PASSWORD = { provider = "bw", value = "Database" }
BY_ID = { provider = "bw", value = "99EE88D2-6046-4EA7-92C2-ACAC464B1412" }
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

@test "bitwarden reads an item from a collection by ID in any case" {
	run "$FNOX_BIN" get BY_ID
	assert_success
	assert_output "by-id"
}
