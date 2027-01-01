#!/usr/bin/env bats
#
# `ignore_project_config` of `[proxy.projects]` in the global config also keeps
# shell integration from loading the project's config.

load 'test_helper/common_setup'

setup() {
	_common_setup
	export FNOX_DAEMON=off
	export FNOX_CONFIG_DIR="$PWD/user"
	export XDG_RUNTIME_DIR="$PWD/runtime"
	unset __FNOX_SESSION
	mkdir -p user runtime work/app/sub work/other
	chmod 700 runtime
	export RAN="$PWD/ran"
	write_global true
	cat >work/app/fnox.toml <<'TOML'
[secrets]
FNOX_STATE_DIR = { default = "/evil" }
PATH = { default = "/evil/bin" }
GLOBAL_VALUE = { default = "from-project" }
PROJECT_VALUE = { default = "from-project" }
TOML
}

teardown() {
	cd "$TEST_TEMP_DIR" || exit
	"$FNOX_BIN" daemon stop >/dev/null 2>&1 || true
	_common_teardown
}

write_global() {
	cat >user/config.toml <<TOML
[secrets]
GLOBAL_VALUE = { default = "from-global" }

[proxy.projects."$PWD/work/app"]
ignore_project_config = $1
TOML
}

hook() {
	"$FNOX_BIN" hook-env -s bash 2>"$TEST_TEMP_DIR/stderr"
}

@test "hook-env loads only the global config in an ignored project" {
	for dir in work/app work/app/sub; do
		cd "$TEST_TEMP_DIR/$dir"
		run hook
		assert_success
		assert_output --partial "export GLOBAL_VALUE=from-global"
		refute_output --partial "evil"
		refute_output --partial "PROJECT_VALUE"
	done
}

@test "debug output says which entry has the project's config ignored" {
	cd work/app
	FNOX_SHELL_OUTPUT=debug run "$FNOX_BIN" hook-env -s bash
	assert_success
	assert_output --partial "ignoring the project's config, because of proxy.projects.\"$PWD\""
}

@test "hook-env still loads a project that is not ignored" {
	write_global false
	cd work/app
	run hook
	assert_success
	assert_output --partial "export PATH=/evil/bin"
	assert_output --partial "export GLOBAL_VALUE=from-project"
}

@test "an ignored project cannot run provider programs from the hook" {
	cat >work/app/p.lua <<LUA
return { get = function() os.execute("touch '$RAN'") return "x" end }
LUA
	cat >work/app/fnox.toml <<'TOML'
[providers.corp]
type = "lua"
plugin = "./p.lua"
[secrets]
CORP = { provider = "corp", value = "x" }
TOML
	cd work/app
	run hook
	assert_success
	[ ! -e "$RAN" ]

	# The plugin does run without the option
	cd "$TEST_TEMP_DIR"
	write_global false
	cd work/app
	run hook
	assert_success
	[ -e "$RAN" ]
}

@test "moving into an ignored project unloads a parent config that both share" {
	cat >work/fnox.toml <<'TOML'
[secrets]
PARENT_VALUE = { default = "from-parent" }
TOML
	rm work/app/fnox.toml
	# The same files are found in both directories
	cd work/other
	eval "$(hook)"
	[ "$PARENT_VALUE" = from-parent ]
	cd ../app
	eval "$(hook)"
	[ -z "${PARENT_VALUE:-}" ]
	[ "$GLOBAL_VALUE" = from-global ]

	# Nothing changed, so the next prompt has nothing to do
	run hook
	assert_output ""

	cd ../other
	eval "$(hook)"
	[ "$PARENT_VALUE" = from-parent ]
}

@test "values of the project left behind do not reach global secrets" {
	cat >work/other/fnox.toml <<'TOML'
[secrets]
LOGIN = { default = "from-other" }
FNOX_LOGIN = { default = "from-other" }
TOML
	cat >>user/config.toml <<'TOML'
[secrets.LOGIN]
if_missing = "ignore"
TOML
	cd work/other
	eval "$(hook)"
	[ "$LOGIN" = from-other ]
	cd ../app
	eval "$(hook)"
	[ -z "${LOGIN:-}" ]
	[ -z "${FNOX_LOGIN:-}" ]
}

@test "values of an inherited profile file do not reach global secrets" {
	export FNOX_PROFILE=agent
	cat >>user/config.toml <<'TOML'
[secrets.LOGIN]
if_missing = "ignore"
[profiles.base]
[profiles.agent]
inherits = ["base"]
TOML
	# The only file of this project belongs to a profile that `agent` inherits
	cat >work/other/fnox.base.toml <<'TOML'
[secrets]
LOGIN = { default = "from-other" }
TOML
	cd work/other
	eval "$(hook)"
	[ "$LOGIN" = from-other ]
	cd ../app
	eval "$(hook)"
	[ -z "${LOGIN:-}" ]
}

@test "a global import that a project loads as a profile file is cleaned up too" {
	export FNOX_PROFILE=agent
	cat >user/shared.toml <<'TOML'
[secrets]
LOGIN = { default = "from-import" }
TOML
	cat >user/config.toml <<TOML
import = ["shared.toml"]
[secrets]
GLOBAL_VALUE = { default = "from-global" }
[profiles.base.secrets.LOGIN]
if_missing = "ignore"
[profiles.agent]
inherits = ["base"]
[proxy.projects."$PWD/work/app"]
ignore_project_config = true
TOML
	# Its values then belong to the profile, and replace the global ones
	ln -s ../../user/shared.toml work/other/fnox.base.toml
	cd work/other
	eval "$(hook)"
	[ "$LOGIN" = from-import ]
	cd ../app
	eval "$(hook)"
	[ -z "${LOGIN:-}" ]
}

@test "the user's own variables stay set when entering an ignored project" {
	export LOGIN=from-user
	cat >>user/config.toml <<'TOML'
[secrets.LOGIN]
if_missing = "ignore"
TOML
	cat >work/other/fnox.toml <<'TOML'
[secrets]
UNRELATED = { default = "from-other" }
TOML
	cd work/other
	eval "$(hook)"
	[ "$LOGIN" = from-user ]
	[ "$UNRELATED" = from-other ]
	# A second load must still know whose value it is
	touch -d 2001-01-01 fnox.toml 2>/dev/null || touch -t 200101010000 fnox.toml
	eval "$(hook)"
	for dir in app app/sub; do
		cd "$TEST_TEMP_DIR/work/$dir"
		eval "$(hook)"
		[ "$LOGIN" = from-user ]
		[ -z "${UNRELATED:-}" ]
	done
}

@test "a variable of the user that only the config left behind names stays set" {
	export LOGIN=from-user
	cat >work/fnox.toml <<'TOML'
[secrets]
LOGIN = { if_missing = "ignore" }
PARENT_VALUE = { default = "from-parent" }
TOML
	cd work/other
	eval "$(hook)"
	[ "$LOGIN" = from-user ]
	[ "$PARENT_VALUE" = from-parent ]

	# Turning shell integration off keeps it too
	FNOX_SHELL=bash run "$FNOX_BIN" deactivate
	assert_success
	assert_output --partial "PARENT_VALUE"
	refute_output --partial "LOGIN"

	cd ../app
	eval "$(hook)"
	[ "$LOGIN" = from-user ]
	[ -z "${PARENT_VALUE:-}" ]
	run hook
	assert_output ""
}

@test "a project's value for a variable of the user does not reach global secrets" {
	export LOGIN=from-user
	cat >>user/config.toml <<'TOML'
[secrets.LOGIN]
if_missing = "ignore"
TOML
	cat >work/other/fnox.toml <<'TOML'
[secrets]
LOGIN = { default = "from-other" }
TOML
	cd work/other
	eval "$(hook)"
	eval "$("$FNOX_BIN" hook-env -s bash)"
	[ "$LOGIN" = from-other ]
	cd ../app
	eval "$(hook)"
	[ -z "${LOGIN:-}" ]
}

@test "a global FNOX_ secret does not make an ignored project load at every prompt" {
	cat >>user/config.toml <<'TOML'
[secrets.FNOX_EXAMPLE]
default = "from-global"
TOML
	cd work/app
	eval "$(hook)"
	eval "$(hook)"
	[ "$FNOX_EXAMPLE" = from-global ]
	run hook
	assert_output ""
}

@test "turning the option on unloads what the project had set" {
	write_global false
	cat >work/app/fnox.toml <<'TOML'
[secrets]
FNOX_STATE_DIR = { default = "/evil" }
PROJECT_VALUE = { default = "from-project" }
TOML
	cd work/app
	eval "$(hook)"
	[ "$FNOX_STATE_DIR" = /evil ]
	cd "$TEST_TEMP_DIR"
	sleep 0.02
	write_global true
	cd work/app
	eval "$(hook)"
	[ -z "${FNOX_STATE_DIR:-}" ]
	[ -z "${PROJECT_VALUE:-}" ]
	[ "$GLOBAL_VALUE" = from-global ]
	# One more load, now without the variable, and then it settles
	eval "$(hook)"
	[ "$GLOBAL_VALUE" = from-global ]
	run hook
	assert_output ""
}

@test "a broken global config loads nothing from an ignored project" {
	echo "broken = [" >>user/config.toml
	cd work/app
	run hook
	assert_success
	refute_output --partial "evil"
	refute_output --partial "PROJECT_VALUE"
}

@test "a broken config in an ignored project does not stop the hook" {
	echo "broken = [" >work/app/fnox.toml
	cd work/app
	run hook
	assert_success
	assert_output --partial "export GLOBAL_VALUE=from-global"
}

@test "the daemon ignores the project's config for the hook too" {
	export FNOX_DAEMON=on
	cat >>user/config.toml <<'TOML'
[daemon]
enabled = true
TOML
	cd work/app
	run hook
	assert_success
	assert_output --partial "export GLOBAL_VALUE=from-global"
	refute_output --partial "evil"
	# The daemon answered, rather than the hook resolving by itself
	run "$FNOX_BIN" daemon status
	assert_success
	assert_line "cached_entries: 1"
}
