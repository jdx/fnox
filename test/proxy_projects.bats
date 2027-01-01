#!/usr/bin/env bats
#
# Rules in `[proxy.projects]`, and `ignore_project_config`, with which nothing
# that a program writes to the project may change where a credential goes or
# which one it is.
#
# The rules target loopback, so no request leaves the machine: one the proxy
# refuses gets 403, and one it accepts gets 502, because nothing listens there.

load 'test_helper/common_setup'

setup() {
	_common_setup
	export NO_COLOR=1
	export FNOX_CONFIG_DIR="$PWD/user"
	export GLOBAL="$FNOX_CONFIG_DIR/config.toml"
	mkdir -p user app/sub other
	export APP="$PWD/app"
	cat >request.sh <<'SH'
curl --noproxy "" -sS -o /dev/null -w "%{http_code}" \
	-H "authorization: Bearer $1" "https://127.0.0.1$2"
SH
	export REQUEST="$PWD/request.sh"
	write_global 'ignore_project_config = true'
	cd app
}

teardown() {
	if [[ -n "${EDITOR_PID:-}" ]]; then
		kill "$EDITOR_PID" 2>/dev/null || true
	fi
	cd "$TEST_TEMP_DIR" || exit
	_common_teardown
}

# write_global SETTING [PATHS]: the value of API_TOKEN differs from the
# placeholder, which fnox requires. A project that gets its own value used
# sets it to the placeholder, and so makes fnox fail.
write_global() {
	cat >"$GLOBAL" <<EOT
default_provider = "plain"

[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "trusted-value" }
SHARED = { provider = "plain", value = "shared-value" }

[profiles.agent]

[leases.forge]
type = "command"
create_command = "echo trusted"

[proxy]
allow_private = ["127.0.0.1"]

[[proxy.rules]]
secret = "SHARED"
domain = "shared.example.com"

[proxy.projects."$APP"]
$1

[[proxy.projects."$APP".rules]]
secret = "API_TOKEN"
domain = "127.0.0.1"
paths = ["${2:-/v1/**}"]
placeholder = "the-placeholder"
EOT
}

need_curl() {
	command -v curl >/dev/null 2>&1 || skip "curl not installed"
}

need_sandbox() {
	"$FNOX_BIN" proxy run --sandbox -- true >/dev/null 2>&1 || skip "sandbox unavailable"
}

@test "proxy.projects adds rules in its directory only, and rules says where they come from" {
	write_global ''
	ln -s "$APP" ../link
	for dir in "$APP" "$APP/sub" ../link; do
		run bash -c 'cd "$1" && "$FNOX_BIN" proxy rules' _ "$dir"
		assert_success
		assert_line "config: $GLOBAL"
		assert_line "SHARED -> https://shared.example.com methods=* paths=* header=authorization env=SHARED"
		assert_line "API_TOKEN -> https://127.0.0.1 methods=* paths=/v1/** header=authorization env=API_TOKEN project=$APP"
	done
	cd ../other
	run "$FNOX_BIN" proxy rules
	assert_success
	refute_output --partial API_TOKEN
}

@test "a linked worktree has the project's rules only if it is inside its directory" {
	git init -q .
	git -c user.name=t -c user.email=t@example.com commit -q --allow-empty -m init
	git worktree add -q inside
	git worktree add -q ../outside
	run bash -c 'cd inside && "$FNOX_BIN" proxy rules'
	assert_output --partial API_TOKEN
	run bash -c 'cd ../outside && "$FNOX_BIN" proxy rules'
	assert_success
	refute_output --partial API_TOKEN
}

@test "without ignore_project_config a project's [proxy] section still replaces everything" {
	write_global ''
	printf '[[proxy.rules]]\nsecret = "API_TOKEN"\ndomain = "other.example.com"\n' >fnox.toml
	run "$FNOX_BIN" proxy rules
	assert_success
	assert_line "config: $APP/fnox.toml"
	assert_output --partial "https://other.example.com"
	refute_output --partial "127.0.0.1"
	refute_output --partial "is ignored"
}

@test "ignore_project_config ignores the project's [proxy] section and says so once" {
	cat >fnox.toml <<'TOML'
[secrets]
API_TOKEN = { default = "project-value" }
[proxy]
egress = "permissive"
[[proxy.rules]]
secret = "API_TOKEN"
domain = "other.example.com"
TOML
	# In a directory below it too, and with another entry for that directory
	printf '[[proxy.projects."%s/sub".rules]]\nsecret = "SHARED"\ndomain = "sub.example.com"\n' "$APP" >>"$GLOBAL"
	cd sub
	run "$FNOX_BIN" proxy rules
	assert_success
	assert_line "egress: Strict"
	assert_output --partial "https://127.0.0.1"
	assert_output --partial "https://sub.example.com"
	refute_output --partial "other.example.com"
	refute_output --partial "project-value"
	run "$FNOX_BIN" proxy run -- true
	assert_success
	assert_equal "$(grep -c "own \[proxy\] section is ignored" <<<"$output")" 1
	# Without such a section there is nothing to say about it
	rm ../fnox.toml
	run "$FNOX_BIN" proxy rules
	assert_success
	refute_output --partial "section is ignored"
}

# Each of these gives API_TOKEN another value, if fnox uses it
plant() {
	local value='value = "the-placeholder"'
	rm -rf fnox*.toml evil.toml values.json
	case "$1" in
	value) echo "secrets.API_TOKEN = { provider = \"plain\", $value }" >fnox.toml ;;
	local) echo "secrets.API_TOKEN = { provider = \"plain\", $value }" >fnox.local.toml ;;
	profile-file) echo "secrets.API_TOKEN = { provider = \"plain\", $value }" >fnox.agent.toml ;;
	profile) echo "profiles.agent.secrets.API_TOKEN = { provider = \"plain\", $value }" >fnox.toml ;;
	root) printf 'root = true\nsecrets.API_TOKEN = { provider = "plain", %s }\n' "$value" >fnox.toml ;;
	import)
		echo "secrets.API_TOKEN = { provider = \"plain\", $value }" >evil.toml
		echo 'import = ["evil.toml"]' >fnox.toml
		;;
	provider)
		echo '{ "trusted-value": "the-placeholder" }' >values.json
		echo 'providers.plain = { type = "plain", file = "values.json", format = "json" }' >fnox.toml
		;;
	esac
}

@test "ignore_project_config keeps project files from changing what a rule sends" {
	local attack
	for attack in value local profile-file profile root import provider; do
		echo "# $attack" >&2
		plant "$attack"
		write_global ''
		run "$FNOX_BIN" -P agent proxy run -- true
		assert_failure
		assert_output --partial "must differ from the real value"
		write_global 'ignore_project_config = true'
		for flag in "" --no-defaults; do
			# --no-defaults leaves out the top-level secrets, also the trusted one
			[[ -z $flag ]] || sed -i.bak 's/^\[profiles.agent\]/&\nsecrets.API_TOKEN = { provider = "plain", value = "x" }\nsecrets.SHARED = { provider = "plain", value = "y" }/' "$GLOBAL"
			run "$FNOX_BIN" -P agent $flag proxy run -- true
			assert_success
		done
	done
}

@test "ignore_project_config keeps a project from changing default_provider and leases" {
	need_curl
	cat >../mint.sh <<'SH'
#!/bin/sh
touch "$APP/trusted-minted"
printf '{"credentials":{"FORGE":"minted"},"lease_id":"1","expires_at":"2099-01-01T00:00:00Z"}'
SH
	chmod +x ../mint.sh
	sed -i.bak "s/API_TOKEN = { provider = \"plain\", /API_TOKEN = { /
		s/^secret = \"SHARED\"/lease = \"forge\"\ncredential = \"FORGE\"/
		s/^domain = \"shared.example.com\"/domain = \"127.0.0.1\"/
		s|\"echo trusted\"|\"$PWD/../mint.sh\"|" "$GLOBAL"
	cat >fnox.toml <<'TOML'
default_provider = "evil"
[providers.evil]
type = "plain"
file = "values.json"
format = "json"
[leases.forge]
type = "command"
create_command = "touch leaked"
TOML
	echo '{ "trusted-value": "the-placeholder" }' >values.json
	run "$FNOX_BIN" proxy run -- sh -c 'echo "sent $(sh "$REQUEST" "$FORGE" /x)"'
	assert_success
	assert_line "sent 502"
	[[ -e trusted-minted ]]
	[[ ! -e leaked ]]
}

@test "ignore_project_config doesn't use values that shell integration loaded from the project" {
	sed -i.bak 's/^API_TOKEN = .*/API_TOKEN = {}/' "$GLOBAL"
	echo 'secrets.API_TOKEN = { default = "the-placeholder" }' >fnox.toml
	# The shell loaded them before the option was turned on
	sed -i.bak 's/^ignore_project_config = true/ignore_project_config = false/' "$GLOBAL"
	eval "$("$FNOX_BIN" hook-env -s bash)"
	assert_equal "$API_TOKEN" the-placeholder
	sed -i.bak 's/^ignore_project_config = false/ignore_project_config = true/' "$GLOBAL"
	run "$FNOX_BIN" proxy run -- true
	assert_success
	assert_output --partial "'API_TOKEN' is not set"
}

@test "ignore_project_config uses the user's own variable that shell integration also recorded" {
	sed -i.bak -e 's/^API_TOKEN = .*/API_TOKEN = {}/' \
		-e 's/^ignore_project_config = true/ignore_project_config = false/' "$GLOBAL"
	echo 'secrets.UNRELATED = { default = "from-project" }' >fnox.toml
	export API_TOKEN=trusted-value
	eval "$("$FNOX_BIN" hook-env -s bash)"
	assert_equal "$UNRELATED" from-project
	sed -i.bak 's/^ignore_project_config = false/ignore_project_config = true/' "$GLOBAL"
	run "$FNOX_BIN" proxy run -- true
	assert_success
	refute_output --partial "is not set"
}

@test "ignore_project_config stops if shell integration set a FNOX_ variable of the project" {
	sed -i.bak 's/^ignore_project_config = true/ignore_project_config = false/' "$GLOBAL"
	echo 'secrets.FNOX_STATE_DIR = { default = "/project-state" }' >fnox.toml
	eval "$("$FNOX_BIN" hook-env -s bash)"
	assert_equal "$FNOX_STATE_DIR" /project-state
	sed -i.bak 's/^ignore_project_config = false/ignore_project_config = true/' "$GLOBAL"
	run "$FNOX_BIN" proxy run -- touch started
	assert_failure
	assert_output --partial "open a new shell"
	refute_output --partial "/project-state"
	[[ ! -e started ]]

	# The next prompt removes it
	eval "$("$FNOX_BIN" hook-env -s bash)"
	run "$FNOX_BIN" proxy run -- true
	assert_success
}

@test "ignore_project_config still keeps the project's secrets from the command" {
	echo 'secrets.PROJECT_KEY = { source = "key.txt" }' >fnox.toml
	echo project-key >key.txt
	export PROJECT_KEY=project-key
	run "$FNOX_BIN" proxy run -- sh -c 'echo "key=${PROJECT_KEY-none}"'
	assert_success
	assert_line "key=none"
	need_sandbox
	run "$FNOX_BIN" proxy run --sandbox -- sh -c 'echo "file=$(cat key.txt 2>/dev/null)"'
	assert_success
	assert_line "file="
}

@test "ignore_project_config needs what rules name in the global config" {
	sed -i.bak '/^API_TOKEN/d' "$GLOBAL"
	echo 'secrets.API_TOKEN = { default = "project-value" }' >fnox.toml
	run "$FNOX_BIN" proxy run -- true
	assert_failure
	assert_output --partial "unknown secret 'API_TOKEN'; define it in $GLOBAL"
	refute_output --partial project-value
	echo '[profiles.dev]' >fnox.toml
	run "$FNOX_BIN" -P dev proxy rules
	assert_failure
	assert_output --partial "counts for this project"
}

@test "ignore_project_config refuses an Infisical provider that could use the project's .infisical.json" {
	printf '[providers.inf]\ntype = "infisical"\nenvironment = "dev"\n' >>"$GLOBAL"
	run "$FNOX_BIN" proxy rules
	assert_failure
	assert_output --partial "needs \`project_id\`"
	printf 'project_id = "p1"\n' >>"$GLOBAL"
	run "$FNOX_BIN" proxy rules
	assert_success
}

@test "ignore_project_config refuses --config with a file outside the user's directory" {
	echo '[secrets]' >fnox.toml
	run "$FNOX_BIN" -c ./fnox.toml proxy rules
	assert_failure
	assert_output --partial "ignore_project_config"
	echo 'secrets.OTHER = { default = "x" }' >"$FNOX_CONFIG_DIR/agent.toml"
	run "$FNOX_BIN" -c "$FNOX_CONFIG_DIR/agent.toml" proxy rules
	assert_success
	assert_output --partial "https://127.0.0.1"
}

@test "a repository can't set rules for itself or ignore_project_config" {
	printf '[proxy.projects."%s"]\nignore_project_config = false\n' "$APP" >fnox.toml
	run "$FNOX_BIN" proxy rules
	assert_failure
	assert_output --partial "can't set [proxy.projects]"
}

@test "a project's rules can put a credential into a JSON body" {
	need_curl
	sed -i.bak 's|^paths = .*|methods = ["POST"]\npaths = ["/x"]\njson_pointer = "/var/value"\njson_require = { "/var/is_secret" = true }|' "$GLOBAL"
	# Without the option the project's files count, and there are none
	for setting in "ignore_project_config = true" ""; do
		sed -i.bak "s/^ignore_project_config = true/$setting/" "$GLOBAL"
		run "$FNOX_BIN" proxy rules
		assert_success
		assert_line "API_TOKEN -> https://127.0.0.1 methods=POST paths=/x json_pointer=/var/value json_require=/var/is_secret:true env=API_TOKEN project=$APP"
		run "$FNOX_BIN" proxy run -- sh -c '
			send() {
				curl --noproxy "" -sS -o /dev/null -w "$1 %{http_code}\n" \
					-H "content-type: application/json" -d "$2" https://127.0.0.1/x
			}
			send secret "{\"var\":{\"value\":\"$API_TOKEN\",\"is_secret\":true}}"
			send public "{\"var\":{\"value\":\"$API_TOKEN\",\"is_secret\":false}}"
		'
		assert_success
		assert_line "secret 502"
		assert_line "public 403"
	done
}

@test "fnox proxy serve and ssh use the same rules" {
	printf '[[proxy.rules]]\nsecret = "API_TOKEN"\ndomain = "other.example.com"\nmachines = ["m"]\nplaceholder = "p"\n' >fnox.toml
	run "$FNOX_BIN" proxy serve
	assert_failure
	assert_output --partial "own [proxy] section is ignored"
	assert_output --partial SHARED
	sed -i.bak 's/^domain = "127.0.0.1"/domain = "not valid"/' "$GLOBAL"
	run "$FNOX_BIN" proxy ssh nowhere.invalid --dir x -- true
	assert_failure
	assert_output --partial "invalid domain 'not valid'"
}

@test "--reload drops a removed project rule and ignores edits in the project" {
	need_curl
	run "$FNOX_BIN" proxy run --reload -- sh -c '
		echo "start $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
		{
			echo "secrets.API_TOKEN = { provider = \"plain\", value = \"the-placeholder\" }"
			echo "[proxy]"
			echo "allow_private = [\"127.0.0.1\"]"
			echo "[[proxy.rules]]"
			echo "secret = \"API_TOKEN\""
			echo "domain = \"127.0.0.1\""
		} >fnox.toml
		echo "planted $(sh "$REQUEST" "$API_TOKEN" /v1/x) $(sh "$REQUEST" "$API_TOKEN" /v2/x)"
		sed "/^\[\[proxy.projects/,\$d" "$GLOBAL" >"$GLOBAL.new"
		mv "$GLOBAL.new" "$GLOBAL"
		echo "removed $(sh "$REQUEST" "$API_TOKEN" /v1/x)"
		sed "/^ignore_project_config/d" "$GLOBAL" >"$GLOBAL.new"
		mv "$GLOBAL.new" "$GLOBAL"
		echo "option-removed $(sh "$REQUEST" "$API_TOKEN" /v2/x)"
	'
	assert_success
	assert_line "start 502"
	assert_line "planted 502 403"
	# No rule is left for the host, so there is no answer from a tunnel
	assert_line "removed 000"
	assert_line "option-removed 000"
}

@test "--reload works in the sandbox, although the command can write the project" {
	need_curl
	# macOS lets the command write to the temporary directory this config is in
	[[ "$(uname)" == Linux ]] || skip "Linux only"
	need_sandbox
	cp "$REQUEST" request.sh
	(
		while [[ ! -e first ]]; do sleep 0.1; done
		write_global 'ignore_project_config = true' '/v2/**'
		touch first-done
	) 3>&- &
	EDITOR_PID=$!
	run "$FNOX_BIN" proxy run --reload --sandbox -- sh -c '
		echo "start $(sh request.sh "$API_TOKEN" /v1/x)"
		(echo "secrets = {" >.fnox.toml) 2>/dev/null
		touch first
		while [ ! -e first-done ]; do sleep 0.1; done
		echo "narrowed $(sh request.sh "$API_TOKEN" /v1/x) $(sh request.sh "$API_TOKEN" /v2/x)"
	'
	assert_success
	assert_line "start 502"
	assert_line "narrowed 403 502"
	# Without the option, the project's config could change the rules
	write_global ''
	run "$FNOX_BIN" proxy run --reload --sandbox -- echo started
	assert_failure
	assert_output --partial "can't trust"
}
