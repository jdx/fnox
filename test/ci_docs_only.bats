#!/usr/bin/env bats

# .github/scripts/docs-only.sh decides whether a pull request can skip the
# Rust jobs.

setup() {
	load 'test_helper/common_setup'
	_common_setup --git
	export EVENT_NAME=pull_request BASE_REF=main DEFAULT_BRANCH=main
	mkdir -p docs/guide docs/cli src
	echo page >docs/guide/page.md
	echo generated >docs/cli/get.md
	echo code >src/main.rs
	git add docs src
	git commit -qm base
	BASE_SHA=$(git rev-parse HEAD)
	export BASE_SHA
}

teardown() {
	_common_teardown
}

# Commits a change to each path and runs the detection on the result.
detect() {
	local path
	for path in "$@"; do
		mkdir -p "$(dirname "$path")"
		echo change >>"$path"
		git add "$path"
		git commit -qm "change $path"
	done
	HEAD_SHA=$(git rev-parse HEAD)
	export HEAD_SHA
	run "$PROJECT_ROOT/.github/scripts/docs-only.sh"
	assert_success
}

@test "docs-only CI: documentation pages skip full CI" {
	detect docs/guide/page.md "docs/guide/new page.md" docs/.vitepress/navigation.mjs README.md
	assert_line "docs_only=true"
}

@test "docs-only CI: a docs commit after a code commit runs full CI" {
	detect src/main.rs docs/guide/page.md
	assert_line "docs_only=false"
}

@test "docs-only CI: files that Rust jobs read or generate run full CI" {
	local path
	for path in docs/cli/get.md docs/public/schema.json docs/targets/fly.md \
		docs/.vitepress/cli-pages.mjs fnox.usage.kdl mise.toml package.json \
		.github/workflows/ci.yml src/README.md; do
		git reset -q --hard "$BASE_SHA"
		detect docs/guide/page.md "$path"
		assert_line "docs_only=false"
	done
}

@test "docs-only CI: moving source into docs runs full CI" {
	git mv src/main.rs docs/guide/main.md
	git commit -qm move
	detect
	assert_line "docs_only=false"
}

@test "docs-only CI: changes already on the base branch do not count" {
	git checkout -qb feature
	echo change >>docs/guide/page.md
	git commit -qam docs
	git checkout -q main
	echo change >>src/main.rs
	git commit -qam code
	BASE_SHA=$(git rev-parse HEAD)
	git checkout -q feature
	detect
	assert_line "docs_only=true"
}

@test "docs-only CI: anything uncertain runs full CI" {
	detect
	assert_line "docs_only=false" # empty diff

	detect docs/guide/page.md
	assert_line "docs_only=true"
	EVENT_NAME=push detect
	assert_line "docs_only=false"
	BASE_REF=stacked detect
	assert_line "docs_only=false"
	BASE_SHA='' detect
	assert_line "docs_only=false"
	BASE_SHA=0123456789012345678901234567890123456789 detect
	assert_line "docs_only=false"
}
