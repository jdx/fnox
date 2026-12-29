#!/usr/bin/env bash
# Decides whether a pull request changes documentation only, so that ci.yml can
# build the docs instead of running the Rust jobs.
#
# Prints `docs_only=true` or `docs_only=false` for $GITHUB_OUTPUT, and the
# reason on stderr. Anything it cannot decide is `false`, which runs full CI.
set -uo pipefail

full_ci() {
	echo "Full CI: $1" >&2
	echo "docs_only=false"
	exit 0
}

# Paths that no Rust build, test, lint or render step reads.
is_docs() {
	case "$1" in
	# Generated from the CLI by `mise run render`; ci-other checks for drift.
	docs/cli/* | docs/public/schema.json) return 1 ;;
	# Part of `mise run render`.
	docs/.vitepress/cli-pages.mjs) return 1 ;;
	# Read by the push_targets test every_target_field_is_documented.
	docs/targets/*) return 1 ;;
	docs/*.md | docs/.vitepress/* | docs/public/*) return 0 ;;
	README.md | CONTRIBUTING.md | SECURITY.md | AGENTS.md | CLAUDE.md) return 0 ;;
	*) return 1 ;;
	esac
}

[[ "${EVENT_NAME:-}" == pull_request ]] || full_ci "not a pull request"
[[ -n "${BASE_SHA:-}" && -n "${HEAD_SHA:-}" ]] || full_ci "missing base or head commit"
# Changing a pull request's base does not start a new run. A stacked pull
# request could pass here against its parent and then be pointed at the default
# branch with the parent's code in its diff, so it always gets full CI.
[[ -n "${BASE_REF:-}" && "$BASE_REF" == "${DEFAULT_BRANCH:-}" ]] ||
	full_ci "the base is not the default branch"

changed=$(mktemp) || full_ci "could not create a temporary file"
trap 'rm -f "$changed"' EXIT

# Three dots: everything since the merge base, not only the last push.
# --no-renames lists both paths of a move, so moving source into docs/ counts.
git diff --name-only --no-renames -z "$BASE_SHA...$HEAD_SHA" >"$changed" ||
	full_ci "could not compute the diff"
[[ -s "$changed" ]] || full_ci "the diff is empty"

while IFS= read -r -d '' path; do
	is_docs "$path" || full_ci "$(printf '%q is not documentation' "$path")"
done <"$changed"

echo "Only documentation changed" >&2
echo "docs_only=true"
