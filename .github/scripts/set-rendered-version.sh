#!/usr/bin/env bash
# Puts the new version into the files that `mise run render` makes from the CLI.
#
# `communique release start` runs this as release.after_version in communique.toml,
# in a temporary checkout with the new version in Cargo.toml already. Rendering would
# compile fnox, and so run the build scripts of its dependencies, in a job with a
# token that can push and publish. The version is all that differs, and CI fails if
# the files aren't what `mise run render` makes.
#
# Environment:
#   COMMUNIQUE_VERSION  the new version, such as 1.2.3
set -euo pipefail

version="${COMMUNIQUE_VERSION:?}"
# Also keeps sed's special characters out of the replacements below.
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	echo "unexpected version: $version" >&2
	exit 1
fi

# Replaces the version in the one line of a file that starts with a text.
replace() {
	local file="$1" start="$2" end="$3" found
	found="$(grep -cE "^${start}[0-9]+\.[0-9]+\.[0-9]+${end}\$" "$file")" || true
	if [ "$found" != 1 ]; then
		echo "expected one line with the version in $file, found $found" >&2
		exit 1
	fi
	sed -i.bak -E "s/^(${start})[0-9]+\.[0-9]+\.[0-9]+(${end})\$/\1${version}\2/" "$file"
	rm "$file.bak"
}

replace fnox.usage.kdl 'version "' '"'
replace docs/cli/commands.json '  "version": "' '",'
replace docs/cli/index.md '\*\*Version:\*\* ' ''
