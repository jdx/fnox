#!/usr/bin/env bash
# Makes fnox-touch-id-<target>.zip from each signed fnox-<target>.tar.gz: packs the
# program into a provisioned Fnox.app, has Apple check all apps in one request, and
# staples the answer to each.
#
# Usage: .github/scripts/notarize-touch-id-apps.sh <signing-identity> <dist> <target>...
#
# Environment: PROFILE_BASE64, APPLE_API_KEY_P8, APPLE_API_KEY_ID, APPLE_API_ISSUER_ID
set -euo pipefail

if [ "$#" -lt 3 ]; then
	echo "usage: $0 <signing-identity> <dist> <target>..." >&2
	exit 2
fi
for name in PROFILE_BASE64 APPLE_API_KEY_P8 APPLE_API_KEY_ID APPLE_API_ISSUER_ID; do
	if [ -z "${!name:-}" ]; then
		echo "::error::$name is empty" >&2
		exit 1
	fi
done

identity="$1"
dist="$2"
shift 2
scripts="$(cd "$(dirname "$0")" && pwd)"

# Outside the workspace, so no later step can sweep the keys into an artifact, and
# removed even when something fails.
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
printf '%s' "$PROFILE_BASE64" | base64 --decode >"$work/fnox.provisionprofile"
printf '%s' "$APPLE_API_KEY_P8" | base64 --decode >"$work/key.p8"

mkdir "$work/stage"
for target in "$@"; do
	mkdir "$work/$target"
	tar -xzf "$dist/fnox-$target.tar.gz" -C "$work/$target"
	"$scripts/package-touch-id-app.sh" \
		"$work/$target/fnox" "$work/fnox.provisionprofile" "$identity" "$work/stage/$target"
done

notary() {
	xcrun notarytool "$@" --key "$work/key.p8" \
		--key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID"
}

ditto -c -k --norsrc --noextattr "$work/stage" "$work/submission.zip"
# `--wait` is not a gate on its own: it can return zero on an Invalid submission, so
# the reported status is what decides.
result="$(notary submit "$work/submission.zip" --output-format json --timeout 30m --wait)"
echo "$result"
status="$(printf '%s' "$result" | plutil -extract status raw -o - -)"
id="$(printf '%s' "$result" | plutil -extract id raw -o - -)"
if [ "$status" != "Accepted" ]; then
	echo "::error::notarization returned $status for submission $id"
	notary log "$id" || true
	exit 1
fi
echo "notarized: submission $id"

for target in "$@"; do
	app="$work/stage/$target/Fnox.app"
	for attempt in 1 2 3; do
		if xcrun stapler staple "$app"; then
			break
		fi
		if [ "$attempt" -eq 3 ]; then
			echo "::error::Unable to staple the notarization ticket after $attempt attempts"
			exit 1
		fi
		sleep $((attempt * 5))
	done
	ditto -c -k --sequesterRsrc --keepParent "$app" "$dist/fnox-touch-id-$target.zip"
done
