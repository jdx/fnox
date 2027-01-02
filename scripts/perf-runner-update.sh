#!/usr/bin/env bash
# The `[deps.perf-runner.upgrade]` provider in mise.toml: pins the workflows
# given as arguments to the current digest of the perf-runner image's tag. It
# renames TAK_RUNNER to match, since the runner name ends in the image digest
# and a new image starts a new series of measurements. Runs in a copy of the
# files.
set -euo pipefail

image=jdx/perf-runner
pin="ghcr\.io/${image}:([A-Za-z0-9._-]+)@sha256:([a-f0-9]{64})"
pins=$(sed -nE "s|.*image: ${pin}.*|\1 \2|p" "$@" | sort -u)
if ! [[ $pins =~ ^([^[:space:]]+)\ ([a-f0-9]{64})$ ]]; then
	echo "the workflows do not all pin the same ghcr.io/$image image" >&2
	exit 1
fi
tag=${BASH_REMATCH[1]}
old=${BASH_REMATCH[2]}
token=$(curl -fsSL --retry 3 "https://ghcr.io/token?scope=repository:${image}:pull" | jq -r .token)
new=$(curl -fsSI --retry 3 -H "Authorization: Bearer $token" \
	-H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json" \
	"https://ghcr.io/v2/${image}/manifests/${tag}" |
	tr -d '\r' | sed -nE 's/^docker-content-digest: sha256:([a-f0-9]{64})$/\1/Ip')
if ! [[ $new =~ ^[a-f0-9]{64}$ ]]; then
	echo "could not read the digest of ghcr.io/$image:$tag" >&2
	exit 1
fi
if [ "$new" = "$old" ]; then
	exit 0
fi
for file in "$@"; do
	if grep -qvE -- "-img${old:0:8}\$" < <(grep -E '^ *TAK_RUNNER:' "$file"); then
		echo "TAK_RUNNER in $file does not name the image it runs on" >&2
		exit 1
	fi
	sed -i.bak -E \
		-e "s/^( *TAK_RUNNER: .*-img)${old:0:8}\$/\1${new:0:8}/" \
		-e "s/${old}/${new}/g" "$file"
	rm -f "$file.bak"
done
