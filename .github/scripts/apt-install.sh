#!/usr/bin/env bash
# Installs Ubuntu packages for CI, retrying when the package mirrors fail.
#
# A mirror that stalls for a minute or two makes `apt-get update` exit 100
# ("does not have a Release file") and would fail the whole job, so the
# update and install are retried with a growing pause before giving up.
#
# Usage: .github/scripts/apt-install.sh <package>...
set -euo pipefail

if [ "$#" -eq 0 ]; then
	echo "usage: $0 <package>..." >&2
	exit 2
fi

# Prefer the main Ubuntu archive over the Azure mirror.
if [ -f /etc/apt/apt-mirrors.txt ]; then
	sudo sed -i 's|http://azure.archive.ubuntu.com/ubuntu|https://archive.ubuntu.com/ubuntu|g' /etc/apt/apt-mirrors.txt
fi

apt_opts=(-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30)
attempts=4
for attempt in $(seq 1 "$attempts"); do
	if sudo apt-get "${apt_opts[@]}" update &&
		sudo apt-get "${apt_opts[@]}" install -y "$@"; then
		exit 0
	fi
	if [ "$attempt" -lt "$attempts" ]; then
		delay=$((15 * 2 ** (attempt - 1)))
		echo "::warning::apt failed (attempt $attempt of $attempts); retrying in ${delay}s"
		sleep "$delay"
	fi
done
echo "::error::apt failed after $attempts attempts"
exit 1
