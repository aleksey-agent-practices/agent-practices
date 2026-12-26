#!/bin/sh
# Check a pull request from a fork with the deny list, before merging it.
#
#   scripts/check-fork-pr.sh <pull request number>
#
# Run it from a clean checkout of origin/main, with the deny list in PRIVACY_DENYLIST or .privacy-denylist.
# The fork's commits are fetched as data and never checked out: the gate that runs is main's own copy, and
# no file from the fork is executed next to the deny list.
set -eu
pr=${1:-}
case $pr in
  '' | *[!0-9]*) echo "usage: scripts/check-fork-pr.sh <pull request number>" >&2; exit 2 ;;
esac
root=$(git rev-parse --show-toplevel)
cd "$root"
git fetch -q --no-tags origin "+refs/heads/main:refs/remotes/origin/main" "+refs/pull/$pr/head:refs/remotes/origin/pr/$pr"
if [ "$(git rev-parse HEAD)" != "$(git rev-parse refs/remotes/origin/main)" ]; then
  echo "check-fork-pr: HEAD is not origin/main; run 'git switch --detach origin/main' first" >&2
  exit 2
fi
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "check-fork-pr: the checkout has local changes; the gate must be main's own copy" >&2
  exit 2
fi
exec python3 -I scripts/privacy-gate.py --commits "refs/remotes/origin/main..refs/remotes/origin/pr/$pr"
