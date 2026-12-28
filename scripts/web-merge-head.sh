#!/usr/bin/env bash
# Prints SHA when GitHub's API says the commit is a GitHub web merge: verified, signature reason "valid",
# committer GitHub's web-flow identity, and exactly two parents. Prints nothing otherwise, including on any API
# error, so the privacy gate then scans the commit in full (fail closed).
#   usage: scripts/web-merge-head.sh SHA      (needs gh, GH_TOKEN and GITHUB_REPOSITORY; reads only)
set -u
sha=${1:-}
case $sha in
  ''|*[!0-9a-f]*) exit 0 ;;
esac
[ ${#sha} -eq 40 ] || exit 0
[ -n "${GITHUB_REPOSITORY:-}" ] || exit 0
web_email="noreply""@""github.com"
got=$(gh api "repos/$GITHUB_REPOSITORY/commits/$sha" \
  --jq '[.sha, (.commit.verification.verified|tostring), .commit.verification.reason, .commit.committer.name, .commit.committer.email, (.parents|length|tostring)] | join(" ")' \
  2>/dev/null) || exit 0
[ "$got" = "$sha true valid GitHub $web_email 2" ] && printf '%s\n' "$sha"
exit 0
