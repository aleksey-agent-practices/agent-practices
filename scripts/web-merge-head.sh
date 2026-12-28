#!/usr/bin/env bash
# Prints SHA when GitHub's API says the commit is a GitHub web merge: verified, signature reason "valid",
# committer GitHub's web-flow identity, and exactly two parents. Prints nothing otherwise, including on any API
# error, so the privacy gate then scans the commit in full (fail closed).
#   usage: scripts/web-merge-head.sh SHA      (needs gh, jq, GH_TOKEN and GITHUB_REPOSITORY; reads only)
# Only use on pushes to main. This relies on branch protection requiring reviewed PRs and blocking
# direct pushes so unreviewed changes cannot replace the verifier or the gate.
set -u
set -o pipefail
sha=${1:-}
case $sha in
  ''|*[!0-9a-f]*) exit 0 ;;
esac
[ ${#sha} -eq 40 ] || exit 0
[ -n "${GITHUB_REPOSITORY:-}" ] || exit 0
web_email="noreply""@""github.com"
# Require exactly one response. A failed gh must veto even a complete, valid-looking body.
gh api "repos/$GITHUB_REPOSITORY/commits/$sha" 2>/dev/null |
  jq -es --arg sha "$sha" --arg web "$web_email" '
    length == 1 and (.[0] |
      (.sha == $sha) and
      (.commit.verification.verified == true) and
      (.commit.verification.reason == "valid") and
      (.commit.committer.name == "GitHub") and
      (.commit.committer.email == $web) and
      (.committer.login == "web-flow") and
      ((.parents | type) == "array") and
      ((.parents | length) == 2))
  ' >/dev/null 2>&1 || exit 0
printf '%s\n' "$sha"
