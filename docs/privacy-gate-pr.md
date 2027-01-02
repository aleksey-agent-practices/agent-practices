# The deny list on pull requests (privacy-gate-pr)

`.github/workflows/privacy-gate-pr.yml` runs main's privacy gate with the deny list over a pull request's commits.
It runs on `workflow_run` after `ci`, so the file and the gate always come from `main`. It posts its result as a
commit status on the pull request's head commit.

## The two statuses

| Context | Posted by | For | What it checks |
|---|---|---|---|
| `privacy-gate-pr` | the privacy-gate GitHub App | pull requests from this repository | main's gate with the deny list |
| `privacy-gate-fork` | `GITHUB_TOKEN` (github-actions) | pull requests from forks | main's gate, built-in rules only |

The two never share a context, and `tests/test_privacy_gate.py::ForkCheck.test_each_job_posts_its_own_context`
pins that. A commit status belongs to the SHA across the whole repository, and the newest status of a context
wins. The round 1 review of [PR 20](https://github.com/aleksey-agent-practices/agent-practices/pull/20) found
that with one shared name, a fork pull request opened on the head commit of a failing same-repository pull
request would overwrite its deny-list failure with a built-in-rules success (`.github/workflows/privacy-gate-pr.yml`
now splits them).

Only `privacy-gate-pr` can count for a merge, and only from the App. Anyone with `statuses: write` can post any
context name: a same-repository pull request's own `ci.yml` (it runs with a `GITHUB_TOKEN`), or any writer
through the API. So the ruleset requires `privacy-gate-pr` with the App as its expected source, and no other
poster satisfies it.

## Owner steps (once, after this workflow is on main)

1. **Create the GitHub App** `privacy-gate` on the account that owns this repository. Give it one repository
   permission: Commit statuses, read and write. No webhook, no other permissions. Install it on this
   repository only. Add it to the access manifest of the accounts you keep.
2. **Set three secrets in the `privacy-gate` environment** (deployment branches: `main` only):
   `PRIVACY_DENYLIST` (the deny list, one entry per line), `PRIVACY_GATE_APP_CLIENT_ID` (the App's Client ID)
   and `PRIVACY_GATE_APP_KEY` (a private key generated for the App).
3. **Require the check in the ruleset for `main`.** Add the rule "Require status checks to pass", with the
   check `privacy-gate-pr` and its source set to the privacy-gate App (the ruleset's expected source, its
   integration id), not "any source". Keep `ci`'s own checks as they are.
4. **Check the first pull request after the merge.** The workflow cannot run before it is on main (`workflow_run`
   only runs from the default branch):
   - `privacy-gate-pr` appears on the head commit, posted by the App;
   - a pull request that adds a deny-list word gets `privacy-gate-pr: failure`;
   - a pull request from a fork gets only `privacy-gate-fork`, never `privacy-gate-pr`.

Until steps 1 to 3 are done, the job runs the gate but posts nothing (it has no App token), and nothing is
required. That is no weaker than before: privacy-gate-target never started at all.

## What the required check closes

- **A pull request that breaks or renames `ci`.** `privacy-gate-pr.yml` starts only after a `ci` run. A pull
  request that breaks `ci.yml`, or a conflicting pull request (which starts no `pull_request` workflows), gets
  no status at all. A required check that is missing blocks the merge.
- **A status posted by someone else.** Only the App's status counts.

## Pull requests from forks

A fork pull request cannot get `privacy-gate-pr` on its own. To take one in, a maintainer:

1. reads the whole diff, including any change under `.github/`;
2. runs `scripts/check-fork-pr.sh <number>` with the deny list set, from a clean checkout of `origin/main`
   (CONTRIBUTING.md);
3. pushes the same commits to a branch in this repository and opens a pull request from it. Its `ci` run
   triggers `privacy-gate-denylist`, which posts `privacy-gate-pr` on those commits.

## Known limits

- The App's private key is in the `privacy-gate` environment, which only `main`'s workflows can use. Anyone who
  can push to `main`, or change the environment, can post as the App. This is the same trust as the deny list
  itself.
- `workflow_run` does not run for a pull request whose `ci` run never starts. The required check (step 3) is
  what turns that into a blocked merge. Without step 3, a missing status is silent.
