# Changelog

## Unreleased

### Added

- Practices: agent-first (the human gets only one-time grants and a closed list of must-stay-human items), and
  a go counts only in the thread where it was typed. Both are practice notes: nothing on them is built in this repo.
- `scripts/practice-claims.py` (CI step "Practice claims"): a tripwire, not complete and not a security control.
  It flags a built claim without an existing file and test in this repo, listed guarantee words on a "practice
  notes" page, and "in use" on a new page; it fails on no pages, an open code fence or a path outside the repo.

### Changed

- CI: the deny list on pull requests moves from `pull_request_target` (`.github/workflows/privacy-gate-target.yml`,
  removed) to `workflow_run` after ci (`.github/workflows/privacy-gate-pr.yml`). GitHub blocks `pull_request_target`
  on public repositories by default, so the old workflow never started: every run since 27 Dec 2026 was a
  startup_failure and the deny list never ran on a pull request. The new workflow runs main's copy, checks out main
  only, fetches the head as git objects, and posts its result as a commit status on the pull request's head commit.
  Pull requests from this repository get `privacy-gate-pr` (the deny list), posted with the privacy-gate GitHub
  App's token so the ruleset can require it from that App only. Forks get `privacy-gate-fork` (built-in rules); the
  two never share a context. Owner steps: `docs/privacy-gate-pr.md`.
- CI (replaced by `.github/workflows/privacy-gate-pr.yml`, above; that workflow never started): the
  pull_request_target jobs (deny list, forks) move to `privacy-gate-target.yml` and no longer check out the pull
  request at all: the base commit is the worktree and the change is fetched as git objects, as
  `scripts/check-fork-pr.sh` does. `ci.yml` keeps only `pull_request` and `push` jobs. Deny-list hits on pull
  requests print a count only (public logs). A test pins both rules.

### Added (seed)

- `core/AGENTS.md`: generic rules (generative UI, report order, verification first, reviews, cost and load
  balancing, guards are hooks, production hard rules, privacy) and `overlays/example/AGENTS.md`.
- Skills: `report-cards`, `verify`, `budget-pick` (accounts from a config file), `practices-contribute`.
- Hooks: `prod_guard.py` (hosts from local untracked config).
- `review/`: the review pipeline described, with a reference script and charters.
- `templates/`: corrections ledger, Evidence section, feature map entry.
- `practices/`: twelve practice pages.
- `scripts/privacy-gate.py`, CI (`privacy-gate` and `tests`; without the deny-list secret CI runs the built-in
  rules and warns that the deny list was skipped), and `install.sh --target claude-code|bb`.
- `evals/`: placeholder README for the harness regression runner.

### Security (after the seed review)

- privacy gate: never follows a tracked symlink (the link text is scanned); binary data is decoded as UTF-8 and
  UTF-16 and scanned, deny-list words need no word boundary there; compressed content, archives and PDFs fail; a file
  it cannot reach or read, or one over 20 MB, fails; failed git reads fail; `--commits` also scans author and
  committer names and emails, and binary files in full.
- CI: the deny-list job no longer runs on pull requests from forks (a hit count or pass/fail would let the
  author test guesses); `privacy-gate-fork` runs the base branch's gate on them without the deny list, and a
  maintainer runs `scripts/check-fork-pr.sh` (main's gate over the fork's commits as data) before merging one.
- prod-guard: a hosts file that exists but cannot be read or decoded, a dangling symlink, or a non-regular
  file (a FIFO cannot hang it) makes every call ask; a UTF-8 BOM no longer hides the first host.
- practices-contribute: the branch starts at `origin/main`, and the gate checks the one commit to be pushed,
  so earlier local commits are never published with it.
- install.sh: `--target bb` needs an explicit `--data-dir` (no longer read from `$BB_DATA_DIR`) and prints every
  target path before writing; the side effect that prompted it is in `docs/corrections.md`.

### Changed (review rounds 1-4)

- git-guard is not part of this release: three review rounds each found new shell forms that got past a
  text-parsing hook. It ships later as an early-warning layer; server-side branch rules are the boundary
  (`practices/guards-are-hooks.md`).
- prod-guard: asks before changes to the guards' own config and hooks, also after a `cd` into the config
  folders; asks on input it cannot read; `mode:` lines accept a trailing comment; limits listed in its header.
- privacy gate: CI never exposes the deny list to a `pull_request` run; pull requests get it only through a
  `pull_request_target` job with the base branch's workflow and gate, under a `privacy-gate` environment,
  which pushes to main use too; fork pull requests see the count of deny-list hits, never their locations;
  `--commits` scans every added line (hunk-aware); `*` wildcards; internal TLDs; masked hosts; actions pinned
  to commit SHAs.
- practices-contribute commits exactly its own files; evidence.py rejects an empty "Not verified" followed by
  a sibling bullet; review.py: home-folder check, `--post` needs a login, a bad config exits 3, paginated reviews.
- Tests for the pre-commit hook, overlays never being read, the gate's history scan, and isolation the review
  fakes enforce.
