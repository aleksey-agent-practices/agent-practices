# Changelog

## Unreleased

### Added (seed)

- `core/AGENTS.md`: generic rules (generative UI, report order, verification first, reviews, cost and load
  balancing, guards are hooks, production hard rules, privacy) and `overlays/example/AGENTS.md`.
- Skills: `report-cards`, `verify`, `budget-pick` (accounts from a config file), `practices-contribute`.
- Hooks: `git_guard.py`, `prod_guard.py` (hosts from local untracked config).
- `review/`: the review pipeline described, with a reference script and charters.
- `templates/`: corrections ledger, Evidence section, feature map entry.
- `practices/`: twelve practice pages.
- `scripts/privacy-gate.py`, CI (`privacy-gate` and `tests`; without the deny-list secret CI runs the built-in
  rules and warns that the deny list was skipped), and `install.sh --target claude-code|bb`.
- `evals/`: placeholder README for the harness regression runner.

### Fixed (review round 1)

- git-guard: gh option values no longer hide `pr merge`; the REST merge endpoint and GraphQL merge mutations,
  `--admin=...`, wrapper options (`env -i`, `sudo -u`, `timeout`, `/usr/bin/env`), `bash -lc`, glob refspecs,
  abbreviated long options, `git -c core.hooksPath` and a `cd` before an implicit push are handled.
- prod-guard: asks before any change to the guards' own config and hooks; `mode:` lines accept a trailing comment.
- privacy gate: CI runs the base branch's copy of the gate; `--commits` scans every added line; `*` wildcards in
  the deny list; internal TLDs; host findings are masked; actions are pinned to commit SHAs.
- practices-contribute: commits exactly the page, CHANGELOG.md and practices/README.md, and refuses to run when
  anything else is staged.
- review.py: no instructions or repo in the home folder above a reviewer; `--post` needs a login; a bad config
  exits 3; review pages are read correctly.
- Tests for the pre-commit hook, overlays never being read, every evasion above, and isolation the fakes check.

### Fixed (review round 2)

- git-guard: `bash -o pipefail -c`, `env -S`, shells reading a pipe or here-string (ask), `hooksPath` in any
  form, `GIT_CONFIG_*` (ask), refspecs with shell expansion (ask), `HEAD:heads/main`, `gh api` writes to refs,
  contents or branch settings, GraphQL ref mutations or queries from a file (ask); both guards ask on input they
  cannot read instead of failing open. The docs now say the hook is an early warning and the server is the
  boundary.
- CI: the deny-list secret is never reachable from a `pull_request` run; pull requests get it only through a
  `pull_request_target` job that runs the base branch's workflow and gate under a `privacy-gate` environment.
- privacy gate: added lines that start with `++ ` are scanned.
- evidence.py: an empty "Not verified:" followed by a sibling bullet fails.
- Tests split for the report-card secret and link-host rules, md and HTML escaping.
