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
