# Changelog

## Unreleased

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

### Changed (review rounds 1-4)

- install.sh: `--target bb` needs an explicit `--data-dir` (no longer read from `$BB_DATA_DIR`) and prints every
  target path before writing; the side effect that prompted it is in `docs/corrections.md`.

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
