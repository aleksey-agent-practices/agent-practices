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
