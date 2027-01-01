# Corrections ledger

One row per finding a reviewer or the owner made more than once. Each row names the deterministic check
(lint rule, type, test, hook, CI step) that now catches it, so the same correction is never written a third time.
Add the row in the PR that adds the check. Prefer a check over another sentence in AGENTS.md or a skill;
if no check is possible yet, write "none yet" and why, and open a follow-up.

| Date | Finding (seen twice) | Where it came up | Check that now enforces it | Added in |
|------|----------------------|------------------|----------------------------|----------|
| 2026-12-24 | Side effect: an installer evidence run wrote to a live data dir. A scratch HOME was set, but the bb target took its data dir from the agent's environment, so the live instructions and skills every thread reads changed without approval. | PR 1, round-4 installer evidence (reported by the coordinator) | `install.sh --target bb` needs an explicit `--data-dir` and never reads the environment; it prints every target path before writing; `tests/test_install.py` refuses a data dir outside the test's temp folder or one holding a `bb.db` without a fixture marker, and checks an environment data dir is left untouched | install-guard branch |
| 2026-12-28 | Empty merges and prefiltered API fixtures hid gaps in the web-merge exemption. | PR 7, rounds 1 and 2 | `tests/test_privacy_gate.py::WebMergeHead.test_matrix` isolates the merge diff and message findings. `tests/test_privacy_gate.py::WebMergeHeadScript.test_api_responses` runs the real jq filter on raw responses. | PR 7 |
| 2026-12-31 | Ledger rows named checks that did not exist or cited no path (row 2 above named its tests without their file), and guard changes could land without a row. Before this, the ledger was not checked at all. | December retro, proposal 5 | `scripts/ledger-lint.py`, tested by `tests/test_ledger_lint.py::LedgerRows.test_repo_ledger_passes` and `tests/test_ledger_lint.py::PullRequestMode.test_a_rename_out_of_a_guarded_path_needs_a_row` | PR 12 |
| 2027-01-01 | A gate with triage kept growing edge cases. | PR 14, repeated review findings | `tests/test_mutants.py::Mutate.test_guard_survivor_fails_without_triage` and `tests/test_mutants.py::Mutate.test_binary_guard_fails_closed` | PR 14 |
| 2027-01-01 | Guard paths and inconclusive runs repeatedly escaped mutation checks. | PR 14, rounds 3 and 4 | `tests/test_mutants.py::GuardOutcomes.test_base_runner_and_patterns`, `tests/test_mutants.py::GuardOutcomes.test_symlink`, `tests/test_mutants.py::GuardOutcomes.test_import_error_before_test` | PR 14 |
| 2027-01-01 | Process status and shared files gave misleading mutation verdicts. | PR 14, rounds 4 and 5 | `tests/test_mutants.py::Verdict.test_mutant_exception_kills`, `tests/test_mutants.py::Verdict.test_exit_one_is_not_a_kill`, `tests/test_mutants.py::Verdict.test_state_does_not_cross_runs`, `tests/test_mutants.py::Verdict.test_neutral_change_detects_source_pin` | PR 14 |
