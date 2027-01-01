# Corrections ledger

One row per finding a reviewer or the owner made more than once. Each row names the deterministic check
(lint rule, type, test, hook, CI step) that now catches it, so the same correction is never written a third time.
Add the row in the PR that adds the check. Prefer a check over another sentence in AGENTS.md or a skill;
if no check is possible yet, write "none yet" and why, and open a follow-up.

| Date | Finding (seen twice) | Where it came up | Check that now enforces it | Added in |
|------|----------------------|------------------|----------------------------|----------|
| 2026-12-24 | Side effect: an installer evidence run wrote to a live data dir. A scratch HOME was set, but the bb target took its data dir from the agent's environment, so the live instructions and skills every thread reads changed without approval. | PR 1, round-4 installer evidence (reported by the coordinator) | `install.sh --target bb` needs an explicit `--data-dir` and never reads the environment; it prints every target path before writing; `tests/test_install.py` refuses a data dir outside the test's temp folder or one holding a `bb.db` without a fixture marker, and checks an environment data dir is left untouched | install-guard branch |
| 2026-12-28 | Empty merges and prefiltered API fixtures hid gaps in the web-merge exemption. | PR 7, rounds 1 and 2 | `WebMergeHead.test_matrix` isolates the merge diff and message findings. `WebMergeHeadScript.test_api_responses` runs the real jq filter on raw responses. | PR 7 |
| 2027-01-01 | A deny list weaker than it looked: the main secret held only a dash (every hyphen matched, 1,520 findings), and a spaced name missed its joined spelling. | Main's privacy gate after the 1 Jan merges; the coordinator's plant check | `scripts/privacy-gate.py` refuses an entry under 3 characters or with no letter or digit (exit 2) and matches each entry in any spacing: `tests/test_privacy_gate.py::PlantedCases.test_a_too_short_denylist_entry_is_a_setup_error`, `tests/test_privacy_gate.py::PlantedCases.test_denylist_entry_catches_its_spaced_and_joined_spellings`, `tests/test_privacy_gate.py::PlantedCases.test_denylist_entry_forms_all_normalise_to_one_name` | this PR |
