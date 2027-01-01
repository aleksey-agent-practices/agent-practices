# The mutation gate: what it guards against

`skills/verify/mutate.py` mutates the changed lines of guard files: the paths in `GUARDED` in `scripts/ledger-lint.py` (hooks, anything named like a guard, the privacy gate, the claims and ledger linters, and `skills/verify/`). It then runs the tests that name each file. A guard change passes only when at least one sampled mutant is killed. A survivor, or a mutant the gate cannot judge, fails the job.

## Threat model (owner's decision, 2 Jan 2027)

The gate guards against **accidentally weak tests on guard files**: tests that pass whatever the guard does, such as a test that never calls the changed branch or an assertion that always holds.

It does **not** guard against a hostile pull request author. The PR's own tests run in the same process and as the same user as the mutated code, so an author who wants to fool the gate can. The independent review of every PR and the owner's merge handle that case.

## What holds

- The base branch's `mutate.py` and the base branch's list of guarded paths judge the head. A PR cannot narrow either in the same change.
- A mutant counts as killed only when a test that passed on the baseline now fails or errors, read from the recorded test results. A test module that no longer imports also counts, when it passed on the baseline. An exit code alone never decides a kill.
- Each guard file gets a neutral edit (a canary) that must survive, so tests that pin a guard's exact source do not count as killing.
- Every run uses a fresh copy of the checkout and fresh, empty `HOME`, temporary, cache and config directories.
- Every unclear outcome fails closed: a skipped or unparsable mutant, a timeout, a signal, a missing or malformed result, an empty suite, a test-named or non-Python guard path, a symlink, or an odd file name.
- The only path that runs the head's own copy is a one-time bootstrap. It applies only when the base has no `mutate.py` **and** the base is exactly the commit named by `BOOTSTRAP_BASE` in `.github/workflows/ci.yml`.

## Known limits (accepted under this threat model)

These hold only against a hostile author, and the review covers them (each is visible in `skills/verify/mutate.py`):

- **The canary is fixed and public** (`pristine + "\npass\n"`). A test could pin the source prefix and kill every mid-file mutant.
- **The results can be forged in process.** The recorder runs in the same interpreter as the tests and the mutated code, so code under test can patch it or write the result file.
- **The sample can be re-rolled.** The seed is the head and base SHAs plus the path, with at most 10 sites per file, so amending a commit picks another sample.
- **The workflow can be edited.** Until the owner's ruleset requires the workflow from `main` (below), a PR can change or drop the mutants job in `.github/workflows/ci.yml`.
- **There is no sandbox.** Separate working copies isolate ordinary filesystem state, not hostile code running as the same user.

A gate that holds against a hostile author needs a different design, not another round on this one:

- the base's tests run against the mutated head;
- the test results are read out of process;
- the canary is randomised;
- every site is sampled;
- the workflow cannot be edited by a PR.

## Owner step (after merge)

In the organization's rulesets, create an active branch ruleset for `refs/heads/main` of this repository. Turn on "Require workflows to pass before merging", with `.github/workflows/ci.yml` at `refs/heads/main`. Until then the job runs on every PR, but nothing stops a PR from removing it.
