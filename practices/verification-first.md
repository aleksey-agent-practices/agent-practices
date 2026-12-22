# Verification first

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [SKILL.md](../skills/verify/SKILL.md)
- **Licence:** MIT (this repository)

## What it is

A change is done only when the agent has run the real artifact on its user path and seen the result. The proof goes under an Evidence heading in the PR body: commit, environment, action, end state, side effects, artifacts, and what was not verified. A checker (`evidence.py`) rejects a section without a matching commit, an artifact or command output, or a Not verified entry.

## Why

Agents report "done" when tests pass or the app opens. Both happen while the changed path is broken: tests that never touch it, a stale build, a screenshot of the start screen.

## Evidence it worked

The rule came out of repeated review findings of one kind: "claimed done, changed path never run". The checker turns the shape of the proof into a hard check; it cannot check truth, so reviewers still open the artifacts. Not measured: how often evidence was present but wrong.

## How to adopt it

Install the `verify` skill, use `templates/evidence.md` in the PR template, and run `evidence.py --head <sha>` in CI or before asking for review.
