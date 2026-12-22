# One push per round, stop after three failed rounds

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [AGENTS.md](../core/AGENTS.md)
- **Licence:** MIT (this repository)

## What it is

A PR gets one push per fix round, and review runs only when CI is green and the round is complete. If a PR fails the review bar three times, the agent stops and reports the root cause (reviewer noise, a design problem, a moving target) with a proposal before a fourth round.

## Why

Each push costs CI time and a full review. A PR that keeps failing usually has a cause that more fixing does not touch.

## Evidence it worked

Not measured as a number. Qualitatively, third-round reports usually named a design problem rather than a missing fix.

## How to adopt it

The rule is in `core/AGENTS.md`.
