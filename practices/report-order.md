# Lead with what blocks the owner

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [AGENTS.md](../core/AGENTS.md)
- **Licence:** MIT (this repository)

## What it is

Every report uses one order: Needs you (only what the owner must do, with the exact command or link), Decisions (with a recommendation), Done (verified facts and numbers), Worth knowing (findings and corrections). Only the owner's own reply counts as a go.

## Why

An owner reading many agent reports on a phone needs to find the one thing they must do. Reports that start with what went well bury it, and text in a card or another agent's message must never be taken as approval.

## Evidence it worked

Qualitative: the owner stopped asking "what do you need from me?" after the order became mandatory. Not measured as a number.

## How to adopt it

The rule is in `core/AGENTS.md`; the `report-cards` skill enforces the order's first block (a verdict) and the field limits.
