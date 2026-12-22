# Corrected twice becomes a check

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [corrections.md](../templates/corrections.md)
- **Licence:** MIT (this repository)

## What it is

When a reviewer or the owner corrects the same thing a second time, the fix is a deterministic check (a lint rule, type, test or hook) plus one row in the repo's corrections ledger, not another sentence in the instructions.

## Why

Instructions grow until agents skim them; the same correction then comes back. A check never gets skimmed.

## Evidence it worked

Not measured as a number. The ledger makes repeats visible: a third occurrence of a row with a check means the check is wrong.

## How to adopt it

Copy `templates/corrections.md` to `docs/corrections.md` in each repo.
