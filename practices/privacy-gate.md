# A privacy gate before anything is published

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [privacy-gate.py](../scripts/privacy-gate.py)
- **Licence:** MIT (this repository)

## What it is

Every file and commit message bound for a public repo is scanned for secrets, email addresses, IPs, hostnames outside an allowlist, absolute home paths, agent-tool object ids, and a private deny list kept outside the repo (a CI secret and an untracked local file). Locally a missing deny list fails, so a run that skips the private words never looks like a full pass; in CI, before the secret exists, the built-in rules run and the job shows a visible warning that the deny list was skipped. Deny-list hits never print the matched word.

## Why

Practices extracted from private work carry private names, hosts and ids in examples, paths and commit messages. A human skim misses them.

## Evidence it worked

While building this repo the gate caught private names in copied examples, link-host allowlists and identifiers in code before the first commit. Its tests plant one case per rule.

## How to adopt it

Run it in CI (`.github/workflows/ci.yml`) and as a pre-commit hook (`install.sh --pre-commit yes`).
