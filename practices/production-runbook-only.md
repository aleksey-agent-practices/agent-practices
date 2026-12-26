# Production: agents write the runbook, a human runs it

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [prod_guard.py](../hooks/prod_guard.py)
- **Licence:** MIT (this repository)

## What it is

Agents never write to production. Anything that names a production host (a command, or a script the command runs) asks a human first, every time, reads included. For production work the deliverable is a runbook of exact commands.

## Why

A regex cannot tell a read from a write, and the dangerous case looks harmless: a "local test" of a script that logs in to production.

## Evidence it worked

One "local test" of a rollback script took a production website down for about 11 hours. No repeat has been recorded since the guard was installed (a short record, so take this as an anecdote).

## How to adopt it

Fill the production section of your overlay, list the hosts in the untracked `prod-hosts` file, and install `prod-guard`.
