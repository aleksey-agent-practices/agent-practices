# Guards are hooks; a denial means stop and ask

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [git_guard.py](../hooks/git_guard.py)
- **Licence:** MIT (this repository)

## What it is

Safety rules that matter run as pre-tool-use hooks, not as sentences in a prompt: no push to protected branches, no force-push, no merge, no `--admin`, no `--no-verify`; production hosts ask first. A denial is final for the agent: it stops and asks a human.

## Why

A rule in a prompt is a suggestion a long session forgets. A hook runs on every call, and agents that route around a denial (another shell, a wrapper script) are the failure the hook exists for.

## Evidence it worked

The hooks here are tested on real hook input, including commands nested in `bash -c` and `$( )`, wrapper options, here-strings and the evasions two review rounds found. Those rounds also showed the limit: each round found new shell forms a text parser misses. So the hook is an early warning, and the boundary is on the server: branch rules requiring a pull request, and agent tokens that cannot bypass them. Not measured: denials per week.

## How to adopt it

`install.sh` copies `hooks/` and merges them into Claude Code's `settings.json`; protected branches come from local config.
