# Guards are hooks; a denial means stop and ask

- **Date:** 2026-12-24
- **Status:** in use (prod-guard); git-guard ships in a later release
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [prod_guard.py](../hooks/prod_guard.py)
- **Licence:** MIT (this repository)

## What it is

Safety rules that matter run as pre-tool-use hooks, not as sentences in a prompt. A denial or an "ask" is final
for the agent: it stops and asks a human, and never routes around the guard with another shell, a wrapper
script or another account.

## Why

A rule in a prompt is a suggestion a long session forgets. A hook runs on every call.

## A hook is a layer, not the boundary

A hook sees the text of a command, and no parser of shell text sees every form a command can take (wrappers
and their options, shell keywords, `env -S`, a shell fed from a pipe, a script file, expansions resolved only
at run time). So a hook catches the usual mistakes early, and it can never catch everything. The boundary is
on the server: branch rules that require a pull request on protected branches, and agent tokens that cannot
bypass them. Configure those first; add hooks on top.

**git-guard** (no push to protected branches, no force-push, no merge, no `--admin`, no skipped hooks) ships in
a later release, described exactly that way: an early-warning layer with its known limits listed, on top of
server-side branch rules. Until then, protect branches on the server only.

## Evidence it worked

Three review rounds of an earlier git-guard each found new shell forms that got past it (wrapper options,
`bash -o ... -c`, `if ...; then`, `{ ...; }`, a REST merge without an explicit method). Fixing them one by one
did not converge, which is the reason for the rule above. prod-guard is tested on real hook input; its own
limits are listed in its header. Not measured: denials per week.

## How to adopt it

Set server-side branch rules. Then `install.sh` copies `hooks/` and merges them into Claude Code's
`settings.json`; production hosts come from a local untracked file.
