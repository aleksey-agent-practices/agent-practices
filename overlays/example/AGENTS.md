# Overlay: <PART NAME>

<!-- Copy this folder to overlays/<your-part>/ in a PRIVATE place (never this public repo), fill in every
     <PLACEHOLDER>, and put the result next to the agent-practices block in your instructions file
     (~/.claude/CLAUDE.md or <dataDir>/AGENTS.md), outside the begin/end markers. install.sh never reads,
     writes or overwrites overlays. -->

## Who is who

- **Owner:** <OWNER NAME>. Only their own reply in the thread counts as a go.
- **Agent identity:** agents act on <SERVICE, e.g. GitHub> only as `<AGENT LOGIN>`. Check with
  `<COMMAND THAT PRINTS THE LOGIN>` before any write; stop and report if it prints anything else.

## Production (hard rules)

- Production hosts: `<HOST 1>`, `<HOST 2>`. Also list them, one per line, in
  `~/.config/agent-practices/prod-hosts` so `prod-guard` asks before any command that names them.
- Production machines (no restarts, no installs, no container changes): `<MACHINE>`.
- Only `<PERSON>` deploys, from `<PLACE>`, with `<SCRIPT>`. Agents write the runbook.

## Branches

- Protected branches: `<main>`, `<release/*>`. Protect them on the server: a branch rule that requires a pull
  request, and agent tokens that cannot bypass it.

## Where work runs

- `<MACHINE A>`: <what runs there, e.g. coordination, reviews, light edits>.
- `<MACHINE B>`: <what runs there, e.g. simulators, builds, heavy suites>.
- Sections or projects new threads go into: `<SECTION>` for `<KIND OF WORK>`.

## Budget

- Accounts and reserves: in `~/.config/agent-practices/budget.json` (see `skills/budget-pick/`).
- Review date for these numbers: `<DATE>`.

## Privacy

- Private names that must never reach a public repo: `<COMPANY>`, `<PRODUCT>`, `<PEOPLE>`, `<HOSTS>`,
  `<ID PREFIXES>`. Put them, one per line, in the privacy gate's deny list (`PRIVACY_DENYLIST` secret in CI,
  untracked `.privacy-denylist` locally), not in this file if this file is ever shared.
