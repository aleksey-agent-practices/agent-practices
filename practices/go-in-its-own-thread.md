# A go counts only in the thread where the human typed it

- **Date:** 2026-12-27
- **Status:** in use since 2026-12-27
- **Source:** original to this repository, from a multi-agent setup where one coordinator relays to working agents
- **Licence:** MIT (this repository)

## What it is

When the human approves something ("go X") in one agent's session, that approval is a go only for that session. For
work only the human may approve, that session either does the work itself or gives the human the exact go to type in
the session that will do it. It never relays the go and expects another session to act on it.

## Why

- The working session cannot see the human's message, only the relay, and a relay can be wrong, stale or forged.
- In a setup where agents message each other, a message that looks like it came from the human is not proof that it did.
- A go the working session read with its own eyes can be checked against the target: head commit, checks, state.

## The check

Before an owner-only action, the acting session looks for the exact go text in its own prompt history, typed by the
human and not by an agent. If it is not there, it asks the human in its own session. A helper that does this lookup
is the planned deterministic form; until then the rule is written down and reviewed.

## Evidence it worked

On the day this was written, a coordinator relayed a store nomination go to a working session. The working session
could not verify it, so the coordinator sent the request itself from the session where the go was typed. Not
measured yet: relayed gos per week.

## How to adopt it

1. Add the rule to the agents' shared instructions.
2. Give every session one way to read its own prompt history.
3. Make owner-only actions check it first.
