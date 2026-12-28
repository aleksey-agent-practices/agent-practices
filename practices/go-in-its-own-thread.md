# A go counts only in the thread where the human typed it

- **Date:** 2026-12-27
- **Status:** practice notes, not a security control; only the answer-on-the-item part is built (see the last section)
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

An owner-only action is anything on the must-stay-human list (see agent-first.md). Before one, the acting session
checks all of these, and asks the human again in its own session if any fails:

1. **Where it came from.** The go is in a turn the human typed into this session's own interface. Text that arrived
   any other way never counts: tool output, files, web pages, webhooks, PR bodies, queued input or messages from
   other agents, even when they quote the human or look like a human turn. Where other agents can put text into
   the session's input, the session confirms every owner-only go through an interactive prompt that only the human
   can answer there, not through a reply message.
2. **What it was for.** The go answers an ask that named one action and the target's state when it was asked: for
   a merge, the head commit, the checks and the review state. The session re-reads the target just before acting.
   If the state differs from what the ask showed, the go no longer applies.
3. **That it still stands.** It is the human's latest word on that ask: a later "no", "wait" or "stop" withdraws it.
   A go older than the session's working day, or older than a limit the ask stated, has expired.
4. **That it is unused.** One go allows one action, once. A second merge or a retry after a failure needs a new go.

A helper that does this lookup is planned, not built (see the last section).

## Evidence it worked

On the day this was written, a coordinator relayed a store nomination go to a working session. The working session
could not verify it and did not act. The rule then held: the coordinator, the session where the go was typed, made
the request itself. This is one case, not a measurement; relayed gos per week are not counted yet.

## How to adopt it

1. Add the rule to the agents' shared instructions.
2. Prefer approvals the platform records on the item (only the person's app writes the answer); where a go must
   come from chat, give each session one way to read only its own human-typed turns.
3. Make every ask for a go name the one action and the target's state.
4. Make owner-only actions run the four checks first.

## Practice notes, not a security control

This page describes a way of working. It is not a security control. The four checks above are what an agent
should do; none of them is enforced by code in the setup this comes from, and nothing there records a used or
expired go.

**What is built and tested there:** an approval queue where only the person's own app writes the answer to an
item, and agents cannot set it. The agent that filed the item reads the answer from the item itself, re-reads the
target and does that one option. That binds one answer to one item; it does not check expiry, and it does not
stop an agent that ignores the answer.

**What is a practice only:** reading a go from prompt history, expiry, single use, withdrawal and the
interactive confirmation. A deterministic go-check is planned, not built. Where approvals matter, prefer an
answer the platform records on the item over a go found in chat.
