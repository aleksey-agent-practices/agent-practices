# Agent-first: the human gets only what must stay human

- **Date:** 2026-12-27
- **Status:** practice notes, not a security control; nothing on this page is built in this repository
- **Source:** original to this repository (written for it, not adapted), from a weekly audit of a human approval queue
- **Licence:** MIT (this repository)

## What it is

If an agent can do a task reliably (an API, browser automation in a profile the human signed in once, a script in
its own home, or an agent desk that answers by rule), the agent does it. A signed-in browser profile is a grant
like any other: one profile per purpose, signed in only to the sites that purpose needs, with no saved payment
methods or passwords for other sites, and its sign-ins reviewed in the weekly session. Every ask that reaches the human is one of
two kinds:

- **a one-time grant**: a key, a role or a sign-in, after which agents do the work without the human. Each grant
  names the narrowest role that does the job, an expiry or review date, and who may use it. The secret itself is
  kept in one store only the agents' own user can read, never in chat, logs, cards or repositories, and is
  rotated at its expiry. Grants are listed in one access manifest and granted in one weekly session: the session
  is the only `Grant` ask, filed by the agent that keeps the manifest, never one ask per grant. The ask lists each
  entry it lists, and the human answers each line on its own (there is no "grant all"); an entry added or changed
  after the ask was filed waits for the next session. The keeper agent may write entries, but an entry does
  nothing until the human grants it;
- **an item that must stay human**: money or legal identity, production systems (websites, servers, databases
  and their deploys or rollbacks), publishing to stores or to people, creative taste the human keeps, hands-on checks on the human's own devices, goals and scope, and changes
  to the gates themselves (guards, rulesets, merge bars).

The practice is that an agent does an item on the second list only after the human's go for that item, typed where
the agent works (see go-in-its-own-thread.md). The list is meant to limit what agents do, not only what they ask
about, and the practice does not use a grant or a standing permission to unlock an item on it.

Everything in between becomes a **standing permission** with five parts: scope, limit, log, undo, and what still
comes to the human. Proposing one is itself an ask of the second kind (class `scope`: it changes what agents may
do without asking), so it fits the same check.

## Why

An approval queue fills with asks an agent could have done itself: "click this in the console", "check the next
commit", "this thread waits" while the thread is busy. Each one costs the human a context switch, and they hide the
few asks that matter.

## A reason on every ask

Every new ask names its reason in a fixed form:

- `Owner-only (<class>): <why>`, with the class from the closed list above;
- or `Grant (<id>): <what it unlocks>`, where the id names a manifest entry, filed only by the agent that keeps the
  manifest.

The setup this comes from reports checking that form with a pre-tool-use hook and a queue watcher (see the last section;
neither is in this repository). A form check reads the shape of an ask, not its truth: a wrong class still has the
right shape. Reviewers and the weekly re-count look for wrong classes, and a wrong class found twice becomes a new
rule in the form check.

## Evidence it worked

One week of a real queue: about 120 asks a week. Classified from their titles:
- about 7% an agent could do at once;
- about 13% needed only a one-time grant;
- about 31% fit a standing permission;
- about half had to stay human.

The estimate after the change: the half that must stay human (about 60 a week), one weekly grant session, and a
few items standing permissions still send up, so about 66 a week. This is a before-the-change baseline and an
estimate, not a result: the week after is not measured yet. Step 5 below re-counts it.

## How to adopt it

1. Write the closed list of must-stay-human classes.
2. Add the hook and the queue check.
3. Start an access manifest with a weekly grant session.
4. Propose standing permissions one at a time, each with its five parts. The human approves each one.
5. Re-count the open asks by reason once a week, and compare with the baseline.

## Practice notes, not a security control

This page describes a way of working. It is not a security control, and copying it does not make a setup safe. Use
your platform's own access controls (roles, scoped tokens, branch rules, protected environments) for anything that
must not happen.

Nothing on this page is built in this repository. The setup this comes from reports a reason-format hook (it refuses
an ask whose reason is not in the fixed form, or that it fails to read) and a queue watcher (it nudges open asks
that fail the same form when it runs, and asks whose answer is recorded but which are still open). Their code and
tests live in that setup, not here, so this repository shows neither; treat them as reported, not shown.

Everything else here is practice only, not enforced: the closed list itself, the weekly grant session and
per-entry answers, grant expiry and rotation, the secret store, browser-profile limits, and doing a
must-stay-human item only after a go.
