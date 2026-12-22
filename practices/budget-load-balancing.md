# Subscriptions as a budget

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [SKILL.md](../skills/budget-pick/SKILL.md)
- **Licence:** MIT (this repository)

## What it is

Before starting any sizeable agent work, a picker chooses the account: below each account's cap, keeping the owner's reserve per working day on accounts they also use, skipping accounts whose short window is nearly full, preferring the account with the most spare capacity per hour before its reset, and never moving reviews to a weaker model.

## Why

Without it, work lands on whichever account is the default: one hits its limit mid-run while another resets unused, and the owner's own work account runs dry.

## Evidence it worked

Not measured as a number yet. The rules are tested against synthetic usage data.

## How to adopt it

Install `budget-pick`, put your accounts in the untracked config, and call it before every spawn or fan-out.
