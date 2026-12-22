# Reports as data, rendered by one renderer

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [SKILL.md](../skills/report-cards/SKILL.md)
- **Licence:** MIT (this repository)

## What it is

Agents write a report as a JSON spec (verdict, owner actions, decisions, tables, evidence...). One validator checks it against a schema and rejects secrets, unknown fields and unapproved link hosts; one renderer turns it into a self-contained HTML page, or markdown where HTML cannot render.

## Why

Hand-written HTML reports from different models look different every time, leak data through links and images, and break on mobile.

## Evidence it worked

The validator rejects tokens, email addresses and links to hosts outside an allowlist before anything renders. Five example specs cover the common report kinds. Not measured: reading time before and after.

## How to adopt it

Install the `report-cards` skill; agents copy the closest example and run `card.mjs html`.
