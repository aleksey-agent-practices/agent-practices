# An isolated second-model reviewer

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [README.md](../review/README.md)
- **Licence:** MIT (this repository)

## What it is

A reviewer from a different model family runs in its own config home with its own login, a config rewritten every run (no MCP servers, tool features off, read-only, no web search), and an event-stream audit: any command, tool call or file change fails the stage.

## Why

Different models miss different things. But the second model's CLI loads the machine's own config by default, MCP servers included, and an override flag does not remove servers that are already configured.

## Evidence it worked

An earlier version gave the second model a checkout. On a host where its sandbox could not start, every review it produced was blind until the stream audit was added; the audit now fails such a run instead of passing it.

## How to adopt it

Follow the Codex section of `review/README.md`; `review.py` does the config and the audit.
