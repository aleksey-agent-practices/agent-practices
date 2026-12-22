# Fresh-context reviewers

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [README.md](../review/README.md)
- **Licence:** MIT (this repository)

## What it is

Reviewers run as new processes that never saw the author's session: the diff, the PR text and the base branch's conventions on stdin, no tools, no MCP servers, no tokens, an empty working folder. Each returns findings as JSON.

## Why

A reviewer that shares the author's context shares its blind spots, and a reviewer with tools and tokens can be talked into using them by text in the PR.

## Evidence it worked

The isolation is audited from each run's own init event (tools and MCP servers actually loaded), not assumed from flags. Not measured: defect-detection rate against a labelled set (that is what the evals runner is for).

## How to adopt it

`review/review.py` is a reference implementation; `review/README.md` describes the shape.
