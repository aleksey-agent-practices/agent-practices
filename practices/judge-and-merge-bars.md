# A judge, rules it cannot overrule, and written merge bars

- **Date:** 2026-12-22
- **Status:** in use
- **Source:** original to this repository, extracted from a private agent toolkit; implementation: [README.md](../review/README.md)
- **Licence:** MIT (this repository)

## What it is

A judge on the strongest model rules on every critical and high finding. Code then applies rules: a finding with no ruling is upheld, an upheld critical blocks, a missing reviewer is never a pass, and the review never approves. Each repo writes down its merge bar (full bar for product code, a lighter tooling bar for early internal tooling).

## Why

A judge model can be persuaded, can skip a finding, or can summarise a critical away. A merge bar that lives only in people's heads moves every round.

## Evidence it worked

Rules are covered by tests with fake CLIs (an unruled critical blocks even when the judge says pass). Not measured: how often the rules changed a judge's verdict in practice.

## How to adopt it

`apply_rules` in `review/review.py`; the bars are in `review/README.md`.
