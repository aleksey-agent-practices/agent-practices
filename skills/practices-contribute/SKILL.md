---
name: practices-contribute
description: "Turn a practice that worked into a page in the public agent-practices repo: write the page from the template, run the privacy gate, and open a draft pull request. Use when a rule, hook, check or workflow proved itself and should be shared."
---

# Contribute a practice

The agent-practices repo is public. Everything you add is published, so the privacy gate runs before any commit.

## Steps

1. Work in a clone of agent-practices (`<repo>`), never inside another project's checkout. Start from an
   up-to-date `main`.
2. Make sure the gate has a deny list: an untracked `<repo>/.privacy-denylist` (one private word per line:
   company, product, people, hosts, account names, id prefixes), or `PRIVACY_DENYLIST` in the environment.
   Keep the list outside version control.
3. Write the page:
   `python3 <skill>/contribute.py new --repo <repo> --slug <short-name> --title "<Title>" [--source-url <url> --licence <licence>]`
4. Fill in every section: what it is, why, evidence that it worked (generic numbers only: no names, hosts,
   ids or business data), how to adopt it. A practice taken from someone else names its source with a link
   and its licence; keep their NOTICE if you copy text.
5. Check, then submit:
   `python3 <skill>/contribute.py submit --repo <repo> --slug <short-name> --dry-run`, then without
   `--dry-run`. It refuses a page that still has template comments or fails the gate, and opens a **draft**
   pull request from `practice/<slug>`, a branch started at `origin/main` that holds only that one commit (the
   gate checks it again before the push). It never pushes to `main` and never merges: the maintainer does.
6. Add a line to `CHANGELOG.md` under "Unreleased" in the same PR, and fill the PR's Evidence section.
