# Corrections ledger

One row per finding a reviewer or the owner made more than once. Each row names the deterministic check
(lint rule, type, test, hook, CI step) that now catches it, so the same correction is never written a third time.
Add the row in the PR that adds the check. Prefer a check over another sentence in AGENTS.md or a skill;
if no check is possible yet, write "none yet" and why, and open a follow-up.

| Date | Finding (seen twice) | Where it came up | Check that now enforces it | Added in |
|------|----------------------|------------------|----------------------------|----------|
