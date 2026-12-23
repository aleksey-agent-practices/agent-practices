# Evals: the harness regression runner

Coming in a later release. The runner replays a fixed set of agent-harness checks (do the guards still deny
what they denied, do the reviewers still find a planted defect, does the evidence checker still reject an
empty Evidence section) against the current rules, so a change to AGENTS.md, a skill or a hook cannot quietly
weaken the harness.

It is being finished upstream and will be copied here, without any task sets, once it has landed and been
reviewed there. Until then, the deterministic parts are covered by `tests/` in this repo:

| Check | Where |
|---|---|
| Privacy gate fails on planted secrets, emails, IPs, hosts, home paths, ids and deny-list words | `tests/test_privacy_gate.py` |
| prod-guard asks on production hosts and on changes to guard config; fails closed on bad input | `tests/test_hooks.py` |
| Review rules: unruled critical blocks, non-isolated reviewer counts as nothing, never approves | `tests/test_review.py` |
| Evidence checker rejects incomplete Evidence sections | `tests/test_skills.py` |
| Installer is idempotent and leaves foreign text, hooks and skills alone | `tests/test_install.py` |
