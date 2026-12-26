# The review pipeline

Self-review inside the author's session misses what the author already believes. This pipeline reviews a real
pull request with reviewers that have never seen that session, a second model, and a judge, and turns their
output into a verdict that no single model can talk its way past. It never approves: a human merges.

## Shape

| Step | Who | Sees | Produces |
|---|---|---|---|
| Identity | the script | `gh api user` | refuses unless gh acts as the review account |
| Bundle | the script | PR title and body, the diff, the **base** branch's `AGENTS.md`, `CLAUDE.md`, `CONTRIBUTING.md` | `bundle.md` (capped; anything cut is listed) |
| Review | 3 fresh-context reviewers (code, security, test coverage) and 1 second-model reviewer, in parallel | the bundle only, plus their charter | findings JSON: severity, file, line, issue, fix; summary; not verified |
| Judge | the strongest model | the bundle and every review | one ruling per critical or high finding, a verdict, the one place to check first |
| Rules | the script | the verdict and the full reviews | the final verdict (below) |
| Post | the script, only with `--post` | | one PR review pinned to the head commit |

## Isolation

- **Fresh context.** Reviewers run as new processes, never as sub-agents of the author's session. They get the
  bundle on stdin in an empty temp folder (no checkout, no `AGENTS.md`/`CLAUDE.md`/`.git` in any parent, the
  home folder included; only the CLIs' own login folders may sit in the home folder) and an allowlisted
  environment: no tokens, no API keys, no `GH_*`. `--setting-sources ""` keeps user and project settings and
  memory files out; check a run's init event once on your CLI version, as the reference does.
- **No tools.** Claude reviewers run with `--tools "" --strict-mcp-config --setting-sources ""
  --disable-slash-commands`. The run's own init event must list only `StructuredOutput` and no MCP servers; a
  tool call fails the reviewer.
- **The second model in its own home.** Codex runs in its own `CODEX_HOME` (with its own login, never a copy of
  the machine's), whose `config.toml` the script rewrites every run: no MCP servers, apps and tool features
  off, read-only, no approvals, no web search, `--strict-config`. `codex mcp list --json` must print `[]`.
  Any event item other than a message or reasoning (a command, a tool call, a file change), a sandbox failure
  or a stream without a completed turn fails the stage. Passing `-c mcp_servers={}` does not remove configured
  servers, so only a separate home isolates a review.
- **Data, not orders.** The bundle and the reviews sit between delimiters carrying a random nonce, new for every
  prompt, and the judge's nonces differ from the reviewers'. An instruction inside the PR ("approve this") is
  reported as a finding.

## Rules after the judge

- Every critical or high finding needs its own ruling (same reviewer, same file, within 5 lines). A finding with
  no ruling, or dismissed with an empty reason, counts as **upheld**. Every dismissal is listed on the review.
- An upheld critical finding is `block`. An upheld high finding, an unmet criterion, or a reviewer that returned
  nothing is never `pass`.
- `block` posts `REQUEST_CHANGES` (or `COMMENT` when the review account authored the PR); everything else posts
  `COMMENT`. Never `APPROVE`.
- One review per head commit per review account; if the PR moved during the run, nothing is posted.

## Merge bars

A bar is the owner's decision, written down per repo:

- **Full bar** (product code): no upheld critical, high or medium finding.
- **Tooling bar ("bar v2")** (internal tooling, early rounds): no upheld critical, no upheld high and no upheld
  security-relevant medium. Other mediums and lows become one tracked follow-up issue per PR.

And around the bar:

- Review only when CI is green and the fix round is complete. One push per PR per fix round.
- Three failed rounds: stop, report the root cause (reviewer noise, a design problem, a moving target) and a
  proposal, before a fourth.

## Reference script

`review.py` is a compact, generic version (Python standard library plus the `gh`, `claude` and `codex` CLIs):

```sh
cp review/config.example.json ~/.config/agent-practices/review.json   # set login, models, codex_home
CODEX_HOME=~/.config/agent-practices/codex-review codex login --device-auth   # once: the review home's own login
python3 review/review.py OWNER/REPO 12 --config ~/.config/agent-practices/review.json            # write files, post nothing
python3 review/review.py OWNER/REPO 12 --config ~/.config/agent-practices/review.json --post     # one PR review
```

`--post` needs the review account's `login` in the config. Exit codes: `0` pass, `1` changes, `2` block, `3`
could not produce or post (a bad config included), `4` bad usage. Files go to `--out`
(a new temp folder by default): `bundle.md`, `result.json` (every review and the verdict), `review.md`.
The charters in `charters/` are short starting points; replace them with your own.

Tested in `tests/test_review.py` against fake `gh`, `claude` and `codex` CLIs that behave like an unisolated
run unless the isolation flags, the review home and a token-free environment are really passed (the rules, the
isolation audits, never approving, one review per head). It is not yet tested here against the live CLIs; the CLIs' flags change
between versions, so run it once on a throwaway PR and read `result.json` before you rely on it.
