# agent-practices

Practices, rules, skills and hooks for running AI coding agents (Claude Code, Codex and agent IDEs) on real
work, without hand-holding and without surprises. Everything here has been used in practice; each practice
page says what it is, why it exists and what evidence there is that it works.

## What is in it

| Folder | What |
|---|---|
| [`core/AGENTS.md`](core/AGENTS.md) | The generic rules: generative UI, report order, verification first, reviews, cost and load balancing, guards are hooks, production hard rules, privacy |
| [`overlays/example/`](overlays/example/AGENTS.md) | A fill-in template for one part of your setup (identity, production hosts, branches, where work runs, private names). Keep filled overlays private |
| [`skills/`](skills) | `report-cards` (JSON report renderer and validator), `verify` (Evidence checker), `budget-pick` (account picker, config-driven), `practices-contribute` (add a practice page through the privacy gate) |
| [`hooks/`](hooks) | `git_guard.py` (protected branches, no force-push, no merge, no `--admin`, no skipped hooks), `prod_guard.py` (asks before anything that names a production host, and before any change to the guards' own config; hosts in local untracked config) |
| [`review/`](review/README.md) | The review pipeline: fresh-context reviewers, an isolated second-model reviewer, a judge, rules after the judge, merge bars, and a reference script |
| [`evals/`](evals/README.md) | The harness regression runner (coming; see the README) |
| [`templates/`](templates) | Corrections ledger, PR Evidence section, feature map entry |
| [`practices/`](practices/README.md) | One page per practice |
| [`scripts/privacy-gate.py`](scripts/privacy-gate.py) | The gate every change passes before it is published |

## Install

Needs `python3` (3.9+); the report cards need `node` (18+).

```sh
git clone https://github.com/<owner>/agent-practices.git && cd agent-practices
./install.sh --target claude-code --dry-run      # see what would change
./install.sh --target claude-code                # ~/.claude/CLAUDE.md, ~/.claude/skills, ~/.claude/settings.json
./install.sh --target bb --data-dir <dataDir>    # <dataDir>/AGENTS.md and <dataDir>/skills, plus the hooks
```

- The rules go into a marked block (`<!-- agent-practices:begin -->` ... `<!-- agent-practices:end -->`); your
  own text outside it is kept. Re-running replaces only the block.
- Skills are copied into folders marked as installed by agent-practices; a folder of the same name that is not
  ours is left alone.
- Hooks are copied to `~/.local/share/agent-practices/hooks/` and merged into `~/.claude/settings.json` after
  a timestamped backup; hooks that are not ours are kept. `--no-hooks` skips this.
- Running it twice changes nothing and says `no changes`.
- It never reads or writes `overlays/`. Fill an overlay by hand and keep it private.
- `--pre-commit yes` installs the privacy gate as a pre-commit hook in this checkout (for contributors).

The hooks catch the usual mistakes early; they are not a security boundary. Protect your branches on the
server too (a rule that requires a pull request, and agent tokens that cannot bypass it).

Then configure, all in untracked files:

- `~/.config/agent-practices/prod-hosts`: your production hosts (see `hooks/prod-hosts.example`);
- `~/.config/agent-practices/git-guard.json`: `{"protected_branches": ["main", "release/*"]}` (the default is
  `main`, `master` and `release/*`);
- `~/.config/agent-practices/budget.json`: your accounts (see `skills/budget-pick/budget.example.json`).

## Test

```sh
python3 -m unittest discover -s tests -v
```

## Contributing

Pull requests only, through the privacy gate, with evidence. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Licence and attributions

MIT, see [LICENSE](LICENSE). This seed contains no third-party text. A practice adapted from someone else
names its source, link and licence on its page, and any NOTICE it requires is kept in the repo.
