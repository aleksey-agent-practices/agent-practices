---
name: budget-pick
description: "Pick which subscription or account new agent work runs on, so weekly limits are used well and the owner's reserves are kept. Use before spawning an agent or thread, starting a review fan-out, a fix round, or any long run."
---

# Budget pick

Several AI subscriptions with weekly limits are a budget: an account left idle before its reset is wasted, an
account run to 100% stops everything on it, and an account the owner also needs for their own work must keep
a reserve. `budget-pick` turns those rules into one answer: the account to use now, or `wait`.

## Setup (once)

1. Copy `budget.example.json` to `~/.config/agent-practices/budget.json` (never commit it).
2. List your accounts: `label` (as your usage source prints it), `provider` (what your launcher takes, such
   as a provider id), `kind` (`claude`, `codex`, ...), `reserve_per_working_day` (% kept for the owner per
   working day until reset) and `last_resort: true` for an account used only when nothing else has room.
3. Set `usage_command` to a command that prints usage JSON (shape in the script's header), or pass
   `--usage FILE`.

## Steps

1. Run `python3 <skill>/budget-pick pick --kind review|build|gather|orchestrate`. It prints the provider to use,
   or `wait`.
2. Start the work on that provider. On `wait`, start nothing new; report it to the owner with the reset times
   (`python3 <skill>/budget-pick` prints the table).
3. A long run (review fan-out, fix round) checks again before each new unit of work.

## Rules it applies

- No account above `cap` % of its weekly limit; new work stops `margin` points earlier so running work can finish.
- Each account keeps `reserve_per_working_day` × working days left (Mon–Fri in `timezone`, today included).
- An account whose 5-hour window is at or above `five_hour_cap` is skipped.
- `--kind review` only picks accounts whose kind is in `review_kinds`: never move a reviewer, a judge or a
  security control to a weaker model to save budget.
- `--kind orchestrate` may use `orchestrator_account` up to `orchestrate_cap` for light coordination only
  (plan, answer, delegate, read short results). No reviews, builds or long reads there.
- `last_resort` accounts are used only when no other account has room. Among the rest, the most spare % per
  hour until reset wins.

The script only reads; it changes nothing.
