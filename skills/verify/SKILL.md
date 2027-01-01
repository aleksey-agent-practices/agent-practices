---
name: verify
description: "Prove a change works before calling it done: preflight, the repo's feature map, drive the real user path, check side effects, write the Evidence section of the PR body and check it with evidence.py, and turn repeated findings into checks in the corrections ledger. Use before saying any change, fix or PR is done, ready or working."
---

# Verify

A change is done only when you ran the real artifact and saw the result. Tests passing is not enough on its own.
This skill is generic: app-specific drivers (simulator, browser, CLI harness) live in each app repo.
Templates are in `<skill>/templates/`, copied there by `install.sh` from the repo's `templates/` folder.

## Steps

1. **Preflight.** Before you capture anything:
   - the build or script you run is from the commit you will name (`git rev-parse HEAD`; rebuild after the last edit);
   - the app, service or script starts and reaches its first usable state;
   - when agents run in parallel, use your own worktree, port and data folder, never a shared one.
2. **Feature map.** Open the entry for the feature you changed in `docs/features/<feature>.md`. If the repo has
   no entry for it, write one from `<skill>/templates/feature-map-entry.md` in the same PR.
3. **Drive the real user path** the entry lists: the screens, commands and inputs a user would use, not
   internal handlers. Cover the success, cancel, error, empty and persistence paths your change can affect.
   Wait on an observable end state; no fixed sleeps.
4. **Check side effects, not only pixels:** stored data, events sent, files written, a reload or restart
   round trip. Inspect state after the user path ran.
5. **Meet the proof bar** (below), then write the evidence packet.
6. **Write the Evidence section** of the PR body from `<skill>/templates/evidence.md`: commit, environment, before,
   action, after, side effects, artifact paths and what was not verified. Then check it:

   ```sh
   d=$(mktemp -d)
   gh pr view <n> --json body -q .body > "$d/body.md"
   python3 -I <skill>/evidence.py --head "$(gh pr view <n> --json headRefOid -q .headRefOid)" < "$d/body.md"
   ```

   Exit 0 is complete, 1 lists what is missing, 2 is bad usage. A new push changes the head: run it again
   and update the Commit line and the evidence.
7. **Corrections ledger.** When a reviewer or the owner corrects the same thing a second time, add a
   deterministic check for it (lint rule, type, test, hook) in this PR or the next, and add one row to the
   repo's `docs/corrections.md` (create it from `<skill>/templates/corrections.md`). Prefer a check over another
   sentence in AGENTS.md or a skill.

## Proof bar

Do not submit "look, it opens" captures. A proof exercises the production user path and shows the observable
result a skeptical reviewer would accept.

- Evidence from a stale build is not evidence. Run the preflight first.
- Show the trigger and the stable end state in the same capture (recording, screenshot pair in one artifact,
  or one command run with its output).
- Verify side effects, not just pixels.
- Say plainly what you could not verify. "Not verified" is never left out.

## What evidence.py checks

It reads the PR body on stdin and fails (exit 1) when: there is no `## Evidence` heading; the section has no
artifact (a link or a file path such as `.png`, `.mp4`, `.log`) and no command output (a fenced block); it has
no `Commit:` line with a SHA, or (with `--head`) that SHA is not the PR head; it has no non-empty "Not verified"
entry. HTML comments are ignored. It checks the shape, not the truth: the reviewer still opens the artifacts.

## What mutate.py guards against

The mutation gate catches accidentally weak tests on guard files, not a hostile author. Its threat model, what holds and its known limits are in `docs/mutate.md`.
