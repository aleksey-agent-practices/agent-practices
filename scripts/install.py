#!/usr/bin/env python3
"""Installer behind install.sh. Python standard library only. Run install.sh --help for usage.

What it writes, and nothing else:
  1. a marked block (<!-- agent-practices:begin --> ... <!-- agent-practices:end -->) holding core/AGENTS.md,
     into ~/.claude/CLAUDE.md (claude-code) or <dataDir>/AGENTS.md (bb); text outside the block is kept;
  2. the skills in skills/ into ~/.claude/skills/<name> (claude-code) or <dataDir>/skills/<name> (bb), each
     with a .agent-practices-managed marker; a folder of the same name without the marker is never touched;
  3. the hooks into ~/.local/share/agent-practices/hooks/, and their PreToolUse entries into
     ~/.claude/settings.json, after a timestamped backup of that file (only when it changes);
  4. with --pre-commit, a pre-commit hook in this checkout that runs the privacy gate on staged files.
It never reads or writes overlays/: an overlay is filled in by hand for one part of your setup.
A second run with the same inputs changes nothing and says so.
"""
import argparse
import datetime
import filecmp
import json
import os
import shutil
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BEGIN, END = "<!-- agent-practices:begin -->", "<!-- agent-practices:end -->"
MARKER = ".agent-practices-managed"
HOOKS = [("*", "prod_guard.py")]
HOOK_TAG = "/agent-practices/hooks/"


class Plan:
    def __init__(self, dry):
        self.dry, self.changes, self.notes = dry, [], []

    def change(self, what):
        self.changes.append(what)
        print(("would " if self.dry else "") + what)

    def note(self, what):
        self.notes.append(what)
        print("note: " + what)


def read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return None


def write(plan, path, text, what):
    if read(path) == text:
        return False
    plan.change(what)
    if not plan.dry:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".agent-practices-tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    return True


def block_text(existing):
    core = read(os.path.join(REPO, "core", "AGENTS.md"))
    block = f"{BEGIN}\n<!-- Managed by agent-practices install.sh: edits inside this block are replaced on the next run. -->\n{core.rstrip()}\n{END}\n"
    existing = existing or ""
    start, end = existing.find(BEGIN), existing.find(END)
    if start != -1 and end != -1 and end > start:
        return existing[:start] + block + existing[end + len(END):].lstrip("\n")
    if start != -1 or end != -1:
        sys.exit(f"install: found only one of the agent-practices markers; fix the file by hand first")
    sep = "" if not existing else ("\n" if existing.endswith("\n") else "\n\n")
    return existing + sep + block


def install_instructions(plan, path):
    write(plan, path, block_text(read(path)), f"write the agent-practices block into {path}")


def tree(root):
    out = {}
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__",))
        for f in files:
            if f.endswith(".pyc"):
                continue
            full = os.path.join(base, f)
            out[os.path.relpath(full, root)] = full
    return out


def sync_dir(plan, sources, dest, label):
    """Mirror {relpath: source file} into dest (a folder this installer owns)."""
    if os.path.isdir(dest) and not os.path.exists(os.path.join(dest, MARKER)) and os.listdir(dest):
        plan.note(f"skipped {label}: {dest} exists and was not installed by agent-practices")
        return
    current = tree(dest) if os.path.isdir(dest) else {}
    current.pop(MARKER, None)
    changed = [r for r, s in sources.items() if r not in current or not filecmp.cmp(s, current[r], shallow=False)]
    stale = [r for r in current if r not in sources]
    if not changed and not stale and os.path.exists(os.path.join(dest, MARKER)):
        return
    plan.change(f"install {label} into {dest} ({len(changed)} file(s) new or changed, {len(stale)} removed)")
    if plan.dry:
        return
    os.makedirs(dest, exist_ok=True)
    for r in changed:
        os.makedirs(os.path.dirname(os.path.join(dest, r)), exist_ok=True)
        shutil.copy2(sources[r], os.path.join(dest, r))
    for r in stale:
        os.remove(os.path.join(dest, r))
    with open(os.path.join(dest, MARKER), "w", encoding="utf-8") as f:
        f.write("Installed by agent-practices install.sh; the next run replaces this folder's contents.\n")


def install_skills(plan, skills_dir):
    for name in sorted(os.listdir(os.path.join(REPO, "skills"))):
        src = os.path.join(REPO, "skills", name)
        if not os.path.isdir(src):
            continue
        sources = tree(src)
        if name == "verify":
            for rel, full in tree(os.path.join(REPO, "templates")).items():
                sources[os.path.join("templates", rel)] = full
        sync_dir(plan, sources, os.path.join(skills_dir, name), f"skill {name}")


def install_hooks(plan, home):
    hook_dir = os.path.join(home, ".local", "share", "agent-practices", "hooks")
    sources = {f: os.path.join(REPO, "hooks", f) for _, f in HOOKS}
    sources["prod-hosts.example"] = os.path.join(REPO, "hooks", "prod-hosts.example")
    sync_dir(plan, sources, hook_dir, "hooks")
    settings_path = os.path.join(home, ".claude", "settings.json")
    raw = read(settings_path)
    try:
        settings = json.loads(raw) if raw and raw.strip() else {}
    except json.JSONDecodeError as e:
        sys.exit(f"install: {settings_path} is not valid JSON ({e}); nothing was merged")
    if not isinstance(settings, dict):
        sys.exit(f"install: {settings_path} is not a JSON object; nothing was merged")
    hooks = settings.setdefault("hooks", {})
    pre = hooks.get("PreToolUse", [])
    if not isinstance(pre, list):
        sys.exit(f"install: hooks.PreToolUse in {settings_path} is not a list; nothing was merged")
    kept = []
    for entry in pre:  # drop our previous entries, keep everyone else's
        inner = [h for h in entry.get("hooks", []) if HOOK_TAG not in str(h.get("command", ""))]
        if inner:
            kept.append({**entry, "hooks": inner})
        elif not entry.get("hooks"):
            kept.append(entry)
    for matcher, script in HOOKS:
        kept.append({"matcher": matcher, "hooks": [
            {"type": "command", "command": f'python3 "{os.path.join(hook_dir, script)}"', "timeout": 30}]})
    hooks["PreToolUse"] = kept
    before = json.loads(raw) if raw and raw.strip() else None
    if before != settings:
        if raw is not None:
            backup = f"{settings_path}.agent-practices-backup-{datetime.datetime.now():%Y%m%d-%H%M%S}"
            plan.change(f"back up {settings_path} to {backup}")
            if not plan.dry:
                shutil.copy2(settings_path, backup)
        write(plan, settings_path, json.dumps(settings, indent=2) + "\n",
              f"merge {len(HOOKS)} agent-practices hooks into {settings_path}")
    hosts = os.environ.get("PROD_GUARD_HOSTS") or os.path.join(home, ".config", "agent-practices", "prod-hosts")
    if not os.path.isfile(hosts):
        plan.note(f"prod-guard has no hosts file yet ({hosts}); copy {hook_dir}/prod-hosts.example there and "
                  "list your production hosts, or it protects nothing")


def install_pre_commit(plan):
    git_dir = os.path.join(REPO, ".git")
    if not os.path.isdir(git_dir):
        plan.note("no .git folder in this checkout; pre-commit hook not installed")
        return
    path = os.path.join(git_dir, "hooks", "pre-commit")
    text = ("#!/bin/sh\n# agent-practices: run the privacy gate on staged files before every commit.\n"
            'exec python3 "$(git rev-parse --show-toplevel)/scripts/privacy-gate.py" --staged\n')
    existing = read(path)
    if existing is not None and "agent-practices" not in existing:
        plan.note(f"{path} exists and is not ours; add 'python3 scripts/privacy-gate.py --staged' to it by hand")
        return
    if write(plan, path, text, f"install the privacy-gate pre-commit hook at {path}") and not plan.dry:
        os.chmod(path, 0o755)


def main(argv):
    ap = argparse.ArgumentParser(prog="install.sh", description="Install agent-practices for Claude Code or bb.")
    ap.add_argument("--target", required=True, choices=["claude-code", "bb"])
    ap.add_argument("--dry-run", action="store_true", help="print what would change; write nothing")
    ap.add_argument("--data-dir", help="bb data dir; required for --target bb, never taken from the environment")
    ap.add_argument("--no-hooks", action="store_true", help="do not install hooks or touch settings.json")
    ap.add_argument("--pre-commit", choices=["yes", "no", "ask"], default="ask",
                    help="install the privacy-gate pre-commit hook in this checkout (default: ask if interactive)")
    args = ap.parse_args(argv)
    home = os.path.expanduser("~")
    plan = Plan(args.dry_run)
    if args.target == "claude-code":
        instructions = os.path.join(home, ".claude", "CLAUDE.md")
        skills_dir = os.path.join(home, ".claude", "skills")
    else:
        # Never a discovered default: an agent's environment points at the live data dir every thread reads.
        data_dir = args.data_dir
        if not data_dir:
            sys.exit("install: --target bb needs an explicit --data-dir DIR (it is never read from the environment)")
        data_dir = os.path.abspath(os.path.expanduser(data_dir))
        if not os.path.isdir(data_dir):
            sys.exit(f"install: bb data dir {data_dir} does not exist")
        instructions = os.path.join(data_dir, "AGENTS.md")
        skills_dir = os.path.join(data_dir, "skills")
    print(f"install: target {args.target}{' (dry run)' if args.dry_run else ''}\n"
          f"  instructions {instructions}\n  skills       {skills_dir}\n"
          f"  hooks        {'none (--no-hooks)' if args.no_hooks else os.path.join(home, '.local', 'share', 'agent-practices', 'hooks') + ', merged into ' + os.path.join(home, '.claude', 'settings.json')}",
          flush=True)
    install_instructions(plan, instructions)
    install_skills(plan, skills_dir)
    if not args.no_hooks:
        install_hooks(plan, home)
    choice = args.pre_commit
    if choice == "ask":
        choice = "no"
        if sys.stdin.isatty() and not args.dry_run:
            answer = input("Install the privacy-gate pre-commit hook in this checkout (for contributors)? [y/N] ")
            choice = "yes" if answer.strip().lower() in ("y", "yes") else "no"
    if choice == "yes":
        install_pre_commit(plan)
    if not plan.changes:
        print("install: no changes (already up to date)")
    else:
        print(f"install: {len(plan.changes)} change(s){' planned, nothing written (--dry-run)' if plan.dry else ''}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
