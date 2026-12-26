#!/usr/bin/env python3
"""contribute.py: add a practice page to an agent-practices checkout, gate it, and open a pull request.
Python standard library plus git and gh.

  contribute.py new --repo DIR --slug short-name --title "Title" [--source-url URL] [--licence MIT]
      writes DIR/practices/<slug>.md from the practice template (fails if it exists)
  contribute.py submit --repo DIR --slug short-name [--dry-run]
      runs the privacy gate on the page (and CHANGELOG.md and practices/README.md when changed), then: a branch
      practice/<slug>, one commit of exactly those files, a push of that branch,
      and a draft pull request. --dry-run runs the gate and prints the git and gh commands instead.

The gate needs a deny list (PRIVACY_DENYLIST or an untracked .privacy-denylist in DIR). A page that fails the
gate is never committed. This script never pushes to main and never merges.
"""
import argparse
import datetime
import os
import re
import subprocess
import sys

TEMPLATE = """# {title}

- **Date:** {date}
- **Status:** proposed
- **Source:** {source}
- **Licence:** {licence}

## What it is

<!-- One paragraph: the practice, stated so an agent can follow it. -->

## Why

<!-- The failure it prevents. -->

## Evidence it worked

<!-- Generic numbers only: no names, hosts, ids or business data. Say what is not measured. -->

## How to adopt it

<!-- The rule, hook, skill or template that carries it, and where it lives in this repo. -->
"""


ALSO_COMMITTED = ("CHANGELOG.md", "practices/README.md")


def page_path(repo, slug):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,60}", slug):
        sys.exit("contribute: --slug must be lower-case letters, digits and dashes")
    return os.path.join(repo, "practices", f"{slug}.md")


def run(argv, cwd, dry):
    print("$ " + " ".join(argv))
    if not dry:
        subprocess.run(argv, cwd=cwd, check=True)


def cmd_new(a):
    path = page_path(a.repo, a.slug)
    if os.path.exists(path):
        sys.exit(f"contribute: {path} already exists")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(TEMPLATE.format(title=a.title, date=datetime.date.today().isoformat(),
                                source=a.source_url or "this repository (original)", licence=a.licence))
    print(f"contribute: wrote {path}; fill in every section, then run submit")
    return 0


def cmd_submit(a):
    path = page_path(a.repo, a.slug)
    if not os.path.isfile(path):
        sys.exit(f"contribute: {path} does not exist; run new first")
    with open(path, encoding="utf-8") as f:
        if "<!--" in f.read():
            sys.exit("contribute: the page still has template comments; fill in every section first")
    rel = os.path.relpath(path, a.repo)
    # The commit holds exactly the page plus the index and changelog lines SKILL.md asks for, and nothing that
    # happened to be staged already: anything else staged stops the run.
    staged = subprocess.run(["git", "-C", a.repo, "diff", "--cached", "--name-only"], capture_output=True,
                            text=True, check=True).stdout.split()
    extra = [p for p in ALSO_COMMITTED if os.path.isfile(os.path.join(a.repo, p)) and subprocess.run(
        ["git", "-C", a.repo, "status", "--porcelain", "--", p], capture_output=True, text=True).stdout.strip()]
    paths = [rel] + extra
    other = [p for p in staged if p not in paths]
    if other:
        sys.exit(f"contribute: other files are already staged ({', '.join(other)}); unstage them first")
    gate = os.path.join(a.repo, "scripts", "privacy-gate.py")
    result = subprocess.run([sys.executable, "-I", gate, *[os.path.join(a.repo, p) for p in paths]], cwd=a.repo)
    if result.returncode != 0:
        sys.exit("contribute: the privacy gate failed; nothing was committed")
    # The branch starts at origin/main, not at whatever is checked out, so no earlier local commit (never
    # gated) rides along; before the push the gate checks exactly the commits the push publishes.
    branch = f"practice/{a.slug}"
    run(["git", "fetch", "origin", "main"], a.repo, a.dry_run)
    run(["git", "switch", "-c", branch, "refs/remotes/origin/main"], a.repo, a.dry_run)
    run(["git", "add", "--", *paths], a.repo, a.dry_run)
    run(["git", "commit", "-m", f"practice: {a.slug}", "--", *paths], a.repo, a.dry_run)
    print(f"$ privacy-gate --commits origin/main..{branch}")
    if not a.dry_run:
        ahead = subprocess.run(["git", "-C", a.repo, "rev-list", "--count", "refs/remotes/origin/main..HEAD"],
                               capture_output=True, text=True, check=True).stdout.strip()
        if ahead != "1":
            sys.exit(f"contribute: {branch} is {ahead} commits ahead of origin/main, expected 1; nothing was pushed")
        if subprocess.run([sys.executable, "-I", gate, "--commits", "refs/remotes/origin/main..HEAD"], cwd=a.repo).returncode:
            sys.exit("contribute: the privacy gate failed on the commit to push; nothing was pushed")
    run(["git", "push", "-u", "origin", branch], a.repo, a.dry_run)
    run(["gh", "pr", "create", "--draft", "--base", "main", "--head", branch, "--title", f"practice: {a.slug}",
         "--body", f"Adds `{rel}`.\n\n## Evidence\n\n- Privacy gate: passed locally on the page.\n"
         "- Not verified: (fill in)\n"], a.repo, a.dry_run)
    return 0


def main(argv):
    ap = argparse.ArgumentParser(prog="contribute.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new")
    n.add_argument("--repo", required=True)
    n.add_argument("--slug", required=True)
    n.add_argument("--title", required=True)
    n.add_argument("--source-url")
    n.add_argument("--licence", default="MIT")
    s = sub.add_parser("submit")
    s.add_argument("--repo", required=True)
    s.add_argument("--slug", required=True)
    s.add_argument("--dry-run", action="store_true")
    a = ap.parse_args(argv)
    a.repo = os.path.abspath(a.repo)
    return cmd_new(a) if a.cmd == "new" else cmd_submit(a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
