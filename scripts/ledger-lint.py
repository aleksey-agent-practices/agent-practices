#!/usr/bin/env python3
"""ledger-lint: the corrections ledger lives in the repo and every row points at a real check (retro #5, 31 Dec).

    python3 -I scripts/ledger-lint.py                              # the rows of docs/corrections.md
    python3 -I scripts/ledger-lint.py --base <sha> --labels a,b    # also: does this pull request need a new row?

Rows: every table row's check column names at least one check that exists in this repo, either a file in
backticks (`scripts/x.py`) or a test as `tests/test_x.py::Class.test_name`, or it says "none yet" with a reason.
Pull request mode: a pull request labelled "correction", or one that changes a guard or a test standard
(hooks/, any *guard* file, scripts/privacy-gate.py, scripts/practice-claims.py, scripts/ledger-lint.py,
skills/verify/), must add a row to the ledger in the same pull request. The label "no-ledger-row" with a
"No ledger row:" line in the body (checked by the reviewer, not here) is the way out for a pure refactor.
Exit 0: fine. Exit 1: a finding. Exit 2: bad usage or git failed. Python stdlib only.
"""
import argparse
import ast
import fnmatch
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LEDGER = "docs/corrections.md"
GUARDED = ["hooks/*", "*guard*", "scripts/privacy-gate.py", "scripts/practice-claims.py", "scripts/ledger-lint.py",
           "skills/verify/*"]
PATH = re.compile(r"`([\w./-]+\.(?:py|sh|js|mjs|json|ya?ml|md))(?:\s[^`]*)?`")
TEST = re.compile(r"`([\w./-]*tests/[\w./-]+\.py)::(\w+)\.(test_\w+)`")
ROW = re.compile(r"^\|\s*(\d{4}-\d{2}-\d{2})\s*\|")


def in_repo(path):
    parts = path.split("/")
    if path.startswith("/") or any(p in ("", ".", "..") for p in parts):
        return False
    full = os.path.realpath(os.path.join(ROOT, path))
    return full.startswith(os.path.realpath(ROOT) + os.sep) and os.path.isfile(full)


def has_test(path, cls, name):
    if not in_repo(path):
        return False
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
    except (OSError, SyntaxError, ValueError, RecursionError):
        return False
    return any(isinstance(c, ast.ClassDef) and c.name == cls and any(
        isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name == name for f in c.body) for c in tree.body)


def check_rows(text, ledger=LEDGER):
    found, header, rows = [], None, 0
    for n, line in enumerate(text.splitlines(), 1):
        if not line.startswith("|"):
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if header is None and any(re.search(r"\bcheck\b", c, re.I) for c in cells):
            header = next(i for i, c in enumerate(cells) if re.search(r"\bcheck\b", c, re.I))
            continue
        if not ROW.match(line):
            continue
        rows += 1
        if header is None or header >= len(cells):
            found.append("%s:%d: the row has no check column" % (ledger, n))
            continue
        check = cells[header]
        if re.search(r"\bnone yet\b", check, re.I):
            if len(re.sub(r"(?i)none yet", "", check).strip(" .,:;-()")) < 10:
                found.append("%s:%d: 'none yet' needs a reason" % (ledger, n))
            continue
        paths = [p for p in PATH.findall(check) if "::" not in p]
        tests = TEST.findall(check)
        if not any(in_repo(p) for p in paths) and not any(has_test(*t) for t in tests):
            found.append("%s:%d: the check cites no file or test that exists in this repo: %s" % (ledger, n, check[:90]))
        for p in paths:
            if not in_repo(p):
                found.append("%s:%d: cited file does not exist: %s" % (ledger, n, p))
        for t in tests:
            if not has_test(*t):
                found.append("%s:%d: cited test does not exist: %s::%s.%s" % ((ledger, n) + t))
    if header is None:
        found.append("%s: no table with a Check column" % ledger)
    elif rows == 0:
        found.append("%s: the ledger has no rows" % ledger)
    return found


def needs_row(base, labels, ledger=LEDGER):
    def git(*args):
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    changed = git("diff", "--name-only", base + "...HEAD").split()
    added = [l for l in git("diff", "-U0", base + "...HEAD", "--", ledger).splitlines()
             if l.startswith("+") and ROW.match(l[1:])]
    labels = {x.strip().lower() for x in labels.split(",") if x.strip()}
    hit = [p for p in changed if p != ledger and any(fnmatch.fnmatch(p, g) for g in GUARDED)]
    if added or "no-ledger-row" in labels:
        return []
    if "correction" in labels:
        return ["this pull request is labelled correction but adds no row to %s" % ledger]
    if hit:
        return ["this pull request changes a guard or test standard (%s) but adds no row to %s"
                % (", ".join(hit[:4]) + (" ..." if len(hit) > 4 else ""), ledger)]
    return []


def main(argv):
    ap = argparse.ArgumentParser(prog="ledger-lint.py")
    ap.add_argument("--ledger", default=LEDGER)
    ap.add_argument("--base")
    ap.add_argument("--labels", default="")
    a = ap.parse_args(argv)
    try:
        with open(os.path.join(ROOT, a.ledger), encoding="utf-8") as fh:
            found = check_rows(fh.read(), a.ledger)
    except OSError:
        found = ["%s: no corrections ledger in this repo" % a.ledger]
    if a.base:
        try:
            found += needs_row(a.base, a.labels, a.ledger)
        except subprocess.CalledProcessError as e:
            print("ledger-lint: git failed: %s" % (e.stderr or "").strip()[:200], file=sys.stderr)
            return 2
    for f in found:
        print("ledger-lint: " + f)
    print("ledger-lint: %s" % ("FAIL %d finding(s)" % len(found) if found else "OK"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
