#!/usr/bin/env python3
"""ledger-lint: the corrections ledger lives in the repo and every row points at a real check (retro #5, 31 Dec).

    python3 -I scripts/ledger-lint.py                                         # the rows of docs/corrections.md
    python3 -I scripts/ledger-lint.py --base origin/main [--head <sha>] --labels-json '["a","b"]'
                                                                              # also: does this PR need a new row?

Rows: every table row's check column names at least one check that exists in this repo, either a file in
backticks (`scripts/x.py`) or a test as `tests/test_x.py::Class.test_name`, or it says "none yet" with a reason.
Pull request mode: a pull request labelled "correction", or one that changes a guard or a test standard
(hooks/, any *guard* file, scripts/privacy-gate.py, scripts/practice-claims.py, scripts/ledger-lint.py,
skills/verify/), must add a row to the ledger in the same pull request. The label "no-ledger-row" with a
"No ledger row:" line in the body (checked by the reviewer, not here) is the way out for a pure refactor.

Nothing here is a text match on diff output. The changed files come from git's own NUL-separated
`--name-status -M -C` list, from the merge base of --head and --base to --head, so a base branch that moved
on lends no rows, a rename or a copy gives both its paths and either side under a guarded path counts, and
no file name is ever split or quoted. "A row was added" means the ledger table, parsed at the merge base and
at the head, has more rows at the head and a row the base did not have; editing or swapping a row adds none.
The table is parsed strictly: a header with a Check column, a |---| separator, then rows up to a blank line,
each with a YYYY-MM-DD date and as many cells as the header (\\| is a pipe inside a cell). Any other table
line, a repeated finding, or git output it cannot read is a finding or exit 2, never a skip.
Exit 0: fine. Exit 1: a finding. Exit 2: bad usage, git failed or git output it cannot read. Stdlib only.
"""
import argparse
import ast
import datetime
import fnmatch
import json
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
UNESCAPED_PIPE = re.compile(r"(?<!\\)\|")
SEPARATOR_CELL = re.compile(r":?-{3,}:?")
ONE_PATH = set("ADMTU")   # git diff --name-status letters with one path; R and C carry two


class Unreadable(Exception):
    """git printed something this tool cannot parse: exit 2, never a pass."""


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


def table_line(line):
    """A GFM table line: up to three spaces, then a pipe."""
    stripped = line.lstrip(" ")
    return stripped.startswith("|") and len(line) - len(stripped) <= 3


def cells_of(line):
    body = line.strip()[1:]
    if body.endswith("|") and not body.endswith("\\|"):
        body = body[:-1]
    return [c.strip().replace("\\|", "|") for c in UNESCAPED_PIPE.split(body)]


def is_date(cell):
    try:
        datetime.date.fromisoformat(cell)
    except ValueError:
        return False
    return re.fullmatch(r"\d{4}-\d{2}-\d{2}", cell) is not None


def parse_table(text, ledger=LEDGER):
    """(header cells, rows as (line number, cells), findings). Strict: anything off the one form is a finding."""
    found, header, rows, state = [], None, [], "before"
    lines = text.splitlines()
    seen = {}
    n = 0
    while n < len(lines):
        line, n = lines[n], n + 1
        if state == "before":
            if not table_line(line):
                continue
            cells = cells_of(line)
            if not any(re.search(r"\bcheck\b", c, re.I) for c in cells):
                found.append("%s:%d: a table line outside the ledger table" % (ledger, n))
                continue
            header = cells
            sep = lines[n] if n < len(lines) else ""
            if not (table_line(sep) and len(cells_of(sep)) == len(header)
                    and all(SEPARATOR_CELL.fullmatch(c) for c in cells_of(sep))):
                found.append("%s:%d: the header row is not followed by a |---| separator" % (ledger, n + 1))
                state = "after"
                continue
            n += 1
            state = "table"
        elif state == "table":
            if not line.strip():
                state = "after"
                continue
            if not table_line(line):
                found.append("%s:%d: the ledger table must end with a blank line" % (ledger, n))
                state = "after"
                continue
            cells = cells_of(line)
            if len(cells) != len(header):
                found.append("%s:%d: the row has %d cells, the header has %d" % (ledger, n, len(cells), len(header)))
                continue
            if not is_date(cells[0]):
                found.append("%s:%d: the first cell is not a date (YYYY-MM-DD): %s" % (ledger, n, cells[0][:40]))
            key = " ".join(cells[1].lower().split())
            if key in seen:
                found.append("%s:%d: the same finding is already on line %d" % (ledger, n, seen[key]))
                continue
            seen[key] = n
            rows.append((n, cells))
        elif table_line(line):
            found.append("%s:%d: a table line outside the ledger table" % (ledger, n))
    return header, rows, found


def check_rows(text, ledger=LEDGER):
    header, rows, found = parse_table(text, ledger)
    if header is None:
        return found + ["%s: no table with a Check column" % ledger]
    col = next(i for i, c in enumerate(header) if re.search(r"\bcheck\b", c, re.I))
    for n, cells in rows:
        check = cells[col]
        if re.search(r"\bnone yet\b", check, re.I):
            if len(re.sub(r"(?i)none yet", "", check).strip(" .,:;-()")) < 10:
                found.append("%s:%d: 'none yet' needs a reason" % (ledger, n))
            continue
        paths = PATH.findall(check)
        tests = TEST.findall(check)
        if not any(in_repo(p) for p in paths) and not any(has_test(*t) for t in tests):
            found.append("%s:%d: the check cites no file or test that exists in this repo: %s" % (ledger, n, check[:90]))
        for p in paths:
            if not in_repo(p):
                found.append("%s:%d: cited file does not exist: %s" % (ledger, n, p))
        for t in tests:
            if not has_test(*t):
                found.append("%s:%d: cited test does not exist: %s::%s.%s" % ((ledger, n) + t))
    if not rows and not found:
        found.append("%s: the ledger has no rows" % ledger)
    return found


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, check=True).stdout


def commit_of(ref):
    return git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode().strip()


def changes(base, head):
    """[(status, [paths])] from git's NUL-separated name-status list; renames and copies give old and new."""
    out = git("diff", "--no-ext-diff", "--no-textconv", "--no-relative", "-z",
              "--name-status", "-M", "-C", base, head)
    tokens = out.split(b"\0")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    result, i = [], 0
    while i < len(tokens):
        status = tokens[i].decode("ascii", "replace")
        letter = status[:1]
        count = 2 if letter in ("R", "C") else 1 if letter in ONE_PATH else 0
        if count == 0:
            raise Unreadable("git diff --name-status gave %r" % status[:20])
        paths = [t.decode("utf-8", "surrogateescape") for t in tokens[i + 1:i + 1 + count]]
        if len(paths) != count or not all(paths):
            raise Unreadable("git diff --name-status gave %r with too few paths" % status[:20])
        result.append((status, paths))
        i += 1 + count
    return result


def ledger_rows(rev, ledger):
    """The ledger's rows at a commit as a set of cell tuples, None if the file is not there, or the findings."""
    spec = "%s:%s" % (rev, ledger)
    if subprocess.run(["git", "cat-file", "-e", spec], cwd=ROOT, capture_output=True).returncode != 0:
        return None, []
    text = git("cat-file", "blob", spec).decode("utf-8", "replace")
    header, rows, found = parse_table(text, ledger)
    if header is None:
        found.append("%s: no table with a Check column" % ledger)
    return {tuple(cells) for _, cells in rows}, found


def needs_row(base, labels, ledger=LEDGER, head="HEAD"):
    base_c, head_c = commit_of(base), commit_of(head)
    merge_base = git("merge-base", base_c, head_c).decode().strip()
    hit = []
    for _status, paths in changes(merge_base, head_c):
        if any(p != ledger and fnmatch.fnmatch(p, g) for p in paths for g in GUARDED):
            hit.append(" -> ".join(paths))
    base_rows, base_found = ledger_rows(merge_base, ledger)
    head_rows, head_found = ledger_rows(head_c, ledger)
    if "no-ledger-row" in labels:
        return []
    found = []
    if base_found:
        found.append("cannot read the ledger rows at the merge base: " + base_found[0])
    if head_rows is None:
        found.append("there is no %s at the pull request's head" % ledger)
    elif head_found:
        found.append("cannot read the ledger rows at the pull request's head: " + head_found[0])
    if found:
        return found
    base_rows = base_rows or set()
    if len(head_rows) > len(base_rows) and head_rows - base_rows:
        return []
    if "correction" in labels:
        return ["this pull request is labelled correction but adds no row to %s" % ledger]
    if hit:
        return ["this pull request changes a guard or test standard (%s) but adds no row to %s"
                % (", ".join(hit[:4]) + (" ..." if len(hit) > 4 else ""), ledger)]
    return []


def parse_labels(a):
    if a.labels_json is None:
        return {x.strip().lower() for x in a.labels.split(",") if x.strip()}
    try:
        names = json.loads(a.labels_json)
    except ValueError:
        names = None
    if not isinstance(names, list) or not all(isinstance(x, str) for x in names):
        raise ValueError("--labels-json must be a JSON list of label names")
    return {x.strip().lower() for x in names}


def main(argv):
    ap = argparse.ArgumentParser(prog="ledger-lint.py")
    ap.add_argument("--ledger", default=LEDGER)
    ap.add_argument("--base", help="the base branch (for example origin/main); the diff starts at its merge base")
    ap.add_argument("--head", default="HEAD", help="the pull request's head commit (default HEAD)")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--labels", default="", help="comma-separated label names (local use)")
    group.add_argument("--labels-json", help="the label names as a JSON list (CI)")
    a = ap.parse_args(argv)
    try:
        labels = parse_labels(a)
    except ValueError as e:
        print("ledger-lint: %s" % e, file=sys.stderr)
        return 2
    try:
        with open(os.path.join(ROOT, a.ledger), encoding="utf-8") as fh:
            found = check_rows(fh.read(), a.ledger)
    except OSError:
        found = ["%s: no corrections ledger in this repo" % a.ledger]
    if a.base:
        try:
            found += needs_row(a.base, labels, a.ledger, a.head)
        except subprocess.CalledProcessError as e:
            print("ledger-lint: git failed: %s" % (e.stderr or b"").decode("utf-8", "replace").strip()[:200],
                  file=sys.stderr)
            return 2
        except Unreadable as e:
            print("ledger-lint: cannot read git's output: %s" % e, file=sys.stderr)
            return 2
    for f in found:
        print("ledger-lint: " + f)
    print("ledger-lint: %s" % ("FAIL %d finding(s)" % len(found) if found else "OK"))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
