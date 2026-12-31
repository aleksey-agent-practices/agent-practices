#!/usr/bin/env python3
"""A tripwire for practice pages that claim more than this repository shows. Python stdlib only.

It catches the listed shapes below, and it is not complete: a page can claim "built" or "guaranteed" in words or
shapes the list does not have. It is a wording check, not a security control, and a reviewer still reads every page.

    python3 -I scripts/practice-claims.py            # checks practices/*.md, exit 1 on any finding

Tripwires, for every page in practices/ except README.md:
- Its Status line is "in use" only if the page is on IN_USE below (pages whose code ships in this repo).
  Every other page must say "practice notes", so a new page cannot opt out by leaving the status out.
- On a "practice notes" page, a section whose heading (or bold label on its own line) names "built" or "tested" is a built claim. Each of
  its bullets must cite a file in this repo in backticks (`scripts/x.py`) and a test in this repo as
  `tests/test_x.py::Class.test_name`, and both must exist. A built section with no bullets fails too.
- Outside such a section, a "practice notes" page may not use guarantee words (cannot, controls what,
  no ... can, guarantee, enforce, covers, ensures, prevents, blocks, impossible). Only "not enforced"
  and "not a security control" are allowed, so the page can say what it is not.
It checks the wording and that cited paths exist, not whether the cited code does what the page says.
It fails closed: no pages to check, a code fence left open, or a cited path outside the repository is a finding.
"""
import ast
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IN_USE = {
    "budget-load-balancing.md", "corrections-ledger.md", "fresh-context-review.md", "guards-are-hooks.md",
    "isolated-second-model.md", "judge-and-merge-bars.md", "privacy-gate.md", "production-runbook-only.md",
    "report-cards.md", "report-order.md", "three-rounds-stop.md", "verification-first.md",
}
STATUS = re.compile(r"^- \*\*Status:\*\*\s*(.*)$", re.M)
HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*$|^\*\*([^*]+?)\*\*\s*$")  # a bold label on its own line counts too
INLINE_LABEL = re.compile(r"^\*\*([^*]+?)\*\*\s*(\S.*)$")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")  # CommonMark: a fence closes only with the same character, at least as long
BUILT = re.compile(r"\b(built|tested)\b", re.I)
BULLET = re.compile(r"^\s*[-*]\s+")
CODE_PATH = re.compile(r"`([\w./-]+\.(?:py|sh|js|mjs|json|ya?ml))`")
TEST_REF = re.compile(r"`([\w./-]*tests/[\w./-]+\.py)::(\w+)\.(test_\w+)`")
ALLOWED = re.compile(r"\bnot enforced\b|\bnot a security control\b", re.I)
GUARANTEE = re.compile(
    r"\bcan ?not\b|\bcan't\b|\bcontrols? what\b|\bno\s+(?:[\w-]+\s+){0,4}can\b|\bguarantee\w*|\benforc\w*"
    r"|\bcovers?\b|\bensures?\b|\bprevents?\b|\bblocks?\b|\bimpossible\b", re.I)


class OpenFence(ValueError):
    pass


def blocks(text):
    """Yield (heading or None, [lines]) for each section, fenced code dropped. Bullets continue on indented lines.
    Raises OpenFence at the end when a fence is never closed (it would hide the rest of the page)."""
    heading, lines, fence = None, [], None
    for line in text.splitlines():
        f = FENCE.match(line)
        if f and fence is None:
            fence = f.group(1)
            continue
        if f and f.group(1)[0] == fence[0] and len(f.group(1)) >= len(fence) \
                and not line.lstrip(" ")[len(f.group(1)):].strip(" \t"):  # only spaces or tabs after a closer
            fence = None
            continue
        if fence:
            continue
        inline = INLINE_LABEL.match(line)
        if inline and BUILT.search(inline.group(1)):  # "**Built here:** text" is a built section with one claim
            yield heading, lines
            heading, lines = inline.group(1), ["- " + inline.group(2)]
            continue
        m = HEADING.match(line)
        if m:
            yield heading, lines
            heading, lines = (m.group(2) or m.group(3)), []
        else:
            lines.append(line)
    yield heading, lines
    if fence is not None:
        raise OpenFence()


def in_repo(path):
    """True only for a plain relative path to a file inside the repository (no "..", no "./", not absolute)."""
    parts = path.split("/")
    if path.startswith("/") or any(p in ("", ".", "..") for p in parts):
        return False
    full = os.path.realpath(os.path.join(ROOT, path))
    return full.startswith(os.path.realpath(ROOT) + os.sep) and os.path.isfile(full)


def bullets(lines):
    out = []
    for line in lines:
        if BULLET.match(line):
            out.append(line.strip())
        elif out and line.startswith("  ") and line.strip():
            out[-1] += " " + line.strip()
        elif not line.strip():
            continue
        elif out:
            out.append(None)  # prose after the bullets ends the list
    return [b for b in out if b]


def has_test(path, cls, name):
    if not in_repo(path):
        return False
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8") as fh:
            src = fh.read()
    except OSError:
        return False
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError):  # unreadable test file: no test (fail closed)
        return False
    # a real method of a top-level class: not a nested def, and not text inside a docstring or string
    return any(isinstance(c, ast.ClassDef) and c.name == cls and any(
        isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name == name for f in c.body) for c in tree.body)


def check_page(name, text):
    found = []
    m = STATUS.search(text)
    status = m.group(1).strip() if m else ""
    if name in IN_USE:
        if not status.startswith(("in use", "practice notes")):
            found.append("%s: Status must start with 'in use' or 'practice notes'" % name)
        if status.startswith("in use"):
            return found
    elif not status.startswith("practice notes"):
        found.append("%s: only pages on IN_USE may say 'in use'; this page must say 'practice notes'" % name)
    try:
        sections = list(blocks(text))
    except OpenFence:
        return found + ["%s: a code fence is never closed" % name]
    for heading, lines in sections:
        if heading and BUILT.search(heading) and not re.search(r"\bnot\b", heading, re.I):
            items = bullets(lines)
            if not items:
                found.append("%s: built section '%s' lists nothing" % (name, heading))
            for b in items:
                paths = [p for p in CODE_PATH.findall(b) if not p.startswith("tests/")]
                tests = TEST_REF.findall(b)
                if not paths or not all(in_repo(p) for p in paths):
                    found.append("%s: built claim cites no file in this repo: %s" % (name, b[:80]))
                if not tests or not all(has_test(*t) for t in tests):
                    found.append("%s: built claim cites no test in this repo: %s" % (name, b[:80]))
            continue
        for line in [heading or ""] + lines:
            for w in GUARANTEE.finditer(ALLOWED.sub(lambda x: " " * len(x.group(0)), line)):
                found.append("%s: guarantee word '%s' outside a built section (%s)"
                             % (name, w.group(0), (heading or "top")[:40]))
    return found


def main(argv):
    folder = os.path.join(ROOT, "practices")
    pages = argv[1:] or sorted(os.path.join(folder, f) for f in os.listdir(folder)
                               if f.endswith(".md") and f != "README.md")
    found = [] if pages else ["no practice pages found to check"]
    for p in pages:
        with open(p, encoding="utf-8") as fh:
            found += check_page(os.path.basename(p), fh.read())
    for f in found:
        print("practice-claims: " + f)
    print("practice-claims: %s; %d page(s) checked" % ("FAIL %d finding(s)" % len(found) if found else "OK", len(pages)))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
