#!/usr/bin/env python3
"""A tripwire for practice pages that claim more than this repository shows. Python stdlib only.

It catches the listed shapes below, and it is not complete: a page can claim "built" or "guaranteed" in words or
shapes the list does not have. It is a wording check, not a security control, and a reviewer still reads every page.

    python3 -I scripts/practice-claims.py            # checks practices/*.md, exit 1 on any finding
    python3 -I scripts/practice-claims.py --docs     # also checks docs/*.md for unanchored claims
    python3 -I scripts/practice-claims.py --body F   # checks a pull request body's Evidence for unanchored claims

Tripwires, for every page in practices/ except README.md:
- Its Status line is "in use" only if the page is on IN_USE below (pages whose code ships in this repo).
  Every other page must say "practice notes", so a new page cannot opt out by leaving the status out.
- On a "practice notes" page, a section whose heading (or bold label on its own line) names "built" or "tested" is a built claim. Each of
  its bullets must cite a file in this repo in backticks (`scripts/x.py`) and a test in this repo as
  `tests/test_x.py::Class.test_name`, and both must exist. A built section with no bullets fails too.
- Outside such a section, a "practice notes" page may not use guarantee words (cannot, controls what,
  no ... can, guarantee, enforce, covers, ensures, prevents, blocks, impossible). Only "not enforced"
  and "not a security control" are allowed, so the page can say what it is not.
Claims carry anchors (retro #4, 31 Dec), for a pull request body (--body FILE, its Evidence sections) and for
docs/*.md (--docs, every section): a bullet or line that says built, tested, enforced or covers must hold an anchor
in the same item: a cited file in this repo in backticks, a test as `tests/test_x.py::Class.test_name`, a GitHub
run, pull request or commit link, or a fenced output block right after it. "not tested", "untested" and the like
are allowed. Tables, fenced code and HTML comments are not read. A body needs an Evidence heading ("## Evidence ..."
or a bold label "**Evidence**" on its own line) with something in it.
Every check reads Markdown through one reader, read_markdown(): CommonMark ATX headings (a section ends only at a
heading of the same or a higher level; a bold label on its own line is a sub-section that only a heading ends) and
CommonMark fences (``` or ~~~, up to 3 spaces, closed by the same character at least as long).
It checks the wording and that cited paths exist, not whether the cited code does what the page says.
It fails closed: no pages to check, a code fence or HTML comment left open, or a cited path outside the repository
is a finding.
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
ATX = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$")  # CommonMark ATX heading: "#Evidence" is not one
ATX_CLOSE = re.compile(r"(?:^|[ \t]+)#+$")
LABEL = re.compile(r"^ {0,3}\*\*([^*]+?)\*\*:?[ \t]*$")  # a bold label on its own line counts as a sub-section
INLINE_LABEL = re.compile(r"^\*\*([^*]+?)\*\*\s*(\S.*)$")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")  # CommonMark: up to 3 spaces; a ``` info string has no backtick
CLOSER = re.compile(r"^ {0,3}(`{3,}|~{3,})[ \t]*$")  # same character, at least as long, only spaces or tabs after
COMMENT = re.compile(r"^ {0,3}<!--")
LABEL_LEVEL = 7  # below every ATX heading
BUILT = re.compile(r"\b(built|tested)\b", re.I)
BULLET = re.compile(r"^\s*[-*]\s+")
CODE_PATH = re.compile(r"`([\w./-]+\.(?:py|sh|js|mjs|json|ya?ml))`")
TEST_REF = re.compile(r"`([\w./-]*tests/[\w./-]+\.py)::(\w+)\.(test_\w+)`")
ALLOWED = re.compile(r"\bnot enforced\b|\bnot a security control\b", re.I)
GUARANTEE = re.compile(
    r"\bcan ?not\b|\bcan't\b|\bcontrols? what\b|\bno\s+(?:[\w-]+\s+){0,4}can\b|\bguarantee\w*|\benforc\w*"
    r"|\bcovers?\b|\bensures?\b|\bprevents?\b|\bblocks?\b|\bimpossible\b", re.I)


class Unreadable(ValueError):
    """The reader cannot tell what is code and what is text from here on, so the check fails closed."""


def read_markdown(text, inline_section=None):
    """The one Markdown reader every check here uses. Returns events (kind, path, value):
    - ("heading", path, title): an ATX heading or a bold label on its own line; path ends with it.
    - ("line", path, line): a text line (blank ones too) outside fences and HTML comments.
    - ("fence", path, None): one fenced code block, its contents dropped.
    path is a tuple of open sections (level, title, event index). An ATX heading of level L closes every open
    section of level L or deeper, so "### Results" stays inside "## Evidence". A bold label is level 7: it closes
    nothing, not even an earlier label; only an ATX heading closes it. So a label never ends an Evidence or built
    section early; at worst the reader reads more than the page meant, never less.
    inline_section(label) True turns "**Label:** text" into a level-7 section holding the line "- text".
    Not read as headings: setext headings, headings inside lists or quotes, indented code (all read as text).
    Raises Unreadable when a fence or an HTML comment is never closed: it would hide the rest of the page."""
    events, path, fence, comment = [], (), None, False
    for line in text.splitlines():
        if comment:
            if "-->" in line:
                comment = False
                rest = line.split("-->", 1)[1]
                if rest.strip():  # text after the comment on its closing line is shown, so it is read
                    events.append(("line", path, rest))
            continue
        if fence is not None:
            c = CLOSER.match(line)
            if c and c.group(1)[0] == fence[0] and len(c.group(1)) >= len(fence):
                fence = None
            continue
        f = FENCE.match(line)
        if f and not (f.group(1)[0] == "`" and "`" in f.group(2)):
            fence = f.group(1)
            events.append(("fence", path, None))
            continue
        if COMMENT.match(line):
            rest = line.split("<!--", 1)[1]
            if "-->" in rest:
                rest = rest.split("-->", 1)[1]
                if rest.strip():
                    events.append(("line", path, rest))
            else:
                comment = True
            continue
        a, label = ATX.match(line), LABEL.match(line)
        inline = None if a or label or not inline_section else INLINE_LABEL.match(line)
        if a:
            level, title = len(a.group(1)), ATX_CLOSE.sub("", a.group(2) or "").strip()
            path = tuple(p for p in path if p[0] < level) + ((level, title, len(events)),)
            events.append(("heading", path, title))
        elif label or (inline and inline_section(inline.group(1))):
            title = (label or inline).group(1).strip()
            path = path + ((LABEL_LEVEL, title, len(events)),)
            events.append(("heading", path, title))
            if inline and not label:
                events.append(("line", path, "- " + inline.group(2)))
        else:
            events.append(("line", path, line))
    if fence is not None:
        raise Unreadable("a code fence is never closed")
    if comment:
        raise Unreadable("an HTML comment is never closed")
    return events


def blocks(text):
    """Yield (path, [lines]) for each section, from read_markdown; fenced code and comments dropped.
    An inline "**Built here:** text" label is a built section with one bullet."""
    path, lines = (), []
    for kind, p, value in read_markdown(text, inline_section=BUILT.search):
        if kind == "heading":
            yield path, lines
            path, lines = p, []
        elif kind == "line":
            lines.append(value)
    yield path, lines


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
    except Unreadable as e:
        return found + ["%s: %s" % (name, e)]
    listed = {}  # each built heading (by event index): [title, bullets in it and in its sub-sections]
    for path, lines in sections:
        heading = path[-1][1] if path else None
        # a section inside a built heading is built too: "### Hooks" under "## Built and tested" holds claims
        built = [(idx, t) for _, t, idx in path if BUILT.search(t) and not re.search(r"\bnot\b", t, re.I)]
        if built:
            items = bullets(lines)
            for idx, t in built:
                listed.setdefault(idx, [t, 0])[1] += len(items)
            for b in items:
                paths = [p for p in CODE_PATH.findall(b) if not p.startswith("tests/")]
                tests = TEST_REF.findall(b)
                if not paths or not all(in_repo(p) for p in paths):
                    found.append("%s: built claim cites no file in this repo: %s" % (name, b[:80]))
                if not tests or not all(has_test(*t) for t in tests):
                    found.append("%s: built claim cites no test in this repo: %s" % (name, b[:80]))
            prose = [x for x in lines if not BULLET.match(x) and not x.startswith("  ")]  # bullets carry anchors
            checked = prose
        else:
            checked = [heading or ""] + lines
        for line in checked:
            for w in GUARANTEE.finditer(ALLOWED.sub(lambda x: " " * len(x.group(0)), line)):
                found.append("%s: guarantee word '%s' outside a built section (%s)"
                             % (name, w.group(0), (heading or "top")[:40]))
    found += ["%s: built section '%s' lists nothing" % (name, t) for t, n in listed.values() if not n]
    return found


CLAIM = re.compile(r"\b(built|tested|enforc(?:e|es|ed|ing)|covers?|covered)\b", re.I)
NEGATED = re.compile(r"\b(?:not|never|no|isn't|wasn't|aren't|weren't)\s+(?:yet\s+|been\s+|be\s+){0,2}"
                     r"(?:built|tested|enforc\w*|cover\w*)\b|\buntested\b|\bunenforced\b", re.I)
ANCHOR_PATH = re.compile(r"`([\w./-]+\.(?:py|sh|js|mjs|json|ya?ml|md|toml|txt))`")
ANCHOR_URL = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+/(?:actions/runs/\d+|pull/\d+|commit/[0-9a-f]{7,40})\b")
QUOTED_SPAN = re.compile(r'"[^"\n]*"|“[^”\n]*”|`[^`\n]*`')
NOT_VERIFIED = re.compile(r"\bnot verified\b|\bunverified\b", re.I)
NOT_VERIFIED_TITLE = re.compile(r"^(?:not verified|unverified)\b", re.I)
EVIDENCE_TITLE = re.compile(r"^evidence\b", re.I)  # "Evidence (head abc)" yes, "No evidence" no


def title_is(rx, title):
    return bool(rx.search(title.strip(" \t*_:")))


def claim_items(text):
    """(path, item text, followed by a fenced block) for each bullet or prose line outside fences and tables,
    from read_markdown. Raises Unreadable when a fence or an HTML comment is never closed."""
    items, cur = [], None
    for kind, path, line in read_markdown(text):
        if kind == "fence":
            if cur is not None:
                cur[2] = True  # a fenced block right after the item is its output
                items.append(tuple(cur)); cur = None
            continue
        if kind == "heading":
            if cur is not None:
                items.append(tuple(cur)); cur = None
            continue
        if not line.strip() or line.lstrip().startswith("|"):
            if cur is not None and line.lstrip().startswith("|"):
                items.append(tuple(cur)); cur = None
            continue  # a blank line keeps the item open, so "claim:\n\n```output```" counts as anchored
        if BULLET.match(line) or cur is None or not line.startswith("  "):
            if cur is not None:
                items.append(tuple(cur))
            cur = [path, line.strip(), False]
        else:
            cur[1] += " " + line.strip()
    if cur is not None:
        items.append(tuple(cur))
    return items


def anchored(item):
    return (any(in_repo(p) for p in ANCHOR_PATH.findall(item)) or any(has_test(*t) for t in TEST_REF.findall(item))
            or bool(ANCHOR_URL.search(item)))


def check_anchors(name, text, evidence_only):
    try:
        items = claim_items(text)
    except Unreadable as e:
        return ["%s: %s" % (name, e)]
    found = []
    for path, item, has_output in items:
        titles = [t for _, t, _ in path]
        if evidence_only and not any(title_is(EVIDENCE_TITLE, t) for t in titles):
            continue
        if any(title_is(NOT_VERIFIED_TITLE, t) for t in titles):
            continue  # under a "Not verified" heading every item says what was not checked
        words = QUOTED_SPAN.sub(" ", NEGATED.sub(" ", item))  # a quoted word is named, not claimed
        if not CLAIM.search(words) or NOT_VERIFIED.search(item) or has_output or anchored(item):
            continue
        found.append("%s: claim with no anchor (a file, a test, a run link or output) in '%s': %s"
                     % (name, (titles[-1] if titles else "top")[:40], item[:100]))
    return found


def check_body(text):
    """A pull request body: it needs an Evidence section the reader finds, with something in it, and every claim
    in its Evidence sections needs an anchor."""
    try:
        events = read_markdown(text)
    except Unreadable as e:
        return ["PR body: %s" % e]
    sections = {}  # the event index of each Evidence heading: (title, non-blank lines or fences inside it)
    for kind, path, value in events:
        if kind == "heading" and title_is(EVIDENCE_TITLE, value):
            sections[path[-1][2]] = [value, 0]
        elif kind == "fence" or (kind == "line" and value.strip()):
            for _, _, idx in path:
                if idx in sections:
                    sections[idx][1] += 1
    if not sections:
        return ["pull request body has no Evidence section"]
    found = ["PR body: the Evidence section '%s' is empty" % t[:40] for t, n in sections.values() if not n]
    return found + check_anchors("PR body", text, evidence_only=True)


def main(argv):
    args = argv[1:]
    body = None
    if "--body" in args:
        i = args.index("--body")
        if i + 1 >= len(args):
            print("practice-claims: FAIL --body needs a file")
            return 1
        body = args[i + 1]
        del args[i:i + 2]
    docs = "--docs" in args
    args = [a for a in args if a != "--docs"]
    for a in args:
        if a.startswith("--"):
            print("practice-claims: FAIL unknown option %s" % a)
            return 1
    found, checked = [], 0
    if body is not None:
        try:
            with open(body, encoding="utf-8") as fh:
                text = fh.read()
            found += check_body(text)
        except OSError as e:
            found.append("cannot read the body file (%s)" % e.strerror)
        except UnicodeDecodeError:
            found.append("cannot read the body file (not UTF-8)")
        checked += 1
    else:
        folder = os.path.join(ROOT, "practices")
        pages = args or sorted(os.path.join(folder, f) for f in os.listdir(folder)
                               if f.endswith(".md") and f != "README.md")
        if not pages:
            found.append("no practice pages found to check")
        for p in pages:
            with open(p, encoding="utf-8") as fh:
                found += check_page(os.path.basename(p), fh.read())
        checked += len(pages)
    if docs:
        folder = os.path.join(ROOT, "docs")
        names = [f for f in sorted(os.listdir(folder)) if f.endswith(".md")] if os.path.isdir(folder) else []
        if not names:
            found.append("no docs pages found to check")
        for f in names:
            with open(os.path.join(folder, f), encoding="utf-8") as fh:
                found += check_anchors("docs/" + f, fh.read(), evidence_only=False)
            checked += 1
    for f in found:
        print("practice-claims: " + f)
    print("practice-claims: %s; %d page(s) checked" % ("FAIL %d finding(s)" % len(found) if found else "OK", checked))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
