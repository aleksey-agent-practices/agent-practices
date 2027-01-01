#!/usr/bin/env python3
"""rules-lint: every "must" or "never" rule in an instructions file names its check (retro #7, 31 Dec).

    python3 -I scripts/rules-lint.py AGENTS.md            # exit 1 when a rule has no check tag
    python3 -I scripts/rules-lint.py --json AGENTS.md     # counts for a digest: rules, checked, none, missing

A rule is a bullet, numbered item or paragraph (not a heading) that says "must" or "never" outside code,
in any case and with any emphasis (*, _, ~) around or inside the word. It must end with a check tag:
"(check: <path or rule id>)" for a rule a tool enforces, or "(check: none, <reason>)" for one nothing
enforces yet. The "none" items are the list of rules that are still only sentences; a digest can count
them. It checks the tag's shape, not that the named check exists or works. Python stdlib only.

The file is read as Markdown blocks, after CommonMark: fenced code (``` or ~~~, closed only by the same
character at least as long, indented at most 3 spaces from its container, with no info string), list
items of every marker (-, *, +, 1., 1)) nested to any depth with their continuation lines, paragraphs,
ATX headings, thematic breaks and code spans of any backtick length. A fence inside a list item ends
with the item. Known limits, all on the side of reporting more: blockquotes, HTML blocks and indented
code are read as plain text, and a setext heading's text counts as a paragraph. Table rows are skipped.
Anything it cannot read, such as a fence that is never closed, is an error (exit 2), never a pass.
"""
import json
import re
import sys

RULE_WORD = re.compile(r"\b(must|never)\b", re.I)
EMPHASIS = re.compile(r"[*_~]")
CODE = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")
TAG = re.compile(r"\(check:([^()]*)\)\s*[.;]?\s*$", re.I)
NONE = re.compile(r"none\b(?![.\-/])", re.I)
MIN_REASON = 8  # characters a "check: none" reason needs, after "none" and its punctuation
ITEM = re.compile(r"([-*+]|\d{1,9}[.)])(?=\s|$)")
FENCE = re.compile(r"(`{3,}|~{3,})(.*)$")
HEADING = re.compile(r"#{1,6}(?:\s|$)")
BREAK = re.compile(r"(?:(?:\*[ \t]*){3,}|(?:-[ \t]*){3,}|(?:_[ \t]*){3,})$")


def _opens_fence(body):
    f = FENCE.match(body)
    return f if f and not (f.group(1)[0] == "`" and "`" in f.group(2)) else None


def _starts_block(body):
    return bool(BREAK.match(body) or ITEM.match(body) or _opens_fence(body) or HEADING.match(body)
                or body.startswith("|"))


def units(text):
    """(first line number, text) for each list item or paragraph; code, headings, breaks and tables are skipped.

    Raises ValueError for a fence that is never closed."""
    out, cur, fence, items = [], None, None, []  # items: content columns of the open list items
    prev_blank = True
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.expandtabs(4)
        stripped = line.strip()
        ind = len(line) - len(line.lstrip(" "))
        if fence:
            if not stripped:
                continue
            if ind >= fence["col"]:
                body = line[ind:].rstrip()
                if (ind - fence["col"] <= 3 and body[0] == fence["char"]
                        and len(body) >= fence["len"] and body == fence["char"] * len(body)):
                    fence = None
                continue
            fence = None  # a line left of the fence's list item ends the item, and the fence with it
        if not stripped:
            if cur:
                out.append(tuple(cur))
                cur = None
            prev_blank = True
            continue
        open_items = [c for c in items if c <= ind]
        base = open_items[-1] if open_items else 0
        body = line[ind:]
        if cur and not prev_blank and not (ind - base <= 3 and _starts_block(body)):
            cur[1] += " " + stripped  # a continuation line, lazy or indented
            continue
        if cur:
            out.append(tuple(cur))
            cur = None
        prev_blank = False
        items = open_items
        while ind - base <= 3:
            if BREAK.match(body) or HEADING.match(body) or body.startswith("|"):
                break
            f = _opens_fence(body)
            if f:
                fence = {"char": f.group(1)[0], "len": len(f.group(1)), "col": base, "line": n}
                break
            m = ITEM.match(body)
            if not m:
                cur = [n, stripped]
                break
            after = body[m.end():]
            content = after.lstrip(" ")
            gap = len(after) - len(content)
            if not content.strip() or gap > 4:
                gap = 1
            base = ind + m.end() + gap
            items.append(base)
            if not content.strip():
                cur = [n, stripped]
                break
            if cur is None:
                cur = [n, stripped]
            ind, body = base, after[gap:]  # the item's own content may open a nested item or a fence
            if _starts_block(body):
                cur = None
                continue
            break
        else:
            cur = [n, stripped]  # indented 4+ from its container: read as plain text
    if cur:
        out.append(tuple(cur))
    if fence:
        raise ValueError("line %d: a code fence is never closed" % fence["line"])
    return out


def _is_rule(unit):
    return bool(RULE_WORD.search(EMPHASIS.sub(" ", CODE.sub(" ", TAG.sub(" ", unit)))))


def check(text):
    """(findings, counts). A finding is 'line N: <rule start>' for a rule with no check tag."""
    findings, counts = [], {"rules": 0, "checked": 0, "none": 0, "missing": 0}
    for n, unit in units(text):
        if not _is_rule(unit):
            continue
        counts["rules"] += 1
        m = TAG.search(unit)
        tag = m.group(1).strip() if m else ""
        if not tag.strip(" ,"):
            counts["missing"] += 1
            findings.append("line %d: a must/never rule names no check: %s" % (n, unit[:90]))
        elif NONE.match(tag):
            if len(re.sub(r"(?i)^none\W*", "", tag)) < MIN_REASON:
                counts["missing"] += 1
                findings.append("line %d: 'check: none' needs a reason: %s" % (n, unit[:90]))
            else:
                counts["none"] += 1
        else:
            counts["checked"] += 1
    return findings, counts


def _error(path, message, as_json):
    """Anything the lint cannot read fails closed: exit 2, never an OK."""
    print(json.dumps({"file": path, "error": message}) if as_json else "rules-lint: FAIL " + message)
    return 2


def main(argv):
    as_json = "--json" in argv
    paths = [a for a in argv if a != "--json"]
    if len(paths) != 1:
        print("usage: rules-lint.py [--json] FILE", file=sys.stderr)
        return 2
    try:
        with open(paths[0], encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError) as e:
        return _error(paths[0], "cannot read %s: %s" % (paths[0], getattr(e, "strerror", None) or e), as_json)
    try:
        findings, counts = check(text)
    except ValueError as e:
        return _error(paths[0], str(e), as_json)
    if as_json:
        print(json.dumps({"file": paths[0], **counts, "findings": findings}))
    else:
        for f in findings:
            print("rules-lint: " + f)
        print("rules-lint: %s; %d rule(s), %d with a check, %d check: none, %d missing"
              % ("FAIL" if findings else "OK", counts["rules"], counts["checked"], counts["none"], counts["missing"]))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
