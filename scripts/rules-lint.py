#!/usr/bin/env python3
"""rules-lint: every "must" or "never" rule in an instructions file names its check (retro #7, 31 Dec).

    python3 -I scripts/rules-lint.py AGENTS.md            # exit 1 when a rule has no check tag
    python3 -I scripts/rules-lint.py --json AGENTS.md     # counts for a digest: rules, checked, none, missing

A rule is a bullet, numbered item or paragraph (not a heading) that says "must" or "never" outside backticks.
It must end with a check tag: "(check: <path or rule id>)" for a rule a tool enforces, or
"(check: none, <reason>)" for one nothing enforces yet. The "none" items are the list of rules that are
still only sentences; a digest can count them. It checks the tag's shape, not that the named check exists
or works. Python stdlib only.
"""
import json
import re
import sys

RULE_WORD = re.compile(r"\b(must|never)\b", re.I)
CODE = re.compile(r"`[^`\n]*`")
TAG = re.compile(r"\(check:\s*([^()]*?)\s*\)\s*[.;]?\s*$", re.I)
ITEM = re.compile(r"^(\s*)(?:[-*+]|\d+[.)])\s+")
HEADING = re.compile(r"^\s{0,3}#{1,6}\s")
FENCE = re.compile(r"^\s*(```|~~~)")


def units(text):
    """(first line number, text) for each bullet, numbered item or paragraph; fenced code and tables are skipped."""
    out, cur, fence = [], None, None
    for n, line in enumerate(text.splitlines(), 1):
        f = FENCE.match(line)
        if fence:
            if f and f.group(1) == fence:
                fence = None
            continue
        if f:
            fence = f.group(1)
            if cur:
                out.append(cur)
                cur = None
            continue
        if not line.strip() or HEADING.match(line) or line.lstrip().startswith("|"):
            if cur:
                out.append(cur)
                cur = None
            continue
        m = ITEM.match(line)
        if m or cur is None:
            if cur:
                out.append(cur)
            cur = [n, line.strip()]
        else:
            cur[1] += " " + line.strip()
    if cur:
        out.append(cur)
    if fence:
        raise ValueError("a code fence is never closed")
    return [tuple(u) for u in out]


def check(text):
    """(findings, counts). A finding is 'line N: <rule start>' for a rule with no check tag."""
    findings, counts = [], {"rules": 0, "checked": 0, "none": 0, "missing": 0}
    for n, unit in units(text):
        if not RULE_WORD.search(CODE.sub(" ", TAG.sub(" ", unit))):
            continue
        counts["rules"] += 1
        m = TAG.search(unit)
        if not m or not m.group(1).strip(" ,"):
            counts["missing"] += 1
            findings.append("line %d: a must/never rule names no check: %s" % (n, unit[:90]))
        elif re.match(r"none\b", m.group(1), re.I):
            if len(re.sub(r"(?i)^none\W*", "", m.group(1))) < 8:
                counts["missing"] += 1
                findings.append("line %d: 'check: none' needs a reason: %s" % (n, unit[:90]))
            else:
                counts["none"] += 1
        else:
            counts["checked"] += 1
    return findings, counts


def main(argv):
    as_json = "--json" in argv
    paths = [a for a in argv if a != "--json"]
    if len(paths) != 1:
        print("usage: rules-lint.py [--json] FILE", file=sys.stderr)
        return 2
    try:
        with open(paths[0], encoding="utf-8") as fh:
            findings, counts = check(fh.read())
    except (OSError, ValueError) as e:
        print("rules-lint: FAIL %s" % e)
        return 1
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
