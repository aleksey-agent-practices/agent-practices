#!/usr/bin/env python3
"""Check the Evidence section of a PR body (stdin). Python stdlib only.

    gh pr view 23 --json body,headRefOid -q .body > body.md
    python3 -I evidence.py --head "$(gh pr view 23 --json headRefOid -q .headRefOid)" < body.md
    python3 -I evidence.py --needs-mutants < body.md    # the PR changes code with branches (retro #2)

Exit 0: the section is complete. Exit 1: incomplete (one line per failed rule). Exit 2: bad usage.
It checks the shape of the evidence, not its truth: a reviewer still reads the artifacts.
HTML comments (<!-- ... -->) are ignored, so the template's guidance never counts as evidence.
"""
import re
import sys

USAGE = "usage: evidence.py [--head <sha>] [--needs-mutants] < pr-body.md"
SHA = re.compile(r"\b[0-9a-fA-F]{7,40}\b")
HEADING = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
FENCE = re.compile(r"^ {0,3}(```|~~~)")
LINK = re.compile(r"!?\[[^\]]*\]\([^)\s]+\)|https?://\S+")
PATH = re.compile(r"[\w./-]+\.(?:png|jpe?g|gif|webp|mp4|mov|webm|log|txt|json|jsonl|html|har|trace|zip|xml)\b", re.I)
COMMIT = re.compile(r"^\W*commit\b", re.I)
NOT_VERIFIED = re.compile(r"\bnot verified\b(.*)", re.I)


def evidence_section(body):
    """(prose lines, fenced blocks) of the first Evidence section, or None when there is none."""
    body = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    prose, blocks, level, fence = [], [], None, None
    for line in body.splitlines():
        if fence is not None:
            if FENCE.match(line) and line.strip().startswith(fence[0]):
                if level is not None:
                    blocks.append(fence[1])
                fence = None
            else:
                fence[1].append(line)
            continue
        if FENCE.match(line):
            fence = (FENCE.match(line).group(1), [])
            continue
        heading = HEADING.match(line)
        if heading:
            depth = len(heading.group(1))
            if level is not None and depth <= level:
                break
            if level is None and re.match(r"evidence\b", heading.group(2), re.I):
                level = depth
                continue
        if level is not None:
            prose.append(line)
    if level is None:
        return None
    return prose, blocks


def rule_proof(prose, blocks, head):
    if any(line.strip() for block in blocks for line in block):
        return None
    if any(LINK.search(line) or PATH.search(line) for line in prose):
        return None
    return "no-proof: the Evidence section has no artifact (link or file path) and no command output (fenced block)"


def rule_commit(prose, blocks, head):
    for line in prose:
        if COMMIT.match(line):
            shas = SHA.findall(line)
            if not shas:
                return "no-commit: the Commit line names no SHA"
            if head:
                for sha in shas:
                    a, h = sha.lower(), head.lower()
                    if not (a.startswith(h) or h.startswith(a)):
                        return f"stale-commit: Evidence names commit {sha}, but the PR head is {head}"
            return None
    return 'no-commit: the Evidence section has no "Commit:" line'


def rule_not_verified(prose, blocks, head):
    for i, line in enumerate(prose):
        match = NOT_VERIFIED.search(line)
        if not match:
            continue
        if match.group(1).strip(" \t*_:|-–—"):
            return None
        # An empty "Not verified:" counts only when the next line is its own sub-item (indented deeper);
        # the next sibling bullet or paragraph is not an answer to it.
        rest = [x for x in prose[i + 1:] if x.strip()]
        indent = len(line) - len(line.lstrip())
        if rest and not HEADING.match(rest[0]) and len(rest[0]) - len(rest[0].lstrip()) > indent:
            return None
        return 'no-not-verified: the "Not verified" entry is empty (write what you could not check, or "nothing")'
    return 'no-not-verified: the Evidence section has no "Not verified" entry'


MUTANT_LINE = re.compile(r"\b(killed|survived|equivalent)\b", re.I)
MUTANTS_LABEL = re.compile(r"^\W*mutants?\b", re.I)


def rule_mutants(prose, blocks, head):
    """With --needs-mutants: a "Mutants" label in Evidence, and at least one mutant line (killed, survived or
    equivalent) under it or in a fenced block (skills/verify/mutate.py prints that block)."""
    lines = prose + [x for b in blocks for x in b]
    for i, line in enumerate(lines):
        if MUTANTS_LABEL.match(line.replace("*", "")):
            if any(MUTANT_LINE.search(x) for x in lines[i:]):
                return None
            return "no-mutants: the Mutants entry lists no mutant (killed, survived or equivalent)"
    return 'no-mutants: this PR changes code with branches; Evidence needs a "Mutants" block (skills/verify/mutate.py)'


RULES = [rule_proof, rule_commit, rule_not_verified]


def check(body, head=None, needs_mutants=False):
    """List of failure messages; empty means complete."""
    section = evidence_section(body)
    if section is None:
        return ['missing-section: the PR body has no "## Evidence" heading']
    prose, blocks = section
    rules = RULES + ([rule_mutants] if needs_mutants else [])
    return [msg for msg in (rule(prose, blocks, head) for rule in rules) if msg]


def main(argv):
    head = None
    args = list(argv)
    needs_mutants = "--needs-mutants" in args
    args = [x for x in args if x != "--needs-mutants"]
    if args in (["-h"], ["--help"]):
        print(USAGE)
        return 0
    if args[:1] == ["--head"] and len(args) == 2:
        head = args[1]
        if not re.fullmatch(r"[0-9a-fA-F]{7,40}", head):
            print(f"evidence: --head must be a 7-40 character hex SHA, got {head!r}", file=sys.stderr)
            return 2
    elif args:
        print(USAGE, file=sys.stderr)
        return 2
    if sys.stdin.isatty():
        print("evidence: pipe the PR body on stdin\n" + USAGE, file=sys.stderr)
        return 2
    failures = check(sys.stdin.read(), head, needs_mutants)
    for msg in failures:
        print(f"evidence: FAIL {msg}")
    if failures:
        return 1
    print("evidence: OK" + (f" (commit matches head {head})" if head else " (no --head given: commit not compared)"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
