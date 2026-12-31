#!/usr/bin/env python3
"""A mutation sample on a pull request's changed lines (retro #2, 31 Dec). Python stdlib only.

    python3 -I skills/verify/mutate.py --base <sha> [--seed <pr>] [--per-file 10] [--triage FILE] -- <test command>
    python3 -I skills/verify/mutate.py --base <sha> -- auto    # the test modules that name the file, else all

For every changed .py file that is not a test, it picks up to --per-file one-site mutants on the changed lines
(seeded, so a rerun picks the same ones). It writes each mutant into the file, runs the test command, and
restores the file. A mutant is killed when the command exits non-zero (a timeout counts as killed) and
survives when it exits 0. Operators: comparison swap, and <-> or, `not x` -> `x`, True <-> False,
int + 1, `return X` -> `return None`, an if-condition negated.

Gate: a survivor in a guard file (under hooks/, or a name containing "guard") fails the run unless --triage
lists it as `<path>:<line>: equivalent: <why>` or `<path>:<line>: test: <tests/x.py::Class.test>`. A survivor
anywhere else is reported only. The output is a Mutants block to paste under Evidence.
Exit 0: no untriaged guard survivor. Exit 1: at least one. Exit 2: bad usage or the tests fail unmutated.
Based on the research sampler minimut.py (31 Dec): 26% of real mutants survived on three
fast Python suites, so a survivor is common and the gate is kept to guard files.
"""
import argparse
import ast
import copy
import os
import random
import re
import signal
import subprocess
import sys

CMP_SWAP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE,
            ast.LtE: ast.Gt, ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot, ast.IsNot: ast.Is}
TRIAGE = re.compile(r"^\s*-?\s*([\w./-]+\.py):(\d+):\s*(equivalent|test):\s*(\S.*)$")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def changed_lines(base):
    """{path: set(line numbers)} for added or changed lines of non-test .py files, base..HEAD."""
    out, path = {}, None
    for line in git("diff", "-U0", "--no-color", base + "...HEAD", "--", "*.py").splitlines():
        if line.startswith("+++ "):
            p = line[4:]
            path = p[2:] if p.startswith("b/") else None
            if path and (path.startswith("tests/") or os.path.basename(path).startswith("test_")):
                path = None
        elif path and line.startswith("@@"):
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            start, n = int(m.group(1)), int(m.group(2) or 1)
            out.setdefault(path, set()).update(range(start, start + n))
    return {p: ls for p, ls in out.items() if ls and os.path.isfile(p)}


def sites(tree):
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            out += [("cmp", node, i) for i, op in enumerate(node.ops) if type(op) in CMP_SWAP]
        elif isinstance(node, ast.BoolOp):
            out.append(("boolop", node, None))
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            out.append(("not", node, None))
        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            out.append(("bool", node, None))
        elif isinstance(node, ast.Constant) and type(node.value) is int:
            out.append(("int", node, None))
        elif isinstance(node, ast.Return) and node.value is not None and not (
                isinstance(node.value, ast.Constant) and node.value.value is None):
            out.append(("ret", node, None))
        elif isinstance(node, ast.If):
            out.append(("if", node, None))
    return out


class Replace(ast.NodeTransformer):
    def __init__(self, target, repl):
        self.target, self.repl = target, repl

    def visit(self, node):
        if node is self.target:
            return self.repl
        return self.generic_visit(node)


def mutant(tree, idx):
    """The source of the tree with site idx mutated, or None when it does not compile."""
    tree = copy.deepcopy(tree)
    kind, node, i = sites(tree)[idx]
    if kind == "cmp":
        node.ops[i] = CMP_SWAP[type(node.ops[i])]()
    elif kind == "boolop":
        node.op = ast.Or() if isinstance(node.op, ast.And) else ast.And()
    elif kind == "not":
        tree = Replace(node, node.operand).visit(tree)
    elif kind == "bool":
        node.value = not node.value
    elif kind == "int":
        node.value += 1
    elif kind == "ret":
        node.value = ast.Constant(None)
    elif kind == "if":
        node.test = ast.UnaryOp(ast.Not(), node.test)
    ast.fix_missing_locations(tree)
    try:
        src = ast.unparse(tree)
        compile(src, "<mutant>", "exec")
        return src
    except (SyntaxError, ValueError, RecursionError):
        return None


def is_guard(path):
    return path.startswith("hooks/") or "guard" in os.path.basename(path)


def run_tests(cmd, timeout):
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout).returncode
    except subprocess.TimeoutExpired:
        return "timeout"


def _terminated(signum, frame):
    raise SystemExit(128 + signum)  # so the finally below restores the file when CI cancels or times out the run


def main(argv):
    signal.signal(signal.SIGTERM, _terminated)
    ap = argparse.ArgumentParser(prog="mutate.py")
    ap.add_argument("--base", required=True)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--per-file", type=int, default=10)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--triage", help="file of '<path>:<line>: equivalent|test: ...' lines")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
    if not cmd:
        print("mutate: give the test command after --", file=sys.stderr)
        return 2
    triaged = set()
    if a.triage and os.path.isfile(a.triage):  # no triage file: nothing is triaged
        with open(a.triage, encoding="utf-8") as fh:
            triaged = {(m.group(1), int(m.group(2))) for m in map(TRIAGE.match, fh) if m}
    try:
        files = changed_lines(a.base)
    except subprocess.CalledProcessError as e:
        print("mutate: git diff failed: %s" % (e.stderr or "").strip()[:200], file=sys.stderr)
        return 2
    def tests_for(path):
        if cmd != ["auto"]:
            return cmd
        name = os.path.basename(path)
        mods = []
        for t in sorted(os.listdir("tests")) if os.path.isdir("tests") else []:
            if t.startswith("test_") and t.endswith(".py"):
                with open(os.path.join("tests", t), encoding="utf-8", errors="replace") as fh:
                    if name in fh.read():
                        mods.append("tests." + t[:-3])
        stem = "test_" + os.path.splitext(name)[0].replace("-", "_")
        if os.path.isfile(os.path.join("tests", stem + ".py")) and "tests." + stem not in mods:
            mods.append("tests." + stem)
        if mods:  # the test modules that name this file, so a mutant runs seconds of tests, not the suite
            return [sys.executable, "-m", "unittest", *mods]
        return [sys.executable, "-m", "unittest", "discover", "-s", "tests"]
    for path in sorted(files):
        if run_tests(tests_for(path), a.timeout) != 0:
            print("mutate: the tests for %s fail without any mutant, so no mutant can be judged" % path,
                  file=sys.stderr)
            return 2
    rows, bad = [], []
    for path in sorted(files):
        with open(path, encoding="utf-8") as fh:
            pristine = fh.read()
        try:
            tree = ast.parse(pristine)
        except SyntaxError:
            rows.append("- %s: not parsable, skipped" % path)
            continue
        cands = [i for i, (_, node, _) in enumerate(sites(tree)) if getattr(node, "lineno", None) in files[path]]
        picks = sorted(random.Random("%s:%s" % (a.seed, path)).sample(cands, min(a.per_file, len(cands))))
        try:
            for idx in picks:
                kind, node, _ = sites(tree)[idx]
                src = mutant(tree, idx)
                if src is None:
                    continue
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(src)
                rc = run_tests(tests_for(path), a.timeout)
                result = "killed" if rc != 0 else "survived"
                line = node.lineno
                note = ""
                if result == "survived":
                    if (path, line) in triaged:
                        note = " (triaged)"
                    elif is_guard(path):
                        note = " (guard file: needs a test or an equivalent: line)"
                        bad.append((path, line))
                rows.append("- `%s:%d` %s: %s%s" % (path, line, kind, result, note))
        finally:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(pristine)
    killed = sum(r.endswith(": killed") for r in rows)
    survived = sum(": survived" in r for r in rows)
    print("**Mutants** (seed %d, up to %d per changed file, base %s)" % (a.seed, a.per_file, a.base[:12]))
    print("\n".join(rows) if rows else "- no mutation site on the changed lines")
    print("- %d killed, %d survived, %d untriaged in guard files" % (killed, survived, len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
