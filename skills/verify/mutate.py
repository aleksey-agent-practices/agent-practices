#!/usr/bin/env python3
"""A mutation sample on a pull request's changed lines (retro #2, 31 Dec). Python stdlib only.

    python3 -I skills/verify/mutate.py --base <sha> [--seed <pr>] [--per-file 10] [--triage FILE] [--summary FILE] -- <test command>
    python3 -I skills/verify/mutate.py --base <sha> -- auto    # the test modules that name the file, else all

For every changed .py file that is not a test (paths from `git diff --name-only -z`, lines from each file's own
hunk headers), it picks up to --per-file one-site mutants on the changed lines
(seeded, so a rerun picks the same ones); a site counts when any line it spans changed. It writes each mutant into the file, runs the test command, and
restores the file byte for byte. A mutant is killed when the command exits non-zero (a timeout counts as killed)
and survives when it exits 0. Operators (the kind printed per mutant): cmp (comparison swap), boolop (and <->
or), not (`not x` -> `x`), bool (True <-> False), int (int + 1), ret (`return X` -> `return None`), if (the
condition negated). A mutant changes only its own node's text: the rest of the file (shebang, encoding line,
comments, line endings) stays as it is. Each mutant is parsed back and must give exactly the mutated syntax
tree, or it is skipped and listed. The tests run with no bytecode cache for the mutated file (it is removed
before every run, and PYTHONDONTWRITEBYTECODE=1 is set), so a run never imports an earlier mutant's .pyc.

Gate: a survivor in a guard file (under the top-level hooks/, or a file name containing "guard") fails the run
unless the triage file lists it, one line per survivor, copied from the output line:
    <path>:<line>:<col>: <kind>: <hash>: equivalent: <why, in at least three words>
    <path>:<line>:<col>: <kind>: <hash>: test: tests/<x>.py::<Class>.<test_method>
An entry is keyed by path, kind and hash; the hash is of the mutated expression's own source text, so any edit
to that expression voids the entry. line:col is only a hint for the reader. A `test:` entry must name an
existing test method, which is run twice: it must pass on the pristine code and fail on the mutant, or it clears
nothing. A malformed or unknown triage line stops the run (exit 2); blank lines and
lines starting with # are ignored. The triage file comes from the pull request, so its lines are part of the
reviewed diff. A guard file that cannot be parsed fails closed. A survivor anywhere else is reported only.
--guard-only mutates guard files only (the CI gate; the full sample is for the Evidence block). --budget SECONDS
bounds the whole run: guard files go first, and once the budget is used up every guard mutant not yet run is
listed as "not judged" and fails the run (never a pass for a guard mutant that did not run); a mutant of another
file is listed as "not sampled" and does not change the exit code. A run cut short by the budget is not a kill.
The output is a Mutants block to paste under Evidence; --summary FILE also appends it there (CI's job summary).
Exit 0: no untriaged guard survivor. Exit 1: at least one. Exit 2: bad usage, a bad triage file, or the tests
fail unmutated.
Based on the research sampler minimut.py (31 Dec): 26% of real mutants survived on three
fast Python suites, so a survivor is common and the gate is kept to guard files.
"""
import argparse
import ast
import copy
import glob
import hashlib
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

CMP_SWAP = {ast.Eq: ast.NotEq, ast.NotEq: ast.Eq, ast.Lt: ast.GtE, ast.GtE: ast.Lt, ast.Gt: ast.LtE,
            ast.LtE: ast.Gt, ast.In: ast.NotIn, ast.NotIn: ast.In, ast.Is: ast.IsNot, ast.IsNot: ast.Is}
CMP_TEXT = {ast.Eq: "==", ast.NotEq: "!=", ast.Lt: "<", ast.GtE: ">=", ast.Gt: ">", ast.LtE: "<=", ast.In: "in",
            ast.NotIn: "not in", ast.Is: "is", ast.IsNot: "is not"}
KINDS = ("cmp", "boolop", "not", "bool", "int", "ret", "if")
TRIAGE = re.compile(r"^(?:-\s+)?(?P<path>[^\s:][^:]*\.py):(?P<line>[1-9]\d*):(?P<col>[1-9]\d*):\s*(?P<kind>%s):\s*"
                    r"(?P<hash>[0-9a-f]{12}):\s*(?P<how>equivalent|test):\s*(?P<what>.*?)\s*$" % "|".join(KINDS))
TEST_REF = re.compile(r"^(?P<file>tests/(?:[A-Za-z_]\w*/)*test_\w+\.py)::(?P<cls>[A-Za-z_]\w*)\.(?P<meth>test\w*)$")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


HUNK = re.compile(r"^@@+ (?:-\d+(?:,\d+)? )+\+(\d+)(?:,(\d+))? @@")


def changed_lines(base):
    """{path: set(line numbers)} for added or changed lines of non-test .py files, base...HEAD. The paths come
    from git's -z name list (exact bytes, no quoting), the lines from each file's own diff hunk headers, never
    from the display paths of a combined diff."""
    out = {}
    names = git("diff", "--name-only", "-z", "--no-color", base + "...HEAD").split("\0")
    for path in sorted(n for n in names if n.endswith(".py")):
        if path.startswith("tests/") or os.path.basename(path).startswith("test_") or not os.path.isfile(path):
            continue
        lines = set()
        diff = git("diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", base + "...HEAD", "--",
                   ":(literal)" + path)
        for line in diff.splitlines():
            m = HUNK.match(line)
            if m:
                start, n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                lines.update(range(start, start + n))
        if lines:
            out[path] = lines
    return out


def span_lines(kind, node):
    """The lines a site spans: the condition for an if, the node itself otherwise."""
    n = node.test if kind == "if" else node
    return set(range(n.lineno, (n.end_lineno or n.lineno) + 1))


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


class Source:
    """Character offsets for the AST's (line, UTF-8 byte column) positions; line breaks as the tokenizer sees them."""

    def __init__(self, src):
        self.src = src
        self.starts = [0] + [m.end() for m in re.finditer(r"\r\n|\r|\n", src)]

    def offset(self, lineno, col):
        s = self.starts[lineno - 1]
        e = self.starts[lineno] if lineno < len(self.starts) else len(self.src)
        return s + len(self.src[s:e].encode("utf-8")[:col].decode("utf-8", errors="strict"))

    def span(self, node):
        return self.offset(node.lineno, node.col_offset), self.offset(node.end_lineno, node.end_col_offset)

    def seg(self, node):
        a, b = self.span(node)
        return self.src[a:b]

    def column(self, node):
        """1-based character column of node's start."""
        return self.offset(node.lineno, node.col_offset) - self.starts[node.lineno - 1] + 1


def expected_tree(tree, idx):
    """A copy of the tree with site idx mutated: what the mutant's text must parse to."""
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
    return tree


def target(kind, node):
    """The node whose text a mutant replaces."""
    return node.value if kind == "ret" else node.test if kind == "if" else node


def digest(src, tree, idx):
    """12 hex digits of sha256 over the kind, the operator index and the mutated expression's source text."""
    kind, node, i = sites(tree)[idx]
    text = Source(src).seg(target(kind, node))
    return hashlib.sha256(("%s\0%s\0%s" % (kind, i or 0, text)).encode("utf-8")).hexdigest()[:12]


def mutant(src, tree, idx):
    """The source with site idx mutated, splicing only that node's text, or None when it does not give the mutated
    tree or does not compile."""
    kind, node, i = sites(tree)[idx]
    s = Source(src)
    try:
        if kind == "cmp":
            ops = [CMP_SWAP[type(op)] if j == i else type(op) for j, op in enumerate(node.ops)]
            text = "((%s)" % s.seg(node.left) + "".join(" %s (%s)" % (CMP_TEXT[o], s.seg(c))
                                                       for o, c in zip(ops, node.comparators)) + ")"
            target = node
        elif kind == "boolop":
            text = "(" + (" or " if isinstance(node.op, ast.And) else " and ").join(
                "(%s)" % s.seg(v) for v in node.values) + ")"
            target = node
        elif kind == "not":
            text, target = "(%s)" % s.seg(node.operand), node
        elif kind in ("bool", "int"):
            text, target = repr(not node.value if kind == "bool" else node.value + 1), node
        elif kind == "ret":
            text, target = "None", node.value
        else:  # if
            text, target = "(not (%s))" % s.seg(node.test), node.test
        a, b = s.span(target)
        out = src[:a] + text + src[b:]
        if ast.dump(ast.parse(out)) != ast.dump(expected_tree(tree, idx)):
            return None
        compile(out, "<mutant>", "exec")
        return out
    except (SyntaxError, ValueError, RecursionError, UnicodeDecodeError, IndexError):
        return None


def is_guard(path):
    return path.startswith("hooks/") or "guard" in os.path.basename(path)


def clear_bytecode(path):
    """Remove the cached bytecode of path, so the next import compiles the file as it is now."""
    d, name = os.path.split(path)
    stem = os.path.splitext(name)[0]
    for pyc in glob.glob(os.path.join(d or ".", "__pycache__", glob.escape(stem) + ".*.pyc")):
        try:
            os.remove(pyc)
        except FileNotFoundError:
            pass


def write_file(path, data):
    """Replace the file's bytes in one step (a reader never sees half a file), keeping its mode."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix="." + os.path.basename(path) + ".",
                               suffix=".mutate-tmp")
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    shutil.copymode(path, tmp)
    os.replace(tmp, path)
    clear_bytecode(path)


def run_tests(cmd, timeout, files):
    for f in files:
        clear_bytecode(f)
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout,
                              env=env).returncode
    except subprocess.TimeoutExpired:
        return "timeout"


def read_triage(path):
    """({(path, kind, hash): (how, what)}, [errors])."""
    out, errors = {}, []
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            m = TRIAGE.match(line)
            if not m:
                errors.append("triage line %d: not `<path>:<line>:<col>: <kind>: <hash>: equivalent: <why>` or "
                              "`<path>:<line>:<col>: <kind>: <hash>: test: tests/<x>.py::<Class>.<test>` (kinds: %s)"
                              % (n, ", ".join(KINDS)))
                continue
            key = (m["path"], m["kind"], m["hash"])
            if m["how"] == "equivalent":
                if len(m["what"].split()) < 3:
                    errors.append("triage line %d: equivalent: needs a reason of at least three words" % n)
                    continue
            else:
                t = TEST_REF.match(m["what"])
                if not t:
                    errors.append("triage line %d: test: must name tests/<x>.py::<Class>.<test_method>" % n)
                    continue
                if not test_exists(t["file"], t["cls"], t["meth"]):
                    errors.append("triage line %d: test: %s does not exist" % (n, m["what"]))
                    continue
            if key in out:
                errors.append("triage line %d: a second entry for %s %s %s" % ((n,) + key))
                continue
            out[key] = (m["how"], m["what"])
    return out, errors


def test_exists(path, cls, meth):
    try:
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
    except (OSError, SyntaxError, ValueError, UnicodeDecodeError):
        return False
    return any(isinstance(c, ast.ClassDef) and c.name == cls and any(
        isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name == meth for f in c.body) for c in tree.body)


def _terminated(signum, frame):
    raise SystemExit(128 + signum)  # so the finally below restores the file when CI cancels or times out the run


def main(argv):
    signal.signal(signal.SIGTERM, _terminated)
    started = time.monotonic()
    ap = argparse.ArgumentParser(prog="mutate.py")
    ap.add_argument("--base", required=True)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--per-file", type=int, default=10)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--triage", help="file of '<path>:<line>:<col>: <kind>: equivalent|test: ...' lines")
    ap.add_argument("--summary", help="also append the output to this file (CI's $GITHUB_STEP_SUMMARY)")
    ap.add_argument("--guard-only", action="store_true", help="mutate guard files only (the CI gate)")
    ap.add_argument("--budget", type=int, help="seconds for the whole run; guard files go first")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
    if not cmd:
        print("mutate: give the test command after --", file=sys.stderr)
        return 2
    triaged = {}
    if a.triage and os.path.isfile(a.triage):
        triaged, errors = read_triage(a.triage)
        if errors:
            for e in errors:
                print("mutate: " + e, file=sys.stderr)
            return 2
    elif a.triage:
        print("mutate: no triage file %s, so nothing is triaged" % a.triage, file=sys.stderr)
    try:
        files = changed_lines(a.base)
    except subprocess.CalledProcessError as e:
        print("mutate: git diff failed: %s" % (e.stderr or "").strip()[:200], file=sys.stderr)
        return 2
    rows = []
    if a.guard_only:
        for path in sorted(p for p in files if not is_guard(p)):
            rows.append("- %s: not a guard file, skipped (--guard-only)" % path)
            del files[path]
    order = sorted(files, key=lambda p: (not is_guard(p), p))  # guard files first, so a budget reaches them
    test_files = sorted(os.listdir("tests")) if os.path.isdir("tests") else []
    test_texts = {}
    for t in test_files:
        if t.startswith("test_") and t.endswith(".py"):
            with open(os.path.join("tests", t), encoding="utf-8", errors="replace") as fh:
                test_texts[t] = fh.read()

    def tests_for(path):
        if cmd != ["auto"]:
            return cmd
        name = os.path.basename(path)
        mods = ["tests." + t[:-3] for t, text in sorted(test_texts.items()) if name in text]
        stem = "test_" + os.path.splitext(name)[0].replace("-", "_")
        if stem + ".py" in test_texts and "tests." + stem not in mods:
            mods.append("tests." + stem)
        if mods:  # the test modules that name this file, so a mutant runs seconds of tests, not the suite
            return [sys.executable, "-B", "-m", "unittest", *mods]
        return [sys.executable, "-B", "-m", "unittest", "discover", "-s", "tests"]

    green = set()  # each distinct test command runs once unmutated
    for path in sorted(files):
        if tuple(tests_for(path)) in green:
            continue
        green.add(tuple(tests_for(path)))
        if run_tests(tests_for(path), a.timeout, files) != 0:
            print("mutate: the tests for %s fail without any mutant, so no mutant can be judged" % path,
                  file=sys.stderr)
            return 2
    pristine_ok = {}  # each test: triage entry must pass on the pristine code, or it proves nothing
    for how, what in sorted(set(triaged.values())):
        if how == "test":
            t = TEST_REF.match(what)
            pristine_ok[what] = run_tests([sys.executable, "-B", "-m", "unittest", "%s.%s.%s" % (
                t["file"][:-3].replace("/", "."), t["cls"], t["meth"])], a.timeout, files) == 0
    bad, used = [], set()
    killed = survived = not_judged = not_sampled = 0

    def left():
        return None if a.budget is None else a.budget - (time.monotonic() - started)

    for path in order:
        with open(path, "rb") as fh:
            pristine = fh.read()
        try:
            src = pristine.decode("utf-8")
            tree = ast.parse(src)
        except (SyntaxError, ValueError, UnicodeDecodeError):
            if is_guard(path):
                rows.append("- %s: not parsable, so no mutant (guard file: fails closed)" % path)
                bad.append((path, 0))
            else:
                rows.append("- %s: not parsable, skipped" % path)
            continue
        all_sites, where = sites(tree), Source(src)
        cands = [i for i, (kind, node, _) in enumerate(all_sites) if span_lines(kind, node) & files[path]]
        picks = sorted(random.Random("%s:%s" % (a.seed, path)).sample(cands, min(a.per_file, len(cands))))
        try:
            for idx in picks:
                kind, node, i = all_sites[idx]
                line = node.lineno
                col = where.column(node.comparators[i] if kind == "cmp" else node)
                h = digest(src, tree, idx)
                at = "`%s:%d:%d` %s (%s)" % (path, line, col, kind, h)  # what a triage line copies
                remaining = left()
                if remaining is not None and remaining <= 0:
                    if is_guard(path):
                        not_judged += 1
                        bad.append((path, line))
                        rows.append("- %s: not judged (the budget of %ds is used up; guard file: fails closed)"
                                    % (at, a.budget))
                    else:
                        not_sampled += 1
                        rows.append("- %s: not sampled (the budget of %ds is used up)" % (at, a.budget))
                    continue
                text = mutant(src, tree, idx)
                if text is None:
                    rows.append("- %s: skipped (the mutant does not parse back or compile)" % at)
                    continue
                write_file(path, text.encode("utf-8"))
                capped = remaining is not None and remaining < a.timeout
                rc = run_tests(tests_for(path), max(1, int(remaining)) if capped else a.timeout, files)
                if rc == "timeout" and capped:  # cut by the budget, not by the mutant: never a kill
                    if is_guard(path):
                        not_judged += 1
                        bad.append((path, line))
                        rows.append("- %s: not judged (the budget of %ds is used up; guard file: fails closed)"
                                    % (at, a.budget))
                    else:
                        not_sampled += 1
                        rows.append("- %s: not sampled (the budget of %ds is used up)" % (at, a.budget))
                    continue
                if rc != 0:
                    killed += 1
                    rows.append("- %s: killed%s" % (at, " (timeout)" if rc == "timeout" else ""))
                    continue
                survived += 1
                key = (path, kind, h)
                how, what = triaged.get(key, (None, None))
                guard = is_guard(path)
                if how:
                    used.add(key)
                if how == "equivalent":
                    note = " (triaged: equivalent)"
                elif how == "test":
                    t = TEST_REF.match(what)
                    ref = [sys.executable, "-B", "-m", "unittest",
                           "%s.%s.%s" % (t["file"][:-3].replace("/", "."), t["cls"], t["meth"])]
                    if not pristine_ok[what]:
                        note = " (%s%s fails on the pristine code, so it proves nothing)" % (
                            "guard file: " if guard else "", what)
                        if guard:
                            bad.append((path, line))
                    elif run_tests(ref, a.timeout, files) != 0:
                        note = " (triaged: killed by %s)" % what
                    else:
                        note = " (%s%s does not kill it)" % ("guard file: " if guard else "", what)
                        if guard:
                            bad.append((path, line))
                elif guard:
                    note = " (guard file: needs a test or an equivalent: line)"
                    bad.append((path, line))
                else:
                    note = ""
                rows.append("- %s: survived%s" % (at, note))
        finally:
            write_file(path, pristine)
    for key in sorted(set(triaged) - used):
        rows.append("- triage entry %s %s %s matched no survivor" % key)
    out = ["**Mutants** (seed %d, up to %d per changed file, base %s)" % (a.seed, a.per_file, a.base[:12]),
           "\n".join(rows) if rows else "- no mutation site on the changed lines",
           "- %d killed, %d survived, %d untriaged in guard files" % (killed, survived, len(bad) - not_judged)]
    if not_judged or not_sampled:
        out.append("- budget: %d guard mutant(s) not judged, %d not sampled" % (not_judged, not_sampled))
    text = "\n".join(out) + "\n"
    sys.stdout.write(text)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
