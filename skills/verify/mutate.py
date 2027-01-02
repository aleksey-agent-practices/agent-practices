#!/usr/bin/env python3
"""A mutation sample on a pull request's changed lines (retro #2, 31 Dec). Python stdlib only.

    python3 -I skills/verify/mutate.py --base <sha> --guard-only --budget 600 -- auto

Git supplies NUL-delimited paths and per-file changed lines. Sample up to ten sites
per file by default using the head SHA, base SHA and path. Run a fresh baseline,
a neutral edit for guards and each mutant in separate copies of one snapshot.
Only a previously passing test failing or raising an error kills a mutant. An
inconclusive result or survivor on a guard fails the gate. There is no waiver.

Auto selects unittest modules naming the file or matching its stem, otherwise
discovery. Explicit python -m unittest commands use the same result recorder.
Other commands must write JSON pairs [test id, pass|skip|fail|error] in a list
to MUTATION_RESULTS. Process status alone is never evidence of a kill.
These copies isolate ordinary file writes, not hostile processes on the same host.
Exit 0: no guard failures. Exit 1: a guard failure. Exit 2: usage or revision error.
"""
import argparse
import ast
import copy
import fnmatch
import json
import os
import random
import re
import runpy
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
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GUARDED = runpy.run_path(os.path.join(ROOT, "scripts", "ledger-lint.py"))["GUARDED"]


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


HUNK = re.compile(rb"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def changed_lines(base):
    """Classify both sides of renames. Values are changed lines or a reason we cannot sample."""
    out = {}
    rev = base + "...HEAD"
    names = git("diff", "--no-renames", "--name-only", "-z", "--no-color", rev)
    for raw in sorted(filter(None, names.split(b"\0"))):
        path = os.fsdecode(raw)
        guard = is_guard(path)
        reason = None
        if not path.isprintable():
            reason = "unsafe name"
        elif os.path.islink(path) or os.path.realpath(path) != os.path.abspath(path):
            reason = "symlink"
        elif not os.path.isfile(path):
            reason = "missing or not a regular file"
        elif not path.endswith(".py"):
            reason = "non-Python"
        elif git("diff", "--numstat", "-z", "--no-textconv", rev, "--", ":(literal)" + path).startswith(b"-\t-\t"):
            reason = "binary"
        elif path.startswith("tests/") or os.path.basename(path).startswith("test_"):
            reason = "test-named"
        if reason:
            if guard:
                out[path] = reason
            continue
        lines = set()
        diff = git("diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", rev, "--", ":(literal)" + path)
        for line in diff.split(b"\n"):
            m = HUNK.match(line)
            if m:
                start, n = int(m[1]), int(m[2] or b"1")
                lines.update(range(start, start + n))
        if lines or guard:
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
    return any(fnmatch.fnmatch(path, pattern) for pattern in GUARDED)


# The parent owns the output path. A fixture failure is not an observation
# about a test body, even if unittest reports it as an error. A test module
# that cannot be imported is recorded as "load-error" under the loader's id:
# the parent counts it as a kill only when that module loaded and passed on
# the baseline (the mutant broke the import).
UNITTEST = r"""
import json, os, sys, unittest
output = os.environ.pop("MUTATION_RESULTS")
sys.path.insert(0, os.getcwd())

class Result(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.records = []
        self.invalid = False

    def startTest(self, test):
        super().startTest(test)
        if isinstance(test, unittest.loader._FailedTest):
            self.records.append([test.id(), "load-error"])
            return
        self.records.append([test.id(), None])

    def addSuccess(self, test):
        self.mark(test, "pass")
        super().addSuccess(test)

    def mark(self, test, status):
        if not self.records or self.records[-1][0] != test.id():
            self.invalid = True
        elif self.records[-1][1] in (None, "pass", "skip"):
            self.records[-1][1] = status

    def addError(self, test, err):
        self.mark(test, "error")
        super().addError(test, err)

    def addFailure(self, test, err):
        self.mark(test, "fail")
        super().addFailure(test, err)

    def addSubTest(self, test, subtest, err):
        if err:
            self.mark(test, "fail" if issubclass(err[0], test.failureException) else "error")
        super().addSubTest(test, subtest, err)

    def addSkip(self, test, reason):
        self.mark(getattr(test, "test_case", test), "skip")
        super().addSkip(test, reason)

    def addExpectedFailure(self, test, err):
        self.mark(test, "skip")
        super().addExpectedFailure(test, err)

class Runner(unittest.TextTestRunner):
    resultclass = Result

result = unittest.main(module=None, testRunner=Runner, exit=False).result
if result.invalid or result.unexpectedSuccesses or len(result.records) != result.testsRun:
    sys.exit(2)
with open(output, "w", encoding="utf-8") as f:
    json.dump(result.records, f)
"""


class NotJudged(Exception):
    pass


LOAD_ERROR_PREFIX = "unittest.loader._FailedTest."


def read_results(path):
    try:
        with open(path, encoding="utf-8") as f:
            records = json.load(f)
    except (OSError, ValueError, RecursionError) as exc:
        raise NotJudged("missing or malformed test results") from exc
    if not isinstance(records, list) or not records:
        raise NotJudged("empty or invalid suite")
    results = {}
    for pair in records:
        if not isinstance(pair, list) or len(pair) != 2:
            raise NotJudged("invalid test record")
        name, status = pair
        if not isinstance(name, str) or not name or name in results or status not in ("pass", "fail", "error", "skip", "load-error"):
            raise NotJudged("invalid or duplicate test result")
        results[name] = status
    return results


def run_tests(cmd, snapshot, path, source, timeout, deadline):
    """Run in a disposable copy. The recorded test outcomes are the only kill evidence."""
    if time.monotonic() >= deadline:
        raise NotJudged("budget exhausted")
    with tempfile.TemporaryDirectory() as d:
        work = shutil.copytree(snapshot, os.path.join(d, "checkout"), symlinks=True)
        if source is not None:
            with open(os.path.join(work, path), "wb") as fh:
                fh.write(source)
        with tempfile.NamedTemporaryFile(dir=d, delete=False) as out:
            result = out.name
        # Nothing a run writes outside its copy may reach the next run: HOME, the temporary directory and
        # the cache and config locations are fresh, empty directories inside this run's own directory.
        scratch = {}
        for name in ("home", "tmp", "cache", "config", "data", "state"):
            scratch[name] = os.path.join(d, name)
            os.mkdir(scratch[name])
        env = dict(os.environ, MUTATION_RESULTS=result, PYTHONDONTWRITEBYTECODE="1",
                   HOME=scratch["home"], TMPDIR=scratch["tmp"], TMP=scratch["tmp"], TEMP=scratch["tmp"],
                   XDG_CACHE_HOME=scratch["cache"], XDG_CONFIG_HOME=scratch["config"],
                   XDG_DATA_HOME=scratch["data"], XDG_STATE_HOME=scratch["state"])
        for name in ("PYTHONPYCACHEPREFIX", "PYTHONSTARTUP", "PYTHONUSERBASE", "PIP_CACHE_DIR"):
            env.pop(name, None)
        remaining = min(timeout, deadline - time.monotonic())
        if remaining <= 0:
            raise NotJudged("budget exhausted")
        with subprocess.Popen(cmd, cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              env=env, start_new_session=True) as proc:
            try:
                rc = proc.wait(timeout=remaining)
            except BaseException as exc:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if isinstance(exc, subprocess.TimeoutExpired):
                    raise NotJudged("budget exhausted" if remaining < timeout else "timeout") from exc
                raise
        if rc < 0:
            raise NotJudged("signal %d" % -rc)
        try:
            return read_results(result)
        except NotJudged as exc:
            raise NotJudged("%s (exit %d)" % (exc, rc)) from exc


def killed_by(baseline, observed):
    # A fail-fast run may stop at the first changed outcome. A survivor must
    # reproduce the entire baseline, including skips.
    loads = {t for t, status in observed.items() if status == "load-error"}
    if observed.keys() - baseline.keys() - loads:
        raise NotJudged("unknown test id")
    for name in sorted(loads):
        # The mutant broke the import of a test module that loaded and passed on the baseline.
        module = name[len(LOAD_ERROR_PREFIX):] if name.startswith(LOAD_ERROR_PREFIX) else ""
        if not module or name in baseline:
            raise NotJudged("load error without a baseline module")
        # unittest names a failed dotted import by its last part ("tests.test_g" fails as "test_g").
        def in_module(test):
            mod = test.split(".")[:-2]
            return bool(mod) and (".".join(mod) == module or mod[-1] == module)
        if not any(in_module(t) and status == "pass" for t, status in baseline.items()):
            raise NotJudged("load error in a module with no passing baseline test")
        return name
    for test, status in observed.items():
        if baseline[test] == "pass" and status in ("fail", "error"):
            return test
    if observed != baseline:
        raise NotJudged("incomplete or changed test set")
    return None


def _terminated(signum, frame):
    raise SystemExit(128 + signum)


def main(argv):
    signal.signal(signal.SIGTERM, _terminated)
    started = time.monotonic()
    ap = argparse.ArgumentParser(prog="mutate.py")
    ap.add_argument("--base", required=True)
    ap.add_argument("--seed", help="default: head SHA and base SHA")
    ap.add_argument("--per-file", type=int, default=10)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--summary", help="also append the output to this file (CI's $GITHUB_STEP_SUMMARY)")
    ap.add_argument("--guard-only", action="store_true", help="mutate guard files only (the CI gate)")
    ap.add_argument("--budget", type=int, help="seconds for the whole run; guard files go first")
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args(argv)
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
    if a.timeout <= 0 or a.per_file <= 0:
        ap.error("timeout and per-file must be positive")
    if not cmd:
        print("mutate: give the test command after --", file=sys.stderr)
        return 2
    try:
        files = changed_lines(a.base)
        seed = a.seed or ":".join(git("rev-parse", "HEAD", a.base).decode().splitlines())
    except subprocess.CalledProcessError as e:
        print("mutate: git diff failed: %s" % (e.stderr or b"").strip()[:200], file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as folder:
        if os.path.commonpath([os.getcwd(), os.path.realpath(folder)]) == os.getcwd():
            print("mutate: temporary storage must be outside the checkout", file=sys.stderr)
            return 2
        snapshot = shutil.copytree(".", os.path.join(folder, "snapshot"), symlinks=True,
                                   ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
        return sample(a, files, cmd, seed, started, snapshot)


def sample(a, files, cmd, seed, started, snapshot):
    rows = []
    if a.guard_only:
        for path in sorted(p for p in files if not is_guard(p)):
            rows.append("- %s: not a guard file, skipped (--guard-only)" % path)
            del files[path]
    order = sorted(files, key=lambda p: (not is_guard(p), p))  # guard files first, so a budget reaches them
    test_files = sorted(os.listdir("tests")) if os.path.isdir("tests") else []
    test_texts = {}
    for t in test_files:
        if t.startswith("test_") and t.endswith(".py") and not os.path.islink(os.path.join("tests", t)):
            with open(os.path.join("tests", t), encoding="utf-8", errors="replace") as fh:
                test_texts[t] = fh.read()

    def tests_for(path):
        if cmd[1:3] == ["-m", "unittest"]:
            return [sys.executable, "-IB", "-c", UNITTEST, *cmd[3:]]
        if cmd != ["auto"]:
            return cmd
        name = os.path.basename(path)
        mods = ["tests." + t[:-3] for t, text in sorted(test_texts.items()) if name in text]
        stem = "test_" + os.path.splitext(name)[0].replace("-", "_")
        if stem + ".py" in test_texts and "tests." + stem not in mods:
            mods.append("tests." + stem)
        if mods:  # the test modules that name this file, so a mutant runs seconds of tests, not the suite
            return [sys.executable, "-IB", "-c", UNITTEST, "-f", *mods]
        return [sys.executable, "-IB", "-c", UNITTEST, "discover", "-s", "tests"]

    failures = killed = survived = not_judged = not_sampled = 0
    deadline = started + a.budget if a.budget is not None else float("inf")
    for path in order:
        guard = is_guard(path)
        if isinstance(files[path], str):
            rows.append("- %s: %s guard file, fails closed" % (repr(os.fsencode(path)), files[path]))
            failures += 1
            continue
        with open(os.path.join(snapshot, path), "rb") as fh:
            pristine = fh.read()
        try:
            src = pristine.decode("utf-8")
            tree = ast.parse(src)
            compile(tree, path, "exec")
        except (SyntaxError, ValueError, UnicodeDecodeError, RecursionError):
            if guard:
                rows.append("- %s: not parsable, so no mutant (guard file: fails closed)" % path)
                failures += 1
            else:
                rows.append("- %s: not parsable, skipped" % path)
            continue
        all_sites, where = sites(tree), Source(src)
        cands = [i for i, (kind, node, _) in enumerate(all_sites) if span_lines(kind, node) & files[path]]
        picks = sorted(random.Random("%s:%s" % (seed, path)).sample(cands, min(a.per_file, len(cands))))
        if not picks:
            rows.append("- %s: no mutation site%s" % (path, " (guard file: fails closed)" if guard else ""))
            failures += int(guard)
            continue
        rows.append("- %s: sampled %d of %d candidate sites" % (path, len(picks), len(cands)))
        command = tests_for(path)

        def run(source):
            return run_tests(command, snapshot, path, source, a.timeout, deadline)

        stage = "baseline"
        try:
            baseline = run(None)
            if "pass" not in baseline.values() or any(v in ("fail", "error", "load-error") for v in baseline.values()):
                raise NotJudged("tests fail without any mutant or none passed")
            if guard:
                stage = "canary"
                if run(pristine + b"\npass\n") != baseline:
                    raise NotJudged("neutral edit changed test outcomes")
                rows.append("- %s: canary survived" % path)
        except (NotJudged, OSError) as exc:
            rows.append("- %s: not judged (%s %s)" % (path, stage, exc))
            if guard:
                failures += 1
                not_judged += len(picks)
            else:
                not_sampled += len(picks)
            continue
        for idx in picks:
            kind, node, i = all_sites[idx]
            col = where.column(node.comparators[i] if kind == "cmp" else node)
            at = "`%s:%d:%d` %s" % (path, node.lineno, col, kind)
            text = mutant(src, tree, idx)
            try:
                if text is None:
                    raise NotJudged("skipped (the mutant does not parse back or compile)")
                test = killed_by(baseline, run(text.encode("utf-8")))
            except (NotJudged, OSError) as exc:
                rows.append("- %s: not judged (%s)" % (at, exc))
                not_judged += 1
                failures += int(guard)
                continue
            if test:
                killed += 1
                rows.append("- %s: killed" % at)
            else:
                survived += 1
                failures += int(guard)
                rows.append("- %s: survived%s" % (at, " (guard file)" if guard else ""))
    out = ["**Mutants** (seed %s, up to %d per changed file, base %s)" % (seed, a.per_file, a.base[:12]),
           "\n".join(rows) if rows else "- no mutation site on the changed lines",
           "- %d killed, %d survived, %d guard failures" % (killed, survived, failures),
           "- %d not judged, %d not sampled" % (not_judged, not_sampled)]
    text = "\n".join(out) + "\n"
    sys.stdout.write(text)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
