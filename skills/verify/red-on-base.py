#!/usr/bin/env python3
"""Red on base (retro #2, 31 Dec): every test a pull request adds or changes must fail on the base code.

    python3 -I skills/verify/red-on-base.py --base <sha> [--timeout 120] [--summary FILE]

It takes the unittest methods that are new or changed in tests/**/test_*.py (base...HEAD, renames and copies
followed by git's own -M/-C detection, compared with the old path's methods), copies the base commit's tree into
a scratch folder, puts the pull request's tests/ folder on top, and runs each of those tests there alone, from
the scratch root, the way `python3 -m unittest discover -s tests` does (the root and the test's folder on
sys.path). A small runner records each test's own unittest outcome, so no exit code is guessed at.

Outcome on base, per test:
- an assertion failure raised in that test's own body (or one of its subtests): red (good). An assertion in
  setUp, tearDown or a cleanup cannot be judged: the body may never have run;
- an ImportError of code that is new in the pull request: red (good). New means a module that has a .py file in
  HEAD's tree and none in base's, or a name that HEAD's version of the repo module defines at the top level and
  base's version does not. Any other ImportError (a circular import, a name missing in HEAD too) cannot be
  judged;
- a pass: GREEN, which fails the check, unless the test's docstring starts with "pin:" (a refactor,
  characterisation or pin test; say why, and plant a mutant for it under Evidence instead);
- anything else (another error, an error in setUp or setUpClass, a skip, an expected failure, a timeout, a test
  that is not found, a test file that does not parse, a runner that dies): CANNOT JUDGE, which fails the check.
Only methods of TestCase classes at the top level of a module count: that is what unittest itself runs.

Exit 0: every new test is red on base or pinned. Exit 1: at least one is green on base or cannot be judged.
Exit 2: bad usage or git failed. --summary FILE also appends the output there (CI's job summary), so no pipe
can hide the exit code. Python stdlib only.
From the research on tautological tests (31 Dec): "delete the code, the test must go red".
"""
import argparse
import ast
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile

# Runs one test in a fresh interpreter and writes its outcome as JSON to argv[5]. Written to its own temp folder.
RUNNER = r'''
import importlib, json, os, sys, unittest
root, testdir, module, name, out = sys.argv[1:6]
sys.path[:0] = [testdir, root]
os.chdir(root)


def exc(err):
    e = err[1]
    d = {"type": type(e).__name__, "msg": str(e)[:200]}
    if isinstance(e, ImportError):
        d.update(import_error=True, missing=isinstance(e, ModuleNotFoundError), name=e.name,
                 name_from=getattr(e, "name_from", None), path=os.path.realpath(e.path) if e.path else None)
    return d


state = {"in_body": False, "body_failed": False}


class Result(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.outcomes = []

    def addError(self, test, err):
        self.outcomes.append(("error", exc(err)))

    def addFailure(self, test, err):
        self.outcomes.append(("fail", exc(err)))

    def addSubTest(self, test, sub, err):
        if err is not None:
            failed = issubclass(err[0], test.failureException)
            if failed and state["in_body"]:
                state["body_failed"] = True
            self.outcomes.append(("fail" if failed else "error", exc(err)))

    def addSkip(self, test, reason):
        self.outcomes.append(("skip", {"msg": str(reason)[:200]}))

    def addExpectedFailure(self, test, err):
        self.outcomes.append(("xfail", exc(err)))

    def addUnexpectedSuccess(self, test):
        self.outcomes.append(("xpass", {}))

    def addSuccess(self, test):
        self.outcomes.append(("pass", {}))


res = {}
try:
    mod = importlib.import_module(module)
except BaseException as e:
    res = {"outcomes": [["error", exc((type(e), e, None))]]}
else:
    cls_name, _, meth = name.partition(".")
    cls = getattr(mod, cls_name, None)
    if not (isinstance(cls, type) and issubclass(cls, unittest.TestCase) and callable(getattr(cls, meth, None))):
        res = {"outcomes": [["notfound", {}]]}
    else:
        r = Result()
        case = cls(meth)
        body = getattr(case, meth)

        def wrapped(*args, **kwargs):  # marks an assertion raised by the test body itself
            state["in_body"] = True
            try:
                return body(*args, **kwargs)
            except case.failureException:
                state["body_failed"] = True
                raise
            finally:
                state["in_body"] = False

        setattr(case, meth, wrapped)
        unittest.TestSuite([case]).run(r)
        res = {"outcomes": r.outcomes, "body_failed": state["body_failed"]}
with open(out, "w", encoding="utf-8") as fh:
    json.dump(res, fh)
'''


def git(*args, binary=False):
    return subprocess.run(["git", *args], capture_output=True, check=True, text=not binary).stdout


def methods(src):
    """{Class.test_name: (dump of the def, docstring)} for top-level classes, or None when src does not parse."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError):
        return None
    out = {}
    for c in tree.body:
        if isinstance(c, ast.ClassDef):
            for f in c.body:
                if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name.startswith("test"):
                    out["%s.%s" % (c.name, f.name)] = (ast.dump(f), ast.get_docstring(f) or "")
    return out


def changed_test_files(base):
    """[(head path, base path or None)] for test_*.py files under tests/ that are added, changed, renamed or copied
    in base...HEAD, from git's own -z name-status output (so renames and paths with spaces are exact)."""
    raw = git("diff", "--name-status", "-z", "-M", "-C", "--no-color", base + "...HEAD", "--", "tests/")
    parts, out, i = raw.split("\0"), [], 0
    while i < len(parts) and parts[i]:
        status = parts[i]
        if status[0] in "RC":
            old, new, i = parts[i + 1], parts[i + 2], i + 3
        else:
            old = new = parts[i + 1]
            i += 2
        if status[0] in "D" or not new.startswith("tests/"):
            continue
        if status[0] == "A":
            old = None
        name = os.path.basename(new)
        if name.startswith("test_") and name.endswith(".py"):
            out.append((new, old))
    return sorted(out)


def new_tests(base):
    """[(path, Class.test, docstring)] to run, and [(path, reason)] for files that cannot be judged."""
    out, bad = [], []
    for path, old_path in changed_test_files(base):
        try:
            with open(path, encoding="utf-8") as fh:
                head = methods(fh.read())
        except (OSError, UnicodeDecodeError) as e:
            bad.append((path, "the file cannot be read (%s)" % type(e).__name__))
            continue
        if head is None:
            bad.append((path, "the file does not parse"))
            continue
        old = {}
        if old_path:
            try:
                old = methods(git("show", "%s:%s" % (base, old_path))) or {}
            except subprocess.CalledProcessError:
                old = {}
        for name, (dump, doc) in sorted(head.items()):
            if old.get(name, (None,))[0] != dump:
                out.append((path, name, doc))
    return out, bad


def py_files(rev):
    return [p for p in git("ls-tree", "-r", "-z", "--name-only", rev).split("\0") if p.endswith(".py")]


def top_names(src):
    """Names a module defines at its top level, or None when it does not parse."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError):
        return None
    out = set()
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(n.name)
        elif isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                out.update(x.id for x in ast.walk(t) if isinstance(x, ast.Name))
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            out.update((a.asname or a.name).split(".")[0] for a in n.names)
    return out


def defines(rev, rel, name, files):
    """True when the module at rel, as of rev, defines name (or, for a package, has a submodule of that name)."""
    try:
        names = top_names(git("show", "%s:%s" % (rev, rel)))
    except subprocess.CalledProcessError:
        return False
    if names and name in names:
        return True
    if rel == "__init__.py" or rel.endswith("/__init__.py"):
        d = os.path.dirname(rel)
        subs = (os.path.join(d, name + ".py"), os.path.join(d, name, "__init__.py"))
        return any(x in files for x in subs)
    return False


def is_new_code(e, scratch, base, head_files, base_files):
    """True when an ImportError on base is about code the pull request adds (see the module docstring)."""
    if not e.get("import_error"):
        return False
    name = e.get("name") or ""
    if e.get("missing"):
        if not name:
            return False
        tails = (name.replace(".", "/") + ".py", name.replace(".", "/") + "/__init__.py")
        def has(files):
            return any(p == t or p.endswith("/" + t) for p in files for t in tails)
        return has(head_files) and not has(base_files)
    # "cannot import name X from Y": Y must be a file of this repo, and X new in HEAD's version of it.
    path, wanted = e.get("path") or "", e.get("name_from")
    real = os.path.realpath(scratch) + os.sep
    if not (wanted and path.startswith(real)):
        return False
    rel = path[len(real):].replace(os.sep, "/")
    return defines("HEAD", rel, wanted, set(head_files)) and not defines(base, rel, wanted, set(base_files))


def judge(res, scratch, base, head_files, base_files):
    """(red, green, reason) from one test's recorded outcomes."""
    outcomes = res["outcomes"]
    kinds = [k for k, _ in outcomes]
    if not outcomes:
        return "cannot", "the test did not run"
    errors = [e for k, e in outcomes if k == "error"]
    if errors and all(is_new_code(e, scratch, base, head_files, base_files) for e in errors) and len(errors) == len(kinds):
        return "red", "red on base (the code it imports is new: %s)" % errors[0].get("name")
    if errors:
        return "cannot", "CANNOT JUDGE: %s on base (%s)" % (errors[0]["type"], errors[0]["msg"][:80].replace("|", "/"))
    if "skip" in kinds:
        return "cannot", "CANNOT JUDGE: skipped on base"
    if "notfound" in kinds:
        return "cannot", "CANNOT JUDGE: the test is not found on base"
    if "xfail" in kinds or "xpass" in kinds:
        return "cannot", "CANNOT JUDGE: an expected-failure test"
    if "fail" in kinds and res.get("body_failed"):
        return "red", "red on base"
    if "fail" in kinds:
        return "cannot", "CANNOT JUDGE: an assertion outside the test body (setUp, tearDown or a cleanup)"
    if set(kinds) == {"pass"}:
        return "green", ""
    return "cannot", "CANNOT JUDGE: %s" % ",".join(kinds)


def main(argv):
    ap = argparse.ArgumentParser(prog="red-on-base.py")
    ap.add_argument("--base", required=True)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--summary", help="also append the output to this file (CI's $GITHUB_STEP_SUMMARY)")
    a = ap.parse_args(argv)
    try:
        tests, bad_files = new_tests(a.base)
        archive = git("archive", "--format=tar", a.base, binary=True)
        head_files, base_files = py_files("HEAD"), py_files(a.base)
    except subprocess.CalledProcessError as e:
        print("red-on-base: git failed: %s" % (e.stderr or b"")[:200], file=sys.stderr)
        return 2
    rows = ["| `%s` | CANNOT JUDGE: %s |" % (p, why) for p, why in bad_files]
    green, cannot = 0, len(bad_files)
    scratch = tempfile.mkdtemp(prefix="red-on-base-")
    tools = tempfile.mkdtemp(prefix="red-on-base-runner-")
    try:
        runner = os.path.join(tools, "runner.py")
        with open(runner, "w", encoding="utf-8") as fh:
            fh.write(RUNNER)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(scratch, filter="data")
        shutil.rmtree(os.path.join(scratch, "tests"), ignore_errors=True)
        shutil.copytree("tests", os.path.join(scratch, "tests"),
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        for n, (path, name, doc) in enumerate(tests):
            module = os.path.splitext(os.path.basename(path))[0]
            out = os.path.join(tools, "result-%d.json" % n)
            try:
                p = subprocess.run([sys.executable, "-B", runner, scratch, os.path.join(scratch, os.path.dirname(path)),
                                    module, name, out], cwd=scratch, env=env, capture_output=True, timeout=a.timeout)
                try:
                    with open(out, encoding="utf-8") as fh:
                        verdict, text = judge(json.load(fh), scratch, a.base, head_files, base_files)
                except (OSError, ValueError, KeyError):
                    verdict, text = "cannot", "CANNOT JUDGE: the runner died (exit %d)" % p.returncode
            except subprocess.TimeoutExpired:
                verdict, text = "cannot", "CANNOT JUDGE: timeout after %ds" % a.timeout
            pin = doc.lower().startswith("pin:")
            if verdict == "green" and not pin:
                green += 1
                text = "GREEN on base: it would pass with the change deleted"
            elif verdict == "green":
                text = "green on base, pinned (%s)" % doc.splitlines()[0][:80].replace("|", "/")
            elif verdict == "cannot":
                cannot += 1
            rows.append("| `%s::%s` | %s |" % (path, name, text))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
        shutil.rmtree(tools, ignore_errors=True)
    lines = ["**Red on base** (base %s, %d new or changed test(s))" % (a.base[:12], len(tests))]
    if rows:
        lines.append("| test | on base |\n|---|---|\n" + "\n".join(rows))
    fails = []
    if green:
        fails.append("%d test(s) green on base" % green)
    if cannot:
        fails.append("%d cannot be judged" % cannot)
    lines.append("red-on-base: %s" % ("FAIL " + ", ".join(fails) if fails else "OK"))
    text = "\n".join(lines) + "\n"
    sys.stdout.write(text)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
