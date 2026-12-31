#!/usr/bin/env python3
"""Red on base (retro #2, 31 Dec): every test a pull request adds or changes must fail on the base code.

    python3 -I skills/verify/red-on-base.py --base <sha> [--timeout 120]

It takes the unittest methods that are new or changed in tests/test_*.py (base...HEAD), copies the base commit's
tree into a scratch folder, puts the pull request's tests/ folder on top, and runs each of those tests there
alone. A test that passes on base cannot tell the change apart from no change, so it fails this check, unless
its docstring starts with "pin:" (a refactor, characterisation or pin test; say why, and plant a mutant for it
under Evidence instead). Python stdlib only. A test that errors on base counts as red.
Exit 0: every new test is red on base or pinned. Exit 1: at least one is green on base. Exit 2: bad usage.
From the research on tautological tests (31 Dec): "delete the code, the test must go red".
"""
import argparse
import ast
import io
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile


def git(*args, binary=False):
    return subprocess.run(["git", *args], capture_output=True, check=True, text=not binary).stdout


def methods(src):
    """{Class.test_name: (dump of the def, docstring)} for top-level unittest-style classes."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError):
        return {}
    out = {}
    for c in tree.body:
        if isinstance(c, ast.ClassDef):
            for f in c.body:
                if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name.startswith("test"):
                    out["%s.%s" % (c.name, f.name)] = (ast.dump(f), ast.get_docstring(f) or "")
    return out


def new_tests(base):
    out = []
    names = git("diff", "--name-only", "--diff-filter=AM", base + "...HEAD", "--", "tests/").split()
    for path in sorted(p for p in names if os.path.basename(p).startswith("test_") and p.endswith(".py")):
        with open(path, encoding="utf-8") as fh:
            head = methods(fh.read())
        try:
            old = methods(git("show", "%s:%s" % (base, path)))
        except subprocess.CalledProcessError:
            old = {}
        for name, (dump, doc) in sorted(head.items()):
            if old.get(name, (None,))[0] != dump:
                out.append((path, name, doc))
    return out


def main(argv):
    ap = argparse.ArgumentParser(prog="red-on-base.py")
    ap.add_argument("--base", required=True)
    ap.add_argument("--timeout", type=int, default=120)
    a = ap.parse_args(argv)
    try:
        tests = new_tests(a.base)
        archive = git("archive", "--format=tar", a.base, binary=True)
    except subprocess.CalledProcessError as e:
        print("red-on-base: git failed: %s" % (e.stderr or b"")[:200], file=sys.stderr)
        return 2
    rows, green = [], 0
    scratch = tempfile.mkdtemp(prefix="red-on-base-")
    try:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(scratch, filter="data")
        shutil.rmtree(os.path.join(scratch, "tests"), ignore_errors=True)
        shutil.copytree("tests", os.path.join(scratch, "tests"))
        for path, name, doc in tests:
            module = os.path.splitext(os.path.basename(path))[0]
            try:
                rc = subprocess.run([sys.executable, "-m", "unittest", "%s.%s" % (module, name)],
                                    cwd=os.path.join(scratch, os.path.dirname(path)), capture_output=True,
                                    timeout=a.timeout).returncode
            except subprocess.TimeoutExpired:
                rc = "timeout"
            pin = doc.lower().startswith("pin:")
            if rc == 0 and not pin:
                green += 1
                verdict = "GREEN on base: it would pass with the change deleted"
            elif rc == 0:
                verdict = "green on base, pinned (%s)" % doc.splitlines()[0][:80]
            else:
                verdict = "red on base"
            rows.append("| `%s::%s` | %s |" % (path, name, verdict))
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    print("**Red on base** (base %s, %d new or changed test(s))" % (a.base[:12], len(tests)))
    if rows:
        print("| test | on base |\n|---|---|\n" + "\n".join(rows))
    print("red-on-base: %s" % ("FAIL %d test(s) green on base" % green if green else "OK"))
    return 1 if green else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
