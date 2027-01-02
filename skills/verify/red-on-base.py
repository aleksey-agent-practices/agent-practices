#!/usr/bin/env python3
"""Compare new or changed unittest methods on the head and on base with head tests overlaid.

    python3 -I skills/verify/red-on-base.py --base <sha> [--timeout 120] [--summary FILE]

Report only. Usage errors exit 2. Test results and unavailable comparisons exit 0.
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

# Run each method in isolation with the module directory and repository root on sys.path.
RUNNER = r"""
import os, sys, unittest
path, name = sys.argv[1:]
sys.path[:0] = [os.path.dirname(path), os.getcwd()]
module = os.path.splitext(os.path.basename(path))[0]
suite = unittest.defaultTestLoader.loadTestsFromName(module + "." + name)
result = unittest.TestResult()
suite.run(result)
if result.errors or result.testsRun != 1:
    status = "error"
elif result.failures:
    status = "fail"
elif result.skipped:
    status = "skipped"
elif result.expectedFailures or result.unexpectedSuccesses:
    status = "expected-failure test"
else:
    status = "pass"
print("\nRESULT " + status)
"""


def git(*args, binary=False):
    return subprocess.run(["git", *args], capture_output=True, check=True, text=not binary).stdout


def methods(src):
    """{Class.test_name: dump of the def} for top-level classes, or None when src does not parse."""
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError):
        return None
    out = {}
    for c in tree.body:
        if isinstance(c, ast.ClassDef):
            for f in c.body:
                if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)) and f.name.startswith("test"):
                    out["%s.%s" % (c.name, f.name)] = ast.dump(f)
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
    """[(path, Class.test)] to run, and [(path, reason)] for files that cannot be judged."""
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
        for name, dump in sorted(head.items()):
            if old.get(name) != dump:
                out.append((path, name))
    return out, bad


def outcome(root, path, name, timeout):
    try:
        proc = subprocess.run([sys.executable, "-IB", "-c", RUNNER, path, name], cwd=root,
                              capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "timeout after %ds" % timeout
    if proc.returncode or b"\nRESULT " not in proc.stdout:
        return "runner failed"
    return proc.stdout.rsplit(b"\nRESULT ", 1)[1].decode().strip()


def compare(scratch, path, name, timeout):
    head = outcome(".", path, name, timeout)
    if head != "pass":
        return "CANNOT JUDGE: %s on head" % head
    base = outcome(scratch, path, name, timeout)
    if base == "fail":
        return "red on base, passes on head"
    if base == "pass":
        return "GREEN on base, passes on head"
    return "CANNOT JUDGE: %s on base" % base


def report(base, timeout):
    tests, bad = new_tests(base)
    rows = ["| `%s` | CANNOT JUDGE: %s |" % (path, why) for path, why in bad]
    if tests:
        archive = git("archive", "--format=tar", base, binary=True)
        with tempfile.TemporaryDirectory(prefix="red-on-base-") as scratch:
            with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
                tar.extractall(scratch, filter="data")
            shutil.rmtree(os.path.join(scratch, "tests"), ignore_errors=True)
            shutil.copytree("tests", os.path.join(scratch, "tests"),
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            for path, name in tests:
                rows.append("| `%s::%s` | %s |" % (path, name, compare(scratch, path, name, timeout)))
    return "%d new or changed test(s)\n\n| test | comparison |\n|---|---|\n%s" % (len(tests), "\n".join(rows))


def main(argv):
    ap = argparse.ArgumentParser(prog="red-on-base.py")
    ap.add_argument("--base", required=True)
    ap.add_argument("--timeout", type=int, default=120)
    ap.add_argument("--summary", help="append the report to this file")
    a = ap.parse_args(argv)
    try:
        details = report(a.base, a.timeout)
    except Exception as exc:  # A failed comparison must never block the mutation gate.
        details = "Comparison unavailable (%s)" % type(exc).__name__
    text = "**Red on base** (report only, not a gate)\n\n%s\n" % details
    print(text, end="")
    if a.summary:
        try:
            with open(a.summary, "a", encoding="utf-8") as fh:
                fh.write(text)
        except OSError as exc:
            print("Cannot write summary: %s" % exc, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
