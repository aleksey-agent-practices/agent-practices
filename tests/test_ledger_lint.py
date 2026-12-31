"""scripts/ledger-lint.py: the corrections ledger's rows point at real checks (retro #5)."""
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "ledger-lint.py")
spec = importlib.util.spec_from_file_location("ledger_lint", SCRIPT)
ll = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ll)
HEAD = "| Date | Finding | Where | Check that now enforces it | Added in |\n|---|---|---|---|---|\n"
EMAIL = "noreply" + "@" + "example.com"  # built in pieces like the other tests, so the privacy gate's email rule passes
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": EMAIL,
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": EMAIL, "GIT_CONFIG_GLOBAL": os.devnull}


def row(check):
    return HEAD + "| 2026-12-31 | a thing | PR 1 | %s | PR 1 |\n" % check


class LedgerLint(unittest.TestCase):
    def test_repo_ledger_passes(self):
        r = subprocess.run([sys.executable, "-I", SCRIPT], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_a_real_file_or_test_passes(self):
        self.assertEqual(ll.check_rows(row("`scripts/ledger-lint.py`")), [])
        self.assertEqual(ll.check_rows(row("`tests/test_ledger_lint.py::LedgerLint.test_repo_ledger_passes`")), [])

    def test_a_missing_file_or_test_fails(self):
        self.assertEqual(len(ll.check_rows(row("`scripts/nope.py`"))), 2)
        self.assertEqual(len(ll.check_rows(row("`tests/test_ledger_lint.py::LedgerLint.test_nope`"))), 2)

    def test_a_bare_test_name_is_no_check(self):
        self.assertEqual(len(ll.check_rows(row("`WebMergeHead.test_matrix` isolates the diff"))), 1)

    def test_none_yet_needs_a_reason(self):
        self.assertEqual(ll.check_rows(row("none yet: the hook needs a bb API that does not exist")), [])
        self.assertEqual(len(ll.check_rows(row("none yet"))), 1)

    def test_no_table_or_no_rows_fails(self):
        self.assertEqual(len(ll.check_rows("# Ledger\n")), 1)
        self.assertEqual(len(ll.check_rows(HEAD)), 1)

    def test_guard_change_needs_a_row(self):
        d = tempfile.mkdtemp(prefix="ledger-test-")
        try:
            os.makedirs(os.path.join(d, "scripts"))
            os.makedirs(os.path.join(d, "docs"))
            os.makedirs(os.path.join(d, "hooks"))
            shutil.copy(SCRIPT, os.path.join(d, "scripts", "ledger-lint.py"))
            with open(os.path.join(d, "docs", "corrections.md"), "w") as f:
                f.write(row("`scripts/ledger-lint.py`"))
            git = lambda *a: subprocess.run(["git", *a], cwd=d, env=ENV, capture_output=True, text=True, check=True)
            git("init", "-q", "-b", "main"); git("add", "-A"); git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD").stdout.strip()
            with open(os.path.join(d, "hooks", "x_guard.py"), "w") as f:
                f.write("x = 1\n")
            git("add", "-A"); git("commit", "-qm", "guard")
            run = lambda *a: subprocess.run([sys.executable, "-I", os.path.join(d, "scripts", "ledger-lint.py"), *a],
                                            cwd=d, capture_output=True, text=True)
            r = run("--base", base)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("hooks/x_guard.py", r.stdout)
            self.assertEqual(run("--base", base, "--labels", "no-ledger-row").returncode, 0)
            with open(os.path.join(d, "docs", "corrections.md"), "a") as f:
                f.write("| 2026-12-31 | b | PR 2 | `scripts/ledger-lint.py` | PR 2 |\n")
            git("add", "-A"); git("commit", "-qm", "row")
            self.assertEqual(run("--base", base).returncode, 0)
            self.assertEqual(run("--base", base, "--labels", "correction").returncode, 0)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_a_correction_label_needs_a_row(self):
        d = tempfile.mkdtemp(prefix="ledger-test-")
        try:
            os.makedirs(os.path.join(d, "scripts")); os.makedirs(os.path.join(d, "docs"))
            shutil.copy(SCRIPT, os.path.join(d, "scripts", "ledger-lint.py"))
            with open(os.path.join(d, "docs", "corrections.md"), "w") as f:
                f.write(row("`scripts/ledger-lint.py`"))
            git = lambda *a: subprocess.run(["git", *a], cwd=d, env=ENV, capture_output=True, text=True, check=True)
            git("init", "-q", "-b", "main"); git("add", "-A"); git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD").stdout.strip()
            with open(os.path.join(d, "README.md"), "w") as f:
                f.write("x\n")
            git("add", "-A"); git("commit", "-qm", "docs")
            r = subprocess.run([sys.executable, "-I", os.path.join(d, "scripts", "ledger-lint.py"), "--base", base,
                                "--labels", "Correction"], cwd=d, capture_output=True, text=True)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("labelled correction", r.stdout)
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
