"""skills/verify/mutate.py, red-on-base.py and evidence.py --needs-mutants, on throwaway git repos (retro #2)."""
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERIFY = os.path.join(ROOT, "skills", "verify")
ENV = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "noreply" + "@" + "example.com",
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "noreply" + "@" + "example.com", "GIT_CONFIG_GLOBAL": os.devnull}

GUARD_BASE = "def allowed(cmd):\n    return True\n"
GUARD_HEAD = textwrap.dedent('''\
    def allowed(cmd):
        if "push" in cmd and "main" in cmd:
            return False
        return True
    ''')
TEST_BASE = "import unittest\nimport sys, os\nsys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'hooks'))\nimport push_guard\n\n\nclass Old(unittest.TestCase):\n    def test_ls(self):\n        self.assertTrue(push_guard.allowed('ls'))\n"
RED_TEST = "\n\nclass New(unittest.TestCase):\n    def test_push_main(self):\n        self.assertFalse(push_guard.allowed('git push origin main'))\n"
GREEN_TEST = "\n\nclass Green(unittest.TestCase):\n    def test_ls_again(self):\n        self.assertTrue(push_guard.allowed('ls -la'))\n"
PIN_TEST = "\n\nclass Pinned(unittest.TestCase):\n    def test_pinned(self):\n        \"\"\"pin: characterises the old answer for ls.\"\"\"\n        self.assertTrue(push_guard.allowed('ls -1'))\n"


class Repo:
    def __init__(self, test_head):
        self.d = tempfile.mkdtemp(prefix="mutants-test-")
        self.git("init", "-q", "-b", "main")
        self.write("hooks/push_guard.py", GUARD_BASE)
        self.write("tests/test_push_guard.py", TEST_BASE)
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").strip()
        self.write("hooks/push_guard.py", GUARD_HEAD)
        self.write("tests/test_push_guard.py", TEST_BASE + test_head)
        self.git("add", "-A")
        self.git("commit", "-qm", "head")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.d, env=ENV, capture_output=True, text=True, check=True).stdout

    def write(self, path, text):
        os.makedirs(os.path.join(self.d, os.path.dirname(path)), exist_ok=True)
        with open(os.path.join(self.d, path), "w") as f:
            f.write(text)

    def run(self, tool, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(VERIFY, tool), *args], cwd=self.d, env=ENV,
                              capture_output=True, text=True, timeout=300)

    def close(self):
        shutil.rmtree(self.d, ignore_errors=True)


class RedOnBase(unittest.TestCase):
    def check(self, test_head):
        r = Repo(test_head)
        try:
            return r.run("red-on-base.py", "--base", r.base)
        finally:
            r.close()

    def test_a_new_test_red_on_base_passes(self):
        p = self.check(RED_TEST)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("New.test_push_main` | red on base", p.stdout)

    def test_a_new_test_green_on_base_fails(self):
        p = self.check(RED_TEST + GREEN_TEST)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("Green.test_ls_again` | GREEN on base", p.stdout)

    def test_a_pinned_test_may_be_green(self):
        p = self.check(RED_TEST + PIN_TEST)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("pinned", p.stdout)

    def test_an_unchanged_test_is_not_rerun(self):
        p = self.check(RED_TEST)
        self.assertIn("1 new or changed test(s)", p.stdout)
        self.assertNotIn("Old.test_ls", p.stdout)


class Mutate(unittest.TestCase):
    def test_guard_survivor_fails_and_triage_clears_it(self):
        r = Repo("")  # no new test: the new branch in the guard is untested
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", sys.executable, "-m", "unittest",
                      "discover", "-s", "tests")
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("guard file: needs a test", p.stdout)
            lines = {l.split("`")[1] for l in p.stdout.splitlines() if "needs a test" in l}
            r.write("triage.txt", "".join("- %s: equivalent: test fixture\n" % x for x in lines))
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--triage", "triage.txt", "--",
                      sys.executable, "-m", "unittest", "discover", "-s", "tests")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("(triaged)", p.stdout)
            with open(os.path.join(r.d, "hooks/push_guard.py")) as f:
                self.assertEqual(f.read(), GUARD_HEAD)  # the file is restored after the run
        finally:
            r.close()

    def test_a_killed_run_restores_the_file(self):
        r = Repo(RED_TEST)
        try:
            import time
            with open(os.path.join(r.d, "slow.sh"), "w") as f:
                f.write("[ -f started ] && sleep 30; touch started\n")
            p = subprocess.Popen([sys.executable, "-I", os.path.join(VERIFY, "mutate.py"), "--base", r.base, "--",
                                  "sh", "slow.sh"], cwd=r.d, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            seen = False
            deadline = time.time() + 20
            while time.time() < deadline:  # wait until a mutant is in the file
                with open(os.path.join(r.d, "hooks/push_guard.py")) as f:
                    if f.read() != GUARD_HEAD:
                        seen = True
                        break
                time.sleep(0.1)
            p.terminate()
            p.wait(timeout=20)
            self.assertTrue(seen, "no mutant was ever written, so the restore was not tested")
            with open(os.path.join(r.d, "hooks/push_guard.py")) as f:
                self.assertEqual(f.read(), GUARD_HEAD)
        finally:
            r.close()

    def test_a_tested_branch_kills_its_mutants(self):
        r = Repo(RED_TEST)
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", "auto")
            self.assertIn("killed", p.stdout)
        finally:
            r.close()

    def test_failing_tests_stop_the_run(self):
        r = Repo("\n\nclass Broken(unittest.TestCase):\n    def test_x(self):\n        self.fail('x')\n")
        try:
            p = r.run("mutate.py", "--base", r.base, "--", sys.executable, "-m", "unittest", "discover", "-s", "tests")
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("fail without any mutant", p.stderr)
        finally:
            r.close()


class EvidenceNeedsMutants(unittest.TestCase):
    BODY = "## Evidence\nCommit: abc1234\n```\nOK\n```\nNot verified: nothing\n"

    def run_ev(self, body, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(VERIFY, "evidence.py"), *args], input=body,
                              capture_output=True, text=True)

    def test_missing_mutants_block_fails_only_when_needed(self):
        self.assertEqual(self.run_ev(self.BODY).returncode, 0)
        p = self.run_ev(self.BODY, "--needs-mutants")
        self.assertEqual(p.returncode, 1)
        self.assertIn("no-mutants", p.stdout)

    def test_a_mutants_block_passes(self):
        body = self.BODY + "**Mutants**\n- `hooks/x.py:3` cmp: killed\n"
        self.assertEqual(self.run_ev(body, "--needs-mutants").returncode, 0)

    def test_an_empty_mutants_label_fails(self):
        self.assertEqual(self.run_ev(self.BODY + "Mutants: to do\n", "--needs-mutants").returncode, 1)


if __name__ == "__main__":
    unittest.main()
