"""skills/verify/mutate.py, red-on-base.py and evidence.py --needs-mutants, on throwaway git repos (retro #2).

The tools are loaded inside each test, never at import time, so on a base without them every test here fails an
assertion (red on base) instead of erroring.
"""
import ast
import importlib.util
import os
import py_compile
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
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
# Kills every mutant of GUARD_HEAD's new lines: both halves of the and, the exact False, and the plain case.
STRONG_TEST = textwrap.dedent('''\


    class Strong(unittest.TestCase):
        def test_all(self):
            self.assertIs(push_guard.allowed('git push origin main'), False)
            self.assertIs(push_guard.allowed('git push origin dev'), True)
            self.assertIs(push_guard.allowed('main'), True)
    ''')
NOOP_TEST = "import unittest\n\n\nclass Noop(unittest.TestCase):\n    def test_nothing(self):\n        pass\n"
EXTRA_TESTS = TEST_BASE.split("\n\nclass Old")[0] + STRONG_TEST.replace("Strong", "Extra")


def load(test, name):
    """Import skills/verify/<name> as a module; an assertion (not an error) when it is missing."""
    path = os.path.join(VERIFY, name)
    test.assertTrue(os.path.isfile(path), "%s is missing" % name)
    spec = importlib.util.spec_from_file_location(name[:-3].replace("-", "_"), path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Repo:
    """A git repo with a base commit and a head commit. A value of None in `head` deletes the file."""

    def __init__(self, test_head="", base=None, head=None, renames=()):
        self.d = tempfile.mkdtemp(prefix="mutants-test-")
        self.git("init", "-q", "-b", "main")
        for path, text in (base or {"hooks/push_guard.py": GUARD_BASE, "tests/test_push_guard.py": TEST_BASE}).items():
            self.write(path, text)
        self.git("add", "-A")
        self.git("commit", "-qm", "base")
        self.base = self.git("rev-parse", "HEAD").strip()
        for old, new in renames:
            os.makedirs(os.path.join(self.d, os.path.dirname(new)), exist_ok=True)
            self.git("mv", old, new)
        if head is None:
            head = {"hooks/push_guard.py": GUARD_HEAD, "tests/test_push_guard.py": TEST_BASE + test_head}
        for path, text in head.items():
            if text is None:
                os.remove(os.path.join(self.d, path))
            else:
                self.write(path, text)
        self.git("add", "-A")
        self.git("commit", "-qm", "head")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.d, env=ENV, capture_output=True, text=True, check=True).stdout

    def write(self, path, text):
        os.makedirs(os.path.join(self.d, os.path.dirname(path)), exist_ok=True)
        with open(os.path.join(self.d, path), "w", newline="") as f:
            f.write(text)

    def read(self, path, mode="r"):
        with open(os.path.join(self.d, path), mode) as f:
            return f.read()

    def run(self, tool, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(VERIFY, tool), *args], cwd=self.d, env=ENV,
                              capture_output=True, text=True, timeout=300)

    def close(self):
        shutil.rmtree(self.d, ignore_errors=True)


def rows(stdout):
    """The per-mutant lines of mutate.py's output, as {"path:line kind": "rest of the line"}."""
    out = {}
    for line in stdout.splitlines():
        if line.startswith("- `"):
            where, rest = line[3:].split("` ", 1)
            kind, result = rest.split(": ", 1)
            out["%s %s" % (where, kind.split(" ")[0])] = result
    return out


def hashes(stdout):
    """{"path:line:col kind": hash of the mutated text} from mutate.py's per-mutant lines."""
    out = {}
    for line in stdout.splitlines():
        m = re.match(r"^- `([^`]+)` (\w+) \(([0-9a-f]{12})\): ", line)
        if m:
            out["%s %s" % (m[1], m[2])] = m[3]
    return out


def entry(key, digest, rest, where=None):
    """A triage line for the mutant `key` ("path:line:col kind")."""
    at, kind = key.split(" ")
    return "%s: %s: %s: %s\n" % (where or at, kind, digest, rest)


class RedOnBase(unittest.TestCase):
    def check(self, test_head="", *args, **repo):
        r = Repo(test_head, **repo)
        try:
            return r.run("red-on-base.py", "--base", r.base, *args)
        finally:
            r.close()

    def test_a_new_test_red_on_base_passes(self):
        p = self.check(RED_TEST)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("New.test_push_main` | red on base |", p.stdout)

    def test_a_new_test_green_on_base_fails(self):
        p = self.check(RED_TEST + GREEN_TEST)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("Green.test_ls_again` | GREEN on base", p.stdout)

    def test_a_pinned_test_may_be_green(self):
        p = self.check(RED_TEST + PIN_TEST)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Pinned.test_pinned` | green on base, pinned", p.stdout)

    def test_a_near_miss_pin_is_not_a_pin(self):
        p = self.check(PIN_TEST.replace("pin:", "pinned:"))
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("Pinned.test_pinned` | GREEN on base", p.stdout)

    def test_an_unchanged_test_is_not_rerun(self):
        p = self.check(RED_TEST)
        self.assertIn("1 new or changed test(s)", p.stdout)
        self.assertNotIn("Old.test_ls", p.stdout)

    def test_a_changed_method_is_checked(self):
        changed = TEST_BASE.replace("allowed('ls')", "allowed('ls -l')")
        p = self.check(head={"hooks/push_guard.py": GUARD_HEAD, "tests/test_push_guard.py": changed})
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("Old.test_ls` | GREEN on base", p.stdout)

    def test_no_test_change_is_ok(self):
        p = self.check(head={"hooks/push_guard.py": GUARD_HEAD})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("0 new or changed test(s)", p.stdout)
        self.assertIn("red-on-base: OK", p.stdout)

    def test_a_brand_new_test_file_is_checked(self):
        p = self.check(head={"hooks/push_guard.py": GUARD_HEAD,
                             "tests/test_fresh.py": TEST_BASE.split("\n\nclass Old")[0] + GREEN_TEST})
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("tests/test_fresh.py::Green.test_ls_again` | GREEN on base", p.stdout)

    def test_a_renamed_test_file_is_checked(self):
        p = self.check(renames=[("tests/test_push_guard.py", "tests/test_moved.py")],
                       head={"tests/test_moved.py": TEST_BASE + GREEN_TEST})
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("tests/test_moved.py::Green.test_ls_again` | GREEN on base", p.stdout)
        self.assertNotIn("Old.test_ls", p.stdout)  # unchanged against its old path

    def test_a_path_with_a_space_is_checked(self):
        spaced = "import os\nimport unittest\n\n\nclass Spaced(unittest.TestCase):\n    def test_here(self):\n        self.assertTrue(os.path.isfile('hooks/push_guard.py'))\n"
        p = self.check(head={"tests/my dir/test_spaced.py": spaced})
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("tests/my dir/test_spaced.py::Spaced.test_here` | GREEN on base", p.stdout)

    def test_tests_run_from_the_repo_root(self):
        root = "\n\nclass Root(unittest.TestCase):\n    def test_root(self):\n        self.assertTrue(os.path.isfile(os.path.join('hooks', 'push_guard.py')))\n"
        p = self.check(root)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("Root.test_root` | GREEN on base", p.stdout)

    def test_an_import_of_new_code_is_red(self):
        new_mod_test = textwrap.dedent('''\
            import os, sys, unittest
            sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lib"))
            import newmod


            class T(unittest.TestCase):
                def test_f(self):
                    self.assertEqual(newmod.f(), 1)
            ''')
        p = self.check(head={"lib/newmod.py": "def f():\n    return 1\n", "tests/test_newmod.py": new_mod_test})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("T.test_f` | red on base (the code it imports is new: newmod) |", p.stdout)

    def test_an_import_of_a_new_name_is_red(self):
        test = TEST_BASE.replace("import push_guard\n", "import push_guard\nfrom push_guard import NEW_THING\n")
        p = self.check(head={"hooks/push_guard.py": GUARD_HEAD + "NEW_THING = 1\n",
                             "tests/test_push_guard.py": test + RED_TEST})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("New.test_push_main` | red on base (the code it imports is new: push_guard) |", p.stdout)

    def test_an_import_of_other_code_cannot_be_judged(self):
        test = TEST_BASE.replace("import push_guard\n", "import push_guard\nimport no_such_module_anywhere\n")
        p = self.check(head={"hooks/push_guard.py": GUARD_HEAD, "tests/test_push_guard.py": test + RED_TEST})
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("New.test_push_main` | CANNOT JUDGE: ModuleNotFoundError", p.stdout)
        self.assertIn("cannot be judged", p.stdout.splitlines()[-1])

    def test_an_error_in_setup_cannot_be_judged(self):
        broken = "\n\nclass Fixture(unittest.TestCase):\n    def setUp(self):\n        raise RuntimeError('fixture broke')\n\n    def test_x(self):\n        self.assertFalse(push_guard.allowed('git push origin main'))\n"
        p = self.check(broken)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("Fixture.test_x` | CANNOT JUDGE: RuntimeError", p.stdout)

    def test_an_assertion_in_setup_or_teardown_cannot_be_judged(self):
        for hook in ("setUp", "tearDown"):
            fixture = ("\n\nclass Fixture(unittest.TestCase):\n    def %s(self):\n        self.assertTrue(False, 'fixture')\n\n"
                       "    def test_x(self):\n        pass\n" % hook)
            p = self.check(fixture)
            self.assertEqual(p.returncode, 1, hook + p.stdout + p.stderr)
            self.assertIn("Fixture.test_x` | CANNOT JUDGE: an assertion outside the test body", p.stdout, hook)

    def test_a_failing_subtest_is_red(self):
        sub = ("\n\nclass Sub(unittest.TestCase):\n    def test_cases(self):\n        for c in ('git push origin main',):\n"
               "            with self.subTest(c=c):\n                self.assertFalse(push_guard.allowed(c))\n")
        p = self.check(sub)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Sub.test_cases` | red on base |", p.stdout)

    def test_an_import_of_a_name_missing_in_head_too_cannot_be_judged(self):
        test = TEST_BASE.replace("import push_guard\n", "import push_guard\nfrom push_guard import NOT_ANYWHERE\n")
        p = self.check(head={"hooks/push_guard.py": GUARD_HEAD, "tests/test_push_guard.py": test + RED_TEST})
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("New.test_push_main` | CANNOT JUDGE: ImportError", p.stdout)

    def test_a_skip_on_base_cannot_be_judged(self):
        skip = "\n\nclass Skips(unittest.TestCase):\n    @unittest.skipUnless(hasattr(push_guard, 'NEW'), 'needs the new code')\n    def test_new(self):\n        self.assertTrue(push_guard.NEW)\n"
        p = self.check(skip)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("Skips.test_new` | CANNOT JUDGE: skipped on base", p.stdout)

    def test_a_timeout_cannot_be_judged(self):
        slow = "\n\nclass Slow(unittest.TestCase):\n    def test_slow(self):\n        import time\n        time.sleep(30)\n"
        p = self.check(slow, "--timeout", "2")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("Slow.test_slow` | CANNOT JUDGE: timeout after 2s", p.stdout)

    def test_an_unparsable_test_file_cannot_be_judged(self):
        p = self.check(head={"tests/test_broken.py": "def (:\n"})
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("tests/test_broken.py` | CANNOT JUDGE: the file does not parse", p.stdout)

    def test_the_summary_file_gets_the_output_and_the_exit_code_stays(self):
        r = Repo(RED_TEST + GREEN_TEST)
        try:
            p = r.run("red-on-base.py", "--base", r.base, "--summary", "summary.md")
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            summary = r.read("summary.md")
            self.assertIn("Green.test_ls_again` | GREEN on base", summary)
            self.assertIn("red-on-base: FAIL", summary)
        finally:
            r.close()


class Mutate(unittest.TestCase):
    UNITTEST = (sys.executable, "-m", "unittest", "discover", "-s", "tests")

    def test_guard_survivor_fails_and_triage_clears_it(self):
        r = Repo("")  # no new test: the new branch in the guard is untested
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            bad = [k for k, v in rows(p.stdout).items() if v == "survived (guard file: needs a test or an equivalent: line)"]
            self.assertTrue(bad, p.stdout)
            h = hashes(p.stdout)
            r.write("triage.txt", "".join(entry(k, h[k], "equivalent: a fixture with no test yet") for k in bad))
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--triage", "triage.txt", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            for k in bad:
                self.assertEqual(rows(p.stdout)[k], "survived (triaged: equivalent)")
            self.assertEqual(r.read("hooks/push_guard.py"), GUARD_HEAD)  # the file is restored after the run
        finally:
            r.close()

    def _survivors(self, r, cmd):
        """{"path:line:col kind": hash} of the survivors."""
        p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", *cmd)
        h = hashes(p.stdout)
        return {k: h.get(k) for k, v in rows(p.stdout).items() if v.startswith("survived")}

    def test_triage_by_a_test_that_kills_the_mutant_clears_it(self):
        r = Repo(head={"hooks/push_guard.py": GUARD_HEAD, "tests/test_extra.py": EXTRA_TESTS})
        try:
            cmd = (sys.executable, "-m", "unittest", "tests.test_push_guard")  # the narrow command misses test_extra
            bad = self._survivors(r, cmd)
            self.assertTrue(bad)
            r.write("triage.txt", "".join("- " + entry(k, h, "test: tests/test_extra.py::Extra.test_all")
                                          for k, h in bad.items()))
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--triage", "triage.txt", "--", *cmd)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            for k in bad:
                self.assertEqual(rows(p.stdout)[k], "survived (triaged: killed by tests/test_extra.py::Extra.test_all)")
        finally:
            r.close()

    def test_triage_by_a_test_that_does_not_kill_the_mutant_fails(self):
        r = Repo(head={"hooks/push_guard.py": GUARD_HEAD, "tests/test_extra.py": EXTRA_TESTS})
        try:
            cmd = (sys.executable, "-m", "unittest", "tests.test_push_guard")
            bad = self._survivors(r, cmd)
            self.assertTrue(bad)
            r.write("triage.txt", "".join(entry(k, h, "test: tests/test_push_guard.py::Old.test_ls")
                                          for k, h in bad.items()))
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--triage", "triage.txt", "--", *cmd)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("survived (guard file: tests/test_push_guard.py::Old.test_ls does not kill it)",
                          rows(p.stdout)[sorted(bad)[0]])
        finally:
            r.close()

    def test_triage_by_a_test_that_fails_on_the_pristine_code_does_not_clear(self):
        broken = EXTRA_TESTS + "\n\nclass Broken(unittest.TestCase):\n    def test_always(self):\n        self.fail('broken')\n"
        r = Repo(head={"hooks/push_guard.py": GUARD_HEAD, "tests/test_extra.py": broken})
        try:
            cmd = (sys.executable, "-m", "unittest", "tests.test_push_guard")
            bad = self._survivors(r, cmd)
            self.assertTrue(bad)
            r.write("triage.txt", "".join(entry(k, h, "test: tests/test_extra.py::Broken.test_always")
                                          for k, h in bad.items()))
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--triage", "triage.txt", "--", *cmd)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            for k in bad:
                self.assertEqual(rows(p.stdout)[k], "survived (guard file: tests/test_extra.py::Broken.test_always "
                                                    "fails on the pristine code, so it proves nothing)")
        finally:
            r.close()

    def triage_refused(self, text, why):
        r = Repo(head={"hooks/push_guard.py": GUARD_HEAD, "tests/test_extra.py": EXTRA_TESTS})
        try:
            r.write("triage.txt", text)
            p = r.run("mutate.py", "--base", r.base, "--triage", "triage.txt", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("mutate: triage line 1: ", p.stderr)
            self.assertIn(why, p.stderr)
            return p
        finally:
            r.close()

    def test_triage_naming_a_missing_test_is_refused(self):
        self.triage_refused("hooks/push_guard.py:2:8: boolop: 0123456789ab: test: tests/test_extra.py::Extra.test_nope\n", "does not exist")
        self.triage_refused("hooks/push_guard.py:2:8: boolop: 0123456789ab: test: tests/test_gone.py::Extra.test_all\n", "does not exist")

    def test_triage_with_any_text_after_test_is_refused(self):
        self.triage_refused("hooks/push_guard.py:2:8: boolop: 0123456789ab: test: yes it is tested\n", "must name tests/")

    def test_triage_equivalent_needs_a_reason(self):
        self.triage_refused("hooks/push_guard.py:2:8: boolop: 0123456789ab: equivalent: ok\n", "at least three words")

    def test_a_malformed_triage_line_is_refused(self):
        why = "not `<path>:<line>:<col>: <kind>: <hash>:"
        self.triage_refused("hooks/push_guard.py:2:8: 0123456789ab: equivalent: no operator named here\n", why)
        self.triage_refused("hooks/push_guard.py:2: boolop: 0123456789ab: equivalent: no column number here\n", why)
        self.triage_refused("hooks/push_guard.py: boolop: 0123456789ab: equivalent: no line number here at all\n", why)
        self.triage_refused("hooks/push_guard.py:2:8: boolop: 0123456789ab: survived but fine\n", why)
        self.triage_refused("hooks/push_guard.py:2:8: boolop: equivalent: no hash named here at all\n", why)

    def test_triage_for_a_wrong_path_operator_or_hash_does_not_clear(self):
        r = Repo("")
        try:
            bad = self._survivors(r, self.UNITTEST)
            self.assertTrue(bad)
            key = sorted(bad)[0]
            at, kind = key.split(" ")
            other = "cmp" if kind != "cmp" else "boolop"
            why = "equivalent: a fixture with no test yet"
            r.write("triage.txt", entry(key, bad[key], why, where="hooks/other_guard.py" + at[len("hooks/push_guard.py"):])
                    + entry("%s %s" % (at, other), bad[key], why) + entry(key, "%012x" % (int(bad[key], 16) ^ 1), why))
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--triage", "triage.txt", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertEqual(rows(p.stdout)[key], "survived (guard file: needs a test or an equivalent: line)")
        finally:
            r.close()

    def test_the_line_and_column_of_a_triage_entry_are_only_a_hint(self):
        r = Repo("")
        try:
            bad = self._survivors(r, self.UNITTEST)
            self.assertTrue(bad)
            key = sorted(bad)[0]
            at, kind = key.split(" ")
            path, line, col = at.rsplit(":", 2)
            moved = "%s:%d:%d" % (path, int(line) + 7, int(col) + 3)
            r.write("triage.txt", entry(key, bad[key], "equivalent: a fixture with no test yet", where=moved))
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--triage", "triage.txt", "--", *self.UNITTEST)
            self.assertEqual(rows(p.stdout)[key], "survived (triaged: equivalent)", p.stdout)
        finally:
            r.close()

    def test_an_edit_to_the_expression_voids_an_equivalent_entry(self):
        r = Repo("")
        try:
            bad = self._survivors(r, self.UNITTEST)
            boolops = [k for k in sorted(bad) if k.endswith(" boolop")]
            self.assertTrue(boolops, bad)
            key = boolops[0]
            r.write("triage.txt", entry(key, bad[key], "equivalent: a fixture with no test yet"))
            r.write("hooks/push_guard.py", GUARD_HEAD.replace('"main"', '"mast"'))  # same length, same line:col
            r.git("commit", "-qam", "edit the condition")
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--triage", "triage.txt", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertEqual(rows(p.stdout)[key], "survived (guard file: needs a test or an equivalent: line)")
            self.assertNotEqual(hashes(p.stdout)[key], bad[key])
        finally:
            r.close()

    def test_a_missing_triage_file_triages_nothing(self):
        r = Repo("")
        try:
            p = r.run("mutate.py", "--base", r.base, "--triage", "no-such-file", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("mutate: no triage file no-such-file, so nothing is triaged", p.stderr)
        finally:
            r.close()

    def test_a_survivor_outside_guard_files_is_report_only(self):
        util_base = "def size(x):\n    return 0\n"
        util_head = "def size(x):\n    if x > 10:\n        return 2\n    return 0\n"
        r = Repo(base={"lib/util.py": util_base, "tests/test_util.py": NOOP_TEST},
                 head={"lib/util.py": util_head})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            got = rows(p.stdout)
            self.assertTrue(got)
            self.assertEqual(set(got.values()), {"survived"})
            self.assertIn("untriaged in guard files", p.stdout.splitlines()[-1])
            self.assertTrue(p.stdout.splitlines()[-1].endswith(", 0 untriaged in guard files"))
        finally:
            r.close()

    def test_a_guard_named_file_outside_hooks_fails(self):
        r = Repo(base={"scripts/push_guard.py": GUARD_BASE, "tests/test_x.py": NOOP_TEST},
                 head={"scripts/push_guard.py": GUARD_HEAD})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("survived (guard file: needs a test or an equivalent: line)", rows(p.stdout).values())
        finally:
            r.close()

    def test_is_guard_has_two_halves(self):
        m = load(self, "mutate.py")
        self.assertTrue(m.is_guard("hooks/anything.py"))
        self.assertTrue(m.is_guard("scripts/push_guard.py"))
        self.assertTrue(m.is_guard("guard.py"))
        self.assertFalse(m.is_guard("scripts/util.py"))
        self.assertFalse(m.is_guard("lib/hooks/x.py"))  # hooks/ means the top-level folder

    def test_only_changed_lines_are_mutated_and_test_files_never(self):
        base = "def old(x):\n    return x == 1\n"
        head = base + "\n\ndef new(x, y):\n    return x != y\n"
        r = Repo(base={"hooks/a_guard.py": base, "lib/test_helper.py": "X = 1\n", "tests/test_a.py": NOOP_TEST},
                 head={"hooks/a_guard.py": head, "lib/test_helper.py": "X = 2\n",
                       "tests/test_a.py": NOOP_TEST + "Y = 1 == 1\n"})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", *self.UNITTEST)
            got = rows(p.stdout)
            self.assertEqual(sorted(k.split(" ")[0].rsplit(":", 1)[0] for k in got), ["hooks/a_guard.py:6"] * 2, p.stdout)
        finally:
            r.close()

    def test_the_seed_is_deterministic(self):
        r = Repo("")
        try:
            runs = [r.run("mutate.py", "--base", r.base, "--seed", "7", "--per-file", "3", "--", *self.UNITTEST).stdout
                    for _ in range(2)]
            self.assertEqual(runs[0], runs[1])
            self.assertEqual(len(rows(runs[0])), 3, runs[0])
        finally:
            r.close()

    def test_each_operator_splices_only_its_node(self):
        m = load(self, "mutate.py")
        cases = [("x = a == b\n", "x = ((a) != (b))\n"),
                 ("x = a < b <= c\n", "x = ((a) >= (b) <= (c))\n"),
                 ("x = a in b\n", "x = ((a) not in (b))\n"),
                 ("x = a and b\n", "x = ((a) or (b))\n"),
                 ("x = not a\n", "x = (a)\n"),
                 ("x = True\n", "x = False\n"),
                 ("x = 1\n", "x = 2\n"),
                 ("def f():\n    return a\n", "def f():\n    return None\n"),
                 ("if a:\n    pass\n", "if (not (a)):\n    pass\n")]
        for src, want in cases:
            self.assertEqual(m.mutant(src, ast.parse(src), 0), want, src)

    def test_the_shebang_comments_and_crlf_survive_a_mutant(self):
        m = load(self, "mutate.py")
        src = "#!/usr/bin/env python3\r\n# -*- coding: utf-8 -*-\r\n# keep me\r\nx = 'é' == b  # and me\r\n"
        want = "#!/usr/bin/env python3\r\n# -*- coding: utf-8 -*-\r\n# keep me\r\nx = (('é') != (b))  # and me\r\n"
        self.assertEqual(m.mutant(src, ast.parse(src), 0), want)

    def test_a_crlf_file_is_restored_byte_for_byte(self):
        crlf = GUARD_HEAD.replace("\n", "\r\n")
        r = Repo(head={"hooks/push_guard.py": crlf})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "3", "--", *self.UNITTEST)
            self.assertIn(p.returncode, (0, 1), p.stdout + p.stderr)
            self.assertTrue(rows(p.stdout))
            self.assertEqual(r.read("hooks/push_guard.py", "rb"), crlf.encode())
        finally:
            r.close()

    def test_an_unparsable_guard_file_fails_and_other_files_are_reported(self):
        r = Repo(base={"hooks/push_guard.py": GUARD_BASE, "lib/util.py": "X = 1\n", "tests/test_x.py": NOOP_TEST},
                 head={"hooks/push_guard.py": "def allowed(cmd:\n", "lib/util.py": "X = (\n"})
        try:
            p = r.run("mutate.py", "--base", r.base, "--", sys.executable, "-c", "pass")
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("- hooks/push_guard.py: not parsable, so no mutant (guard file: fails closed)", p.stdout)
            self.assertIn("- lib/util.py: not parsable, skipped", p.stdout)
        finally:
            r.close()

    def test_a_timeout_counts_as_killed(self):
        r = Repo("")
        try:
            r.write("slow.py", "import sys, time\nif open('hooks/push_guard.py').read() != %r:\n    time.sleep(30)\n"
                    % GUARD_HEAD)
            p = r.run("mutate.py", "--base", r.base, "--per-file", "2", "--timeout", "2", "--", sys.executable, "slow.py")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertEqual(list(rows(p.stdout).values()), ["killed (timeout)"] * 2, p.stdout)
        finally:
            r.close()

    def test_no_stale_bytecode_reaches_a_mutant_run(self):
        r = Repo("")
        try:
            py_compile.compile(os.path.join(r.d, "hooks", "push_guard.py"))  # a cache from an earlier run
            r.write("probe.py", textwrap.dedent('''\
                import importlib.util, os, sys
                if os.environ.get("PYTHONDONTWRITEBYTECODE") != "1":
                    sys.exit(4)
                if os.path.exists(importlib.util.cache_from_source("hooks/push_guard.py")):
                    sys.exit(3)
                sys.path.insert(0, "hooks")
                import push_guard
                '''))
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", sys.executable, "probe.py")
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)  # every mutant survives the probe, none is stale
            self.assertTrue(rows(p.stdout))
            self.assertEqual({v.split(" ")[0] for v in rows(p.stdout).values()}, {"survived"})
        finally:
            r.close()

    def test_a_killed_run_restores_the_file(self):
        r = Repo(RED_TEST)
        try:
            r.write("slow.sh", "[ -f started ] && sleep 30; touch started\n")
            p = subprocess.Popen([sys.executable, "-I", os.path.join(VERIFY, "mutate.py"), "--base", r.base, "--",
                                  "sh", "slow.sh"], cwd=r.d, env=ENV, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            seen = False
            deadline = time.time() + 20
            while time.time() < deadline:  # wait until a mutant is in the file
                if r.read("hooks/push_guard.py") not in (GUARD_HEAD, ""):
                    seen = True
                    break
                time.sleep(0.1)
            p.terminate()
            self.assertEqual(p.wait(timeout=20), 128 + 15)
            self.assertTrue(seen, "no mutant was ever written, so the restore was not tested")
            self.assertEqual(r.read("hooks/push_guard.py"), GUARD_HEAD)
        finally:
            r.close()

    def test_a_tested_branch_kills_its_mutants(self):
        r = Repo(STRONG_TEST)
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", "auto")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            got = rows(p.stdout)
            self.assertGreaterEqual(len(got), 5, p.stdout)
            self.assertEqual(set(got.values()), {"killed"}, p.stdout)
            self.assertIn("- %d killed, 0 survived, 0 untriaged in guard files" % len(got), p.stdout)
        finally:
            r.close()

    def test_failing_tests_stop_the_run(self):
        r = Repo("\n\nclass Broken(unittest.TestCase):\n    def test_x(self):\n        self.fail('x')\n")
        try:
            p = r.run("mutate.py", "--base", r.base, "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
            self.assertIn("fail without any mutant", p.stderr)
        finally:
            r.close()

    def test_the_summary_file_gets_the_output_and_the_exit_code_stays(self):
        r = Repo("")
        try:
            p = r.run("mutate.py", "--base", r.base, "--summary", "summary.md", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("untriaged in guard files", r.read("summary.md"))
            self.assertIn("**Mutants**", r.read("summary.md"))
        finally:
            r.close()

    def test_guard_only_skips_a_file_that_is_not_a_guard(self):
        util = "def size(x):\n    if x > 10:\n        return 2\n    return 0\n"
        r = Repo(base={"hooks/push_guard.py": GUARD_BASE, "lib/util.py": "X = 1\n", "tests/test_x.py": NOOP_TEST},
                 head={"hooks/push_guard.py": GUARD_HEAD, "lib/util.py": util})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--guard-only", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            got = rows(p.stdout)
            self.assertTrue(got)
            self.assertEqual({k.split(":")[0] for k in got}, {"hooks/push_guard.py"}, p.stdout)
            self.assertIn("- lib/util.py: not a guard file, skipped (--guard-only)", p.stdout)
        finally:
            r.close()

    def test_a_budget_used_up_on_a_guard_mutant_fails_closed(self):
        r = Repo("")
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "3", "--budget", "0", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            got = rows(p.stdout)
            self.assertEqual(len(got), 3, p.stdout)
            self.assertEqual(set(got.values()), {"not judged (the budget of 0s is used up; guard file: fails closed)"})
            self.assertIn("- budget: 3 guard mutant(s) not judged, 0 not sampled", p.stdout)
        finally:
            r.close()

    def test_a_budget_used_up_on_other_files_only_reports(self):
        util = "def size(x):\n    if x > 10:\n        return 2\n    return 0\n"
        r = Repo(base={"lib/util.py": "X = 1\n", "tests/test_x.py": NOOP_TEST}, head={"lib/util.py": util})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "3", "--budget", "0", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            got = rows(p.stdout)
            self.assertEqual(len(got), 3, p.stdout)
            self.assertEqual(set(got.values()), {"not sampled (the budget of 0s is used up)"})
            self.assertIn("- budget: 0 guard mutant(s) not judged, 3 not sampled", p.stdout)
        finally:
            r.close()

    def test_guard_files_run_first_within_the_budget(self):
        util = "def size(x):\n    if x > 10:\n        return 2\n    return 0\n"
        r = Repo(base={"a/util.py": "X = 1\n", "z_guard.py": GUARD_BASE, "tests/test_x.py": NOOP_TEST},
                 head={"a/util.py": util, "z_guard.py": GUARD_HEAD})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "2", "--", *self.UNITTEST)
            order = [k.split(":")[0] for k in rows(p.stdout)]
            self.assertEqual(order, ["z_guard.py", "z_guard.py", "a/util.py", "a/util.py"], p.stdout)
        finally:
            r.close()

    def test_a_quoted_or_spaced_guard_path_is_mutated(self):
        names = ["hooks/gr\u00fc\u00dfe.py", "hooks/my guard.py"]
        r = Repo(base={**{n: GUARD_BASE for n in names}, "tests/test_x.py": NOOP_TEST},
                 head={n: GUARD_HEAD for n in names})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "2", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertEqual(sorted({k.rsplit(":", 2)[0] for k in rows(p.stdout)}), sorted(names), p.stdout)
        finally:
            r.close()

    def test_an_operator_on_a_continuation_line_is_mutated(self):
        base = 'def allowed(cmd):\n    return not ("push" in cmd and\n                "main" in cmd)\n'
        head = base.replace('"main" in cmd)', '"main" in cmd.split())')
        r = Repo(base={"hooks/push_guard.py": base, "tests/test_x.py": NOOP_TEST}, head={"hooks/push_guard.py": head})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", *self.UNITTEST)
            kinds = {k.split(" ")[1] for k in rows(p.stdout) if k.startswith("hooks/push_guard.py:2:")}
            self.assertEqual(kinds, {"ret", "not", "boolop"}, p.stdout)  # nodes that start on line 2, span line 3
        finally:
            r.close()

    def test_a_mutant_that_does_not_round_trip_is_skipped(self):
        m = load(self, "mutate.py")
        src = 'X = f"{1=}"\n'  # the debug text "1=" would change with the value, so the splice gives another tree
        tree = ast.parse(src)
        idx = next(i for i, (kind, _, _) in enumerate(m.sites(tree)) if kind == "int")
        self.assertIsNone(m.mutant(src, tree, idx))
        r = Repo(base={"hooks/push_guard.py": GUARD_BASE, "tests/test_x.py": NOOP_TEST},
                 head={"hooks/push_guard.py": GUARD_BASE + src})
        try:
            p = r.run("mutate.py", "--base", r.base, "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertEqual(list(rows(p.stdout).values()), ["skipped (the mutant does not parse back or compile)"])
        finally:
            r.close()

    def test_a_budget_cut_mid_run_is_never_a_kill(self):
        r = Repo("")
        try:
            r.write("slow.py", "import time\nif open('hooks/push_guard.py').read() != %r:\n    time.sleep(30)\n"
                    % GUARD_HEAD)
            p = r.run("mutate.py", "--base", r.base, "--per-file", "1", "--budget", "3", "--", sys.executable, "slow.py")
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertEqual(list(rows(p.stdout).values()),
                             ["not judged (the budget of 3s is used up; guard file: fails closed)"], p.stdout)
        finally:
            r.close()

    def test_guard_files_get_the_budget_before_other_files(self):
        util = "def size(x):\n    if x > 10:\n        return 2\n    return 0\n"
        r = Repo(base={"a/util.py": "X = 1\n", "z_guard.py": GUARD_BASE, "tests/test_x.py": NOOP_TEST},
                 head={"a/util.py": util, "z_guard.py": GUARD_HEAD})
        try:
            r.write("slow.py", "import sys, time\nif open('z_guard.py').read() != %r or open('a/util.py').read() != %r:\n"
                    "    time.sleep(3)\n    sys.exit(1)\n" % (GUARD_HEAD, util))
            p = r.run("mutate.py", "--base", r.base, "--per-file", "1", "--budget", "6", "--", sys.executable, "slow.py")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            got = rows(p.stdout)
            self.assertEqual([v for k, v in got.items() if k.startswith("z_guard.py")], ["killed"], p.stdout)
            self.assertEqual([v for k, v in got.items() if k.startswith("a/util.py")],
                             ["not sampled (the budget of 6s is used up)"], p.stdout)
        finally:
            r.close()


class Workflow(unittest.TestCase):
    def mutants_job(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertIn("  mutants:", lines)
        start = lines.index("  mutants:") + 1
        end = next((i for i in range(start, len(lines)) if lines[i][:3].strip() and not lines[i].startswith("   ")),
                   len(lines))
        return lines[start:end]

    def test_the_mutants_job_reports_without_a_pipe(self):
        """A pipe into tee would hide the verifier's exit code (no pipefail), so the job could never fail."""
        job = self.mutants_job()
        runs = [l for l in job if l.strip().startswith("run: ")]
        self.assertEqual(len(runs), 2, job)
        for l in runs:
            self.assertNotIn("|", l)
            self.assertIn('--summary "$GITHUB_STEP_SUMMARY"', l)

    def test_the_mutants_job_gates_guard_files_within_a_budget(self):
        job = self.mutants_job()
        self.assertIn("    timeout-minutes: 15", job)
        run = [l for l in job if "skills/verify/mutate.py" in l]
        self.assertEqual(len(run), 1, job)
        self.assertIn(" --guard-only --budget 600 ", run[0])
        self.assertTrue(run[0].endswith(" -- auto"), run[0])

    def test_the_mutants_job_reads_only(self):
        job = self.mutants_job()
        i = job.index("    permissions:")
        self.assertEqual(job[i + 1].strip(), "contents: read")
        self.assertNotIn("secrets.", "\n".join(job))
        self.assertIn("    if: github.event_name == 'pull_request'", job)
        self.assertIn("        shell: bash", job)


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
