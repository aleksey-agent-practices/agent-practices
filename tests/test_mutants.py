"""skills/verify/mutate.py, red-on-base.py and evidence.py --needs-mutants, on throwaway git repos (retro #2).

The tools are loaded inside each test, never at import time, so on a base without them every test here fails an
assertion (red on base) instead of erroring.
"""
import ast
import contextlib
import io
from unittest.mock import patch
import importlib.util
import os
import py_compile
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
# Kills every mutant of GUARD_HEAD's new lines: both halves of the and, the exact False, and the plain case.
STRONG_TEST = textwrap.dedent('''\


    class Strong(unittest.TestCase):
        def test_all(self):
            self.assertIs(push_guard.allowed('git push origin main'), False)
            self.assertIs(push_guard.allowed('git push origin dev'), True)
            self.assertIs(push_guard.allowed('main'), True)
    ''')
NOOP_TEST = "import unittest\n\n\nclass Noop(unittest.TestCase):\n    def test_nothing(self):\n        pass\n"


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


class ComparisonAndMutation(unittest.TestCase):
    """Fast checks of result handling before the end-to-end git fixtures."""

    def test_comparison(self):
        m = load(self, "red-on-base.py")
        with patch.object(m, "git", return_value="A\0tests/test_added.py\0M\0tests/test_edit.py\0"):
            self.assertEqual(m.changed_test_files("base"),
                             [("tests/test_added.py", None), ("tests/test_edit.py", "tests/test_edit.py")])
        with patch.object(m, "outcome", side_effect=["pass", "fail", "fail"]):
            self.assertEqual(m.compare("base", "path", "name", 10), "red on base, passes on head")
            self.assertIn("fail on head", m.compare("base", "path", "name", 10))

    def test_comparison_report(self):
        r = Repo(RED_TEST + GREEN_TEST)
        self.addCleanup(r.close)
        p = r.run("red-on-base.py", "--base", r.base)
        self.assertIn("New.test_push_main` | red on base, passes on head", p.stdout)
        self.assertIn("Green.test_ls_again` | GREEN on base", p.stdout)

    def test_result_validation(self):
        m = load(self, "mutate.py")
        with tempfile.NamedTemporaryFile(mode="w") as f:
            for data in ("", "broken", "[]", "{}", '[["x","pass"],["x","error"]]', '[["x","other"]]'):
                f.seek(0)
                f.truncate()
                f.write(data)
                f.flush()
                with self.assertRaises(m.NotJudged):
                    m.read_results(f.name)
        baseline = {"a": "pass", "b": "skip"}
        for observed in ({"b": "error"}, {"c": "fail"}, {"a": "pass"}, {"a": "skip", "b": "skip"}):
            with self.assertRaises(m.NotJudged):
                m.killed_by(baseline, observed)
        self.assertEqual(m.killed_by(baseline, {"a": "error"}), "a")
        self.assertIsNone(m.killed_by(baseline, baseline))

    def test_no_shared_baseline(self):
        m = load(self, "mutate.py")
        with tempfile.TemporaryDirectory() as d, contextlib.chdir(d), patch.object(m.signal, "signal"):
            os.mkdir("hooks")
            paths = {"hooks/check.py": {1}, "hooks/check2.py": {1}}
            for path in paths:
                with open(path, "w") as f:
                    f.write("flag = True\n")
            with patch.object(m, "changed_lines", return_value=paths), \
                    patch.object(m, "run_tests", return_value={"t": "pass"}) as run, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(m.main(["--base", "base", "--seed", "a:b", "--", "auto"]), 1)
                self.assertEqual([call.args[2] for call in run.call_args_list if call.args[3] is None], list(paths))
                self.assertEqual(run.call_count, 6)


class ComparisonEdgeCases(unittest.TestCase):
    def repo(self, **kwargs):
        r = Repo(**kwargs)
        self.addCleanup(r.close)
        return r

    def test_guard_under_symlinked_directory(self):
        path = "hooks/nested/check.py"
        r = self.repo(base={path: "flag = False\n"}, head={path: "flag = True\n"})
        with contextlib.chdir(r.d):
            os.rename("hooks/nested", "real")
            os.symlink("../real", "hooks/nested")
            self.assertFalse(os.path.islink(path))
            self.assertEqual(load(self, "mutate.py").changed_lines(r.base)[path], "symlink")

    def test_one_failed_baseline_counts_once(self):
        r = self.repo(base={"hooks/policy.py": "# before\n"},
                      head={"hooks/policy.py": "a = True\nb = False\n",
                            "tests/test_policy.py": NOOP_TEST.replace("pass", "self.fail()")})
        p = r.run("mutate.py", "--base", r.base, "--guard-only", "--", "auto")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("baseline tests fail", p.stdout)
        self.assertIn("0 killed, 0 survived, 1 guard failures", p.stdout)
        self.assertIn("2 not judged, 0 not sampled", p.stdout)

    def test_deleted_test_is_not_selected(self):
        r = self.repo(base={"tests/test_removed.py": NOOP_TEST}, head={"tests/test_removed.py": None})
        with contextlib.chdir(r.d):
            self.assertEqual(load(self, "red-on-base.py").changed_test_files(r.base), [])

    def test_test_prefix_and_python_suffix_are_both_required(self):
        r = self.repo(head={"tests/helper.py": NOOP_TEST, "tests/test_notes.txt": NOOP_TEST,
                            "tests/test_valid.py": NOOP_TEST})
        with contextlib.chdir(r.d):
            self.assertEqual(load(self, "red-on-base.py").changed_test_files(r.base),
                             [("tests/test_valid.py", None)])

    def test_test_output_cannot_override_runner_result(self):
        noisy = NOOP_TEST.replace("pass", r"print('\nRESULT fail')")
        r = self.repo(head={"tests/test_noisy.py": noisy})
        p = r.run("red-on-base.py", "--base", r.base)
        self.assertIn("Noop.test_nothing` | GREEN on base, passes on head", p.stdout)

    def test_first_test_directory_on_head(self):
        r = self.repo(base={"README.md": "before\n"}, head={"tests/test_first.py": NOOP_TEST})
        p = r.run("red-on-base.py", "--base", r.base)
        self.assertIn("tests/test_first.py::Noop.test_nothing` | GREEN on base, passes on head", p.stdout)


class RedOnBase(unittest.TestCase):
    def check(self, test_head="", *args, **repo):
        r = Repo(test_head, **repo)
        try:
            return r.run("red-on-base.py", "--base", r.base, *args)
        finally:
            r.close()

    def test_report_only_names_red_tests(self):
        broken = GREEN_TEST.replace("Green", "Broken").replace("ls -la", "git push main")
        p = self.check(RED_TEST + GREEN_TEST + broken)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("report only, not a gate", p.stdout)
        self.assertIn("New.test_push_main` | red on base, passes on head |", p.stdout)
        self.assertIn("Green.test_ls_again` | GREEN on base", p.stdout)
        self.assertIn("Broken.test_ls_again` | CANNOT JUDGE: fail on head", p.stdout)

    def test_report_errors_do_not_gate(self):
        p = self.check(RED_TEST, "--base", "missing-ref")
        self.assertEqual(p.returncode, 0)
        self.assertIn("unavailable", p.stdout)
        p = self.check(RED_TEST, "--summary", ".")
        self.assertEqual(p.returncode, 0)
        self.assertIn("summary", p.stderr)

    def test_failure_with_teardown_error_is_inconclusive(self):
        test = RED_TEST + "    def tearDown(self):\n        if push_guard.allowed('git push main'): raise ValueError()\n"
        self.assertIn("CANNOT JUDGE: error on base", self.check(test).stdout)

    def test_base_error_is_reported(self):
        p = self.check(RED_TEST.replace("self.assertFalse(push_guard.allowed('git push origin main'))",
                                       "if push_guard.allowed('git push origin main'): raise ValueError()"))
        self.assertEqual(p.returncode, 0)
        self.assertIn("CANNOT JUDGE: error on base", p.stdout)

    def test_an_unchanged_test_is_not_rerun(self):
        p = self.check(RED_TEST)
        self.assertIn("1 new or changed test(s)", p.stdout)
        self.assertNotIn("Old.test_ls", p.stdout)

    def test_a_changed_method_is_checked(self):
        changed = TEST_BASE.replace("allowed('ls')", "allowed('ls -l')")
        p = self.check(head={"hooks/push_guard.py": GUARD_HEAD, "tests/test_push_guard.py": changed})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Old.test_ls` | GREEN on base", p.stdout)

    def test_no_test_change_is_ok(self):
        p = self.check(head={"hooks/push_guard.py": GUARD_HEAD})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("0 new or changed test(s)", p.stdout)
        self.assertIn("report only, not a gate", p.stdout)

    def test_a_brand_new_test_file_is_checked(self):
        p = self.check(head={"hooks/push_guard.py": GUARD_HEAD,
                             "tests/test_fresh.py": TEST_BASE.split("\n\nclass Old")[0] + GREEN_TEST})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("tests/test_fresh.py::Green.test_ls_again` | GREEN on base", p.stdout)

    def test_a_renamed_test_file_is_checked(self):
        p = self.check(renames=[("tests/test_push_guard.py", "tests/test_moved.py")],
                       head={"tests/test_moved.py": TEST_BASE + GREEN_TEST})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("tests/test_moved.py::Green.test_ls_again` | GREEN on base", p.stdout)
        self.assertNotIn("Old.test_ls", p.stdout)  # unchanged against its old path

    def test_a_path_with_a_space_is_checked(self):
        spaced = "import os\nimport unittest\n\n\nclass Spaced(unittest.TestCase):\n    def test_here(self):\n        self.assertTrue(os.path.isfile('hooks/push_guard.py'))\n"
        p = self.check(head={"tests/my dir/test_spaced.py": spaced})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("tests/my dir/test_spaced.py::Spaced.test_here` | GREEN on base", p.stdout)

    def test_tests_run_from_the_repo_root(self):
        root = "\n\nclass Root(unittest.TestCase):\n    def test_root(self):\n        self.assertTrue(os.path.isfile(os.path.join('hooks', 'push_guard.py')))\n"
        p = self.check(root)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Root.test_root` | GREEN on base", p.stdout)

    def test_a_failing_subtest_is_red(self):
        sub = ("\n\nclass Sub(unittest.TestCase):\n    def test_cases(self):\n        for c in ('git push origin main',):\n"
               "            with self.subTest(c=c):\n                self.assertFalse(push_guard.allowed(c))\n")
        p = self.check(sub)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Sub.test_cases` | red on base, passes on head |", p.stdout)

    def test_a_skip_on_head_cannot_be_judged(self):
        skip = "\n\nclass Skips(unittest.TestCase):\n    @unittest.skipUnless(hasattr(push_guard, 'NEW'), 'needs the new code')\n    def test_new(self):\n        self.assertTrue(push_guard.NEW)\n"
        p = self.check(skip)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Skips.test_new` | CANNOT JUDGE: skipped on head", p.stdout)

    def test_a_timeout_cannot_be_judged(self):
        slow = "\n\nclass Slow(unittest.TestCase):\n    def test_slow(self):\n        import time\n        time.sleep(30)\n"
        p = self.check(slow, "--timeout", "2")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("Slow.test_slow` | CANNOT JUDGE: timeout after 2s", p.stdout)

    def test_an_unparsable_test_file_cannot_be_judged(self):
        p = self.check(head={"tests/test_broken.py": "def (:\n"})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("tests/test_broken.py` | CANNOT JUDGE: the file does not parse", p.stdout)

    def test_the_summary_file_gets_the_output_and_the_exit_code_stays(self):
        r = Repo(RED_TEST + GREEN_TEST)
        try:
            p = r.run("red-on-base.py", "--base", r.base, "--summary", "summary.md")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            summary = r.read("summary.md")
            self.assertIn("Green.test_ls_again` | GREEN on base", summary)
            self.assertIn("report only, not a gate", summary)
        finally:
            r.close()


RESULT = """import json, os
with open(os.environ["MUTATION_RESULTS"], "w") as f:
    json.dump([["fixture", "pass"]], f)
"""


class RoundSeven(unittest.TestCase):
    """Review round 6 of the mutation PR: the narrow round under the weak-tests threat model (docs/mutate.md)."""

    def test_usage_errors_exit_two(self):
        # mutate.py:360 (no test command) and :346 (no --base) were survivors: no test ran the CLI without them.
        r = Repo()
        self.addCleanup(r.close)
        p = r.run("mutate.py", "--base", r.base)
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("give the test command", p.stderr)
        p = r.run("mutate.py", "--base", r.base, "--")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        p = r.run("mutate.py", "--", "auto")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        self.assertIn("--base", p.stderr)

    def test_a_load_error_is_a_kill_only_for_a_module_that_passed_on_the_baseline(self):
        m = load(self, "mutate.py")
        with tempfile.NamedTemporaryFile(mode="w") as f:
            f.write('[["unittest.loader._FailedTest.tests.test_g", "load-error"]]')
            f.flush()
            self.assertEqual(m.read_results(f.name), {"unittest.loader._FailedTest.tests.test_g": "load-error"})
        broken = {"unittest.loader._FailedTest.tests.test_g": "load-error"}
        self.assertEqual(m.killed_by({"tests.test_g.T.test_a": "pass"}, broken),
                         "unittest.loader._FailedTest.tests.test_g")
        self.assertEqual(m.killed_by({"tests.test_g.T.test_a": "pass"}, {"unittest.loader._FailedTest.test_g": "load-error"}),
                         "unittest.loader._FailedTest.test_g")
        for baseline in ({"tests.test_g.T.test_a": "skip"}, {"tests.test_other.T.test_a": "pass"},
                         {"tests.test_gx.T.test_a": "pass"}, {"test_g": "pass"}):
            with self.subTest(baseline=baseline), self.assertRaises(m.NotJudged):
                m.killed_by(baseline, broken)
        with self.assertRaises(m.NotJudged):
            m.killed_by({"x": "pass"}, {"unittest.loader.other": "load-error"})

    def test_a_mutant_that_breaks_the_import_is_killed(self):
        # mutate.py:220: a mutant that made the guard's module raise at import made the test module a _FailedTest;
        # that was "not judged", so a guard with module-level checks could never pass the gate.
        guard = ('MODE = "strict"\nif MODE != "strict":\n    raise ImportError("bad mode")\n\n\n'
                 'def allowed(cmd):\n    return True\n')
        r = Repo(head={"hooks/push_guard.py": guard, "tests/test_push_guard.py": TEST_BASE})
        self.addCleanup(r.close)
        p = r.run("mutate.py", "--base", r.base, "--guard-only", "--", "auto")
        self.assertIn("hooks/push_guard.py:2:", p.stdout)
        line = [l for l in p.stdout.splitlines() if "hooks/push_guard.py:2:" in l][0]
        self.assertTrue(line.endswith(": killed"), p.stdout + p.stderr)
        self.assertNotIn("not judged (", p.stdout)

    def test_each_run_gets_a_fresh_home_and_temporary_directory(self):
        # mutate.py:301: runs inherited HOME and TMPDIR, so state one run left there reached the next run.
        test = ("import os, tempfile, unittest\n\n\nclass State(unittest.TestCase):\n"
                "    def test_no_state_from_an_earlier_run(self):\n"
                "        for where in (os.environ['HOME'], tempfile.gettempdir(), os.environ.get('XDG_CACHE_HOME', '')):\n"
                "            if where:\n"
                "                marker = os.path.join(where, 'mutants-marker')\n"
                "                self.assertFalse(os.path.exists(marker), where)\n"
                "                open(marker, 'w').close()\n")
        r = Repo(head={"hooks/push_guard.py": GUARD_HEAD, "tests/test_push_guard.py": TEST_BASE + RED_TEST,
                       "tests/test_state.py": test})
        self.addCleanup(r.close)
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as tmp:
            env = {**ENV, "HOME": home, "TMPDIR": tmp, "XDG_CACHE_HOME": os.path.join(home, ".cache")}
            p = subprocess.run([sys.executable, "-I", os.path.join(VERIFY, "mutate.py"), "--base", r.base,
                                "--guard-only", "--", sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                               cwd=r.d, env=env, capture_output=True, text=True, timeout=300)
            self.assertIn("canary survived", p.stdout, p.stdout + p.stderr)
            self.assertNotIn("not judged (", p.stdout)
            self.assertEqual(os.listdir(home), [])
            self.assertEqual(os.listdir(tmp), [])


class GuardOutcomes(unittest.TestCase):
    def repo(self, path, text):
        r = Repo(base={path: "a = False\n"}, head={path: text})
        self.addCleanup(r.close)
        return r

    def reject(self, r, label, cmd=(sys.executable, "-c", RESULT), *flags):
        p = r.run("mutate.py", "--base", r.base, "--guard-only", *flags, "--", *cmd)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn(label, p.stdout)
        self.assertIn("0 killed", p.stdout)
        return p.stdout

    def test_test_named(self):
        self.reject(self.repo("hooks/test_hook.py", "a = True\n"), "test-named")

    def test_guard_under_tests(self):
        self.reject(self.repo("tests/guard.py", "a = True\n"), "test-named")

    def test_renamed_out_of_guard(self):
        r = Repo(base={"hooks/a.py": "a = True\n"}, head={}, renames=[("hooks/a.py", "src/a.py")])
        self.addCleanup(r.close)
        self.assertIn("hooks/a.py", self.reject(r, "missing"))

    def test_bad_revision(self):
        r = self.repo("hooks/a.py", "a = True\n")
        p = r.run("mutate.py", "--base", "unknown-ref", "--", "auto")
        self.assertEqual(p.returncode, 2)
        self.assertIn("git diff failed", p.stderr)

    def test_non_python(self):
        self.reject(self.repo("hooks/pre-commit", "exit 0\n"), "non-Python")

    def test_symlink(self):
        r = self.repo("hooks/link.py", "x = True\n")
        r.write("target", "flag = True\n")
        link = os.path.join(r.d, "hooks/link.py")
        os.unlink(link)
        os.symlink("../target", link)
        r.git("add", "-A")
        r.git("commit", "-qm", "link")
        self.reject(r, "symlink")
        self.assertEqual(os.readlink(link), "../target")
        self.assertEqual(r.read("target"), "flag = True\n")

    def test_missing(self):
        self.reject(self.repo("hooks/gone.py", None), "missing")

    def test_binary(self):
        self.reject(self.repo("hooks/test_blob.py", "a = True\x00"), "binary")

    def test_unparsable(self):
        self.reject(self.repo("hooks/bad.py", "return 1\n"), "not parsable")

    def test_cr(self):
        self.assertIn(r"hooks/a\rb.py", self.reject(self.repo("hooks/a\rb.py", "a = True\n"), "unsafe name"))

    def test_odd_byte(self):
        self.assertIn(r"hooks/a\xff.py", self.reject(self.repo(os.fsdecode(b"hooks/a\xff.py"), "a = True\n"),
                                                    "unsafe name"))

    def test_no_sites(self):
        self.reject(self.repo("hooks/empty.py", "# comment\n"), "no mutation site")

    def test_skipped(self):
        self.reject(self.repo("hooks/skip.py", 'x = f"{1=}"\n'), "skipped")

    def test_skipped_and_surviving(self):
        output = self.reject(self.repo("hooks/mix.py", 'x = f"{1=}"\ny = True\n'), "skipped")
        self.assertIn("1 survived, 2 guard failures", output)

    def runner(self, action, label):
        r = self.repo("hooks/check.py", "a = True\n")
        cmd = (sys.executable, "-c", "import os, sys, time\nif 'False' in open('hooks/check.py').read():\n    "
               + action + "\n" + RESULT)
        self.reject(r, label, cmd, "--timeout", "2")
        self.assertEqual(r.read("hooks/check.py"), "a = True\n")

    def test_timeout(self):
        self.runner("time.sleep(20)", "timeout")

    def test_signal(self):
        self.runner("os.kill(os.getpid(), 15)", "signal 15")

    def test_exit_two(self):
        self.runner("sys.exit(2)", "exit 2")

    def test_unusable_suites(self):
        for text in ("", "raise ImportError()", "import unittest\nclass Case(unittest.TestCase):\n"
                     "    @unittest.expectedFailure\n    def test_x(self): pass\n"):
            r = self.repo("hooks/policy.py", "a = True\n")
            r.write("tests/test_policy.py", text)
            self.reject(r, "not judged", ("auto",))

    def test_import_error_before_test(self):
        # Since round 7 a mutant that breaks the import is a kill (mutate.py:220). A test that only imports the
        # guard still fails the gate: the mutants inside its functions survive.
        r = self.repo("hooks/policy.py", "if False: raise ImportError()\n\n\ndef allowed(cmd):\n    return cmd != 'x'\n")
        r.write("tests/test_policy.py", "from hooks import policy\n" + NOOP_TEST)
        r.git("add", "-A")
        r.git("commit", "-qm", "test")
        p = r.run("mutate.py", "--base", r.base, "--guard-only", "--", "auto")
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("`hooks/policy.py:1:1` if: killed", p.stdout)
        self.assertIn("survived (guard file)", p.stdout)
        self.assertNotIn("not judged (", p.stdout)

    def test_baseline_budget(self):
        r = self.repo("hooks/check.py", "a = True\n")
        self.reject(r, "baseline budget exhausted", (sys.executable, "-c", "import time; time.sleep(3)"), "--budget", "1")

    def test_base_runner_and_patterns(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml")) as f:
            job = f.read().split("  mutants:\n")[1].split("\n  tests:")[0]
        self.assertIn("ref: ${{ github.event.pull_request.base.sha }}\n          path: base", job)
        self.assertIn("ref: ${{ github.event.pull_request.head.sha }}\n          path: head", job)
        self.assertIn("working-directory: head", job)
        run = next(line.strip() for line in job.splitlines() if "python3 -I ../base/skills/verify/mutate.py" in line)
        r = self.repo("hooks/policy.py", "flag = True\n")
        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "base")
            os.makedirs(os.path.join(base, "skills/verify"))
            os.makedirs(os.path.join(base, "scripts"))
            shutil.copy(os.path.join(VERIFY, "mutate.py"), os.path.join(base, "skills/verify"))
            with open(os.path.join(base, "scripts/ledger-lint.py"), "w") as f:
                f.write("GUARDED = ['hooks/*']\n")
            r.write("scripts/ledger-lint.py", "GUARDED = []\n")
            r.write("skills/verify/mutate.py", "raise SystemExit(0)\n")
            r.write("tests/test_x.py", NOOP_TEST)
            head = os.path.join(d, "head")
            shutil.copytree(r.d, head)
            env = dict(ENV, BASE_SHA=r.base, HEAD_SHA=r.git("rev-parse", "HEAD").strip(), GITHUB_STEP_SUMMARY=os.path.join(d, "summary"))
            p = subprocess.run(["bash", "-ec", run], cwd=head, env=env, text=True, capture_output=True)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("hooks/policy.py", p.stdout)
            self.assertIn("survived (guard file)", p.stdout)

    def test_report_wrapper(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml")) as f:
            wrapper = f.read().split("name: Red on base (report only, not a gate)")[1].split("run: >-")[1].split("\n\n")[0]
        script = " ".join(line.strip() for line in wrapper.splitlines())
        self.assertIn("timeout --kill-after=5s 240s", script)
        with tempfile.TemporaryDirectory() as d:
            for code in (0, 1, 2, 124):
                env = dict(ENV, GITHUB_STEP_SUMMARY=os.path.join(d, "summary"))
                p = subprocess.run(["bash", "-ec", "timeout() { return %d; }\n" % code + script], cwd=d, env=env)
                self.assertEqual(p.returncode, 2 if code == 2 else 0)


class GuardSample(unittest.TestCase):
    def test_auto_finds_the_matching_module(self):
        r = Repo(base={"hooks/policy.py": "enabled = False\n"},
                 head={"hooks/policy.py": "enabled = True\n",
                       "tests/test_policy.py": "import unittest\nfrom hooks import policy\n"
                       "class Policy(unittest.TestCase):\n    def test_enabled(self):\n"
                       "        self.assertTrue(policy.enabled)\n",
                       "tests/test_other.py": "raise AssertionError('unrelated module')\n"})
        self.addCleanup(r.close)
        p = r.run("mutate.py", "--base", r.base, "--guard-only", "--", "auto")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("1 killed, 0 survived", p.stdout)


class Mutate(unittest.TestCase):
    UNITTEST = (sys.executable, "-m", "unittest", "discover", "-s", "tests")

    def test_guard_survivor_fails_without_triage(self):
        r = Repo(head={"skills/verify/check.py": "enabled = True\n"})
        self.addCleanup(r.close)
        args = ("--base", r.base, "--guard-only")
        p = r.run("mutate.py", *args, "--", *self.UNITTEST)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("skills/verify/check.py:1:11` bool: survived (guard file)", p.stdout)
        p = r.run("mutate.py", *args, "--triage", "exceptions", "--", *self.UNITTEST)
        self.assertEqual(p.returncode, 2)
        self.assertIn("unrecognized arguments", p.stderr)

    def test_binary_guard_fails_closed(self):
        r = Repo(head={"hooks/binary.py": "x = 1\x00\n"})
        self.addCleanup(r.close)
        p = r.run("mutate.py", "--base", r.base, "--guard-only", "--", *self.UNITTEST)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        self.assertIn("hooks/binary.py", p.stdout)
        self.assertIn("fails closed", p.stdout)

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
            self.assertIn("0 guard failures", p.stdout)
            self.assertIn("0 not judged, 0 not sampled", p.stdout)
        finally:
            r.close()

    def test_a_guard_named_file_outside_hooks_fails(self):
        r = Repo(base={"scripts/push_guard.py": GUARD_BASE, "tests/test_x.py": NOOP_TEST},
                 head={"scripts/push_guard.py": GUARD_HEAD})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("survived (guard file)", rows(p.stdout).values())
        finally:
            r.close()

    def test_ledger_guards(self):
        m = load(self, "mutate.py")
        self.assertTrue(m.is_guard("hooks/anything.py"))
        self.assertTrue(m.is_guard("scripts/push_guard.py"))
        for path in ("guard.py", "guard/sub/x.py", "scripts/privacy-gate.py", "scripts/practice-claims.py",
                     "scripts/ledger-lint.py", "skills/verify/check.py"):
            self.assertTrue(m.is_guard(path), path)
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

    def test_non_unittest_exit_one_is_not_a_kill(self):
        r = Repo("")
        self.addCleanup(r.close)
        p = r.run("mutate.py", "--base", r.base, "--", sys.executable, "-c", "raise SystemExit(1)")
        self.assertEqual(p.returncode, 1)
        self.assertIn("not judged", p.stdout)
        self.assertIn("0 killed", p.stdout)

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
                ''') + RESULT)
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", sys.executable, "probe.py")
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)  # every mutant survives the probe, none is stale
            self.assertTrue(rows(p.stdout))
            self.assertEqual({v.split(" ")[0] for v in rows(p.stdout).values()}, {"survived"})
        finally:
            r.close()

    def test_a_killed_run_restores_the_file(self):
        r = Repo(RED_TEST)
        try:
            marker = os.path.join(r.d, "started")
            r.write("slow.py", "import time\nif open('hooks/push_guard.py').read().strip() not in (%r, %r):\n"
                    "    open(%r, 'w').close()\n    time.sleep(30)\n" % (GUARD_HEAD.strip(), GUARD_HEAD.strip() + "\n\npass", marker) + RESULT)
            p = subprocess.Popen([sys.executable, "-I", os.path.join(VERIFY, "mutate.py"), "--base", r.base,
                                  "--", sys.executable, "slow.py"], cwd=r.d, env=ENV, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            deadline = time.time() + 20
            while time.time() < deadline and not os.path.exists(marker):
                self.assertEqual(r.read("hooks/push_guard.py"), GUARD_HEAD)
                time.sleep(0.1)
            seen = os.path.exists(marker)
            p.terminate()
            self.assertEqual(p.wait(timeout=20), 128 + 15)
            self.assertTrue(seen, "no mutant was ever written, so the restore was not tested")
            self.assertEqual(r.read("hooks/push_guard.py"), GUARD_HEAD)
        finally:
            r.close()

    def test_a_tested_branch_kills_its_mutants(self):
        # Only the hook changes. A changed test_push_guard.py itself matches *guard*.
        r = Repo(base={"hooks/push_guard.py": GUARD_BASE, "tests/test_push_guard.py": TEST_BASE + STRONG_TEST},
                 head={"hooks/push_guard.py": GUARD_HEAD})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "20", "--", "auto")
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            got = rows(p.stdout)
            self.assertGreaterEqual(len(got), 5, p.stdout)
            self.assertEqual(set(got.values()), {"killed"}, p.stdout)
            self.assertIn("- %d killed, 0 survived, 0 guard failures" % len(got), p.stdout)
        finally:
            r.close()

    def test_failing_tests_stop_the_run(self):
        r = Repo("\n\nclass Broken(unittest.TestCase):\n    def test_x(self):\n        self.fail('x')\n")
        try:
            p = r.run("mutate.py", "--base", r.base, "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("fail without any mutant", p.stdout)
        finally:
            r.close()

    def test_the_summary_file_gets_the_output_and_the_exit_code_stays(self):
        r = Repo("")
        try:
            p = r.run("mutate.py", "--base", r.base, "--summary", "summary.md", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertIn("guard failures", r.read("summary.md"))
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
            self.assertIn("baseline budget exhausted", p.stdout)
            self.assertIn("3 not judged, 0 not sampled", p.stdout)
        finally:
            r.close()

    def test_a_budget_used_up_on_other_files_only_reports(self):
        util = "def size(x):\n    if x > 10:\n        return 2\n    return 0\n"
        r = Repo(base={"lib/util.py": "X = 1\n", "tests/test_x.py": NOOP_TEST}, head={"lib/util.py": util})
        try:
            p = r.run("mutate.py", "--base", r.base, "--per-file", "3", "--budget", "0", "--", *self.UNITTEST)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertIn("0 not judged, 3 not sampled", p.stdout)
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
            self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
            self.assertEqual(list(rows(p.stdout).values()), ["not judged (skipped (the mutant does not parse back or compile))"])
        finally:
            r.close()

    def test_a_budget_cut_mid_run_is_never_a_kill(self):
        r = Repo(base={"hooks/a.py": "a = False\n"}, head={"hooks/a.py": "a = True\n"})
        self.addCleanup(r.close)
        r.write("slow.py", "import time\nif 'False' in open('hooks/a.py').read(): time.sleep(30)\n" + RESULT)
        p = r.run("mutate.py", "--base", r.base, "--budget", "3", "--", sys.executable, "slow.py")
        self.assertEqual(p.returncode, 1)
        self.assertEqual(list(rows(p.stdout).values()), ["not judged (budget exhausted)"], p.stdout)


class MutationBootstrap(unittest.TestCase):
    TOOL = "skills/verify/mutate.py"
    NOTICE = ("bootstrap: no mutation gate on the base yet; this PR adds it; "
              "later PRs are judged by the base's copy")
    HEAD = "print('head ran')\nraise SystemExit(1)\n"
    BASE = "print('base ran')\nraise SystemExit(7)\n"

    def step(self, base, head, *, remove_checkout=False, bad_ref=False, pinned=False):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml")) as f:
            step = f.read().split("name: Mutation sample on changed lines")[1].split("run: |\n")[1]
        script = textwrap.dedent(step.split("      - name: Red on base")[0])
        files = {"README.md": "fixture\n", "scripts/ledger-lint.py": "# no guard list\n"}
        if base is not None:
            files[self.TOOL] = base
        r = Repo(base=files, head={self.TOOL: head})
        self.addCleanup(r.close)
        with tempfile.TemporaryDirectory() as d:
            checkout = os.path.join(d, "base")
            r.git("worktree", "add", "--detach", checkout, r.base)
            if pinned:
                pin = "89e369eaa6b3fbd6545c1c4d3e5e2218d324faf2"
                self.assertEqual(script.count(pin), 1)
                script = script.replace(pin, r.base)  # substitute the fixture commit only in this test
            if remove_checkout:
                os.unlink(os.path.join(checkout, self.TOOL))
            work = os.path.join(d, "head")
            shutil.copytree(r.d, work)
            summary = os.path.join(d, "summary")
            env = dict(ENV, BASE_SHA="unknown-ref" if bad_ref else r.base, HEAD_SHA=r.git("rev-parse", "HEAD").strip(),
                       GITHUB_STEP_SUMMARY=summary)
            p = subprocess.run(["bash", "-eo", "pipefail", "-c", script], cwd=work, env=env,
                               text=True, capture_output=True, timeout=30)
            if not p.returncode:
                with open(summary) as f:
                    self.assertIn(self.NOTICE, f.read())
            return p

    def test_absent_base_reports_head_failure(self):
        p = self.step(None, self.HEAD, pinned=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("::notice::" + self.NOTICE, p.stdout)
        self.assertIn("head ran", p.stdout)

    def test_base_error_propagates_after_head_replacement(self):
        p = self.step(self.BASE, self.HEAD)
        self.assertEqual(p.returncode, 7, p.stderr)
        self.assertIn("base ran", p.stdout)
        self.assertNotIn("head ran", p.stdout)
        self.assertNotIn(self.NOTICE, p.stdout)

    def test_head_deletion_still_runs_base(self):
        p = self.step(self.BASE, None)
        self.assertEqual(p.returncode, 7, p.stderr)
        self.assertIn("base ran", p.stdout)
        self.assertNotIn(self.NOTICE, p.stdout)

    def test_missing_base_patterns_cannot_bootstrap(self):
        with open(os.path.join(VERIFY, "mutate.py")) as f:
            p = self.step(f.read(), self.HEAD)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("GUARDED", p.stderr)
        self.assertNotIn("head ran", p.stdout)
        self.assertNotIn(self.NOTICE, p.stdout)

    def test_missing_checkout_cannot_bootstrap(self):
        p = self.step(self.BASE, self.HEAD, remove_checkout=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("head ran", p.stdout)
        self.assertNotIn(self.NOTICE, p.stdout)

    def test_tree_lookup_error_cannot_bootstrap(self):
        p = self.step(None, self.HEAD, bad_ref=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("head ran", p.stdout)
        self.assertNotIn(self.NOTICE, p.stdout)


class Verdict(unittest.TestCase):
    def sample(self, source, check):
        test = ("import unittest, os\nfrom pathlib import Path\nclass Check(unittest.TestCase):\n"
                "    def test_flag(self):\n" + textwrap.indent(check, "        ") + "\n")
        r = Repo(base={"hooks/policy.py": "# before\n", "tests/test_policy.py": test},
                 head={"hooks/policy.py": source})
        self.addCleanup(r.close)
        return r.run("mutate.py", "--base", r.base, "--guard-only", "--", "auto")

    def test_mutant_exception_kills(self):
        p = self.sample("enabled = True\n", "from hooks import policy\nif not policy.enabled: raise ValueError()")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("1 killed, 0 survived", p.stdout)

    def test_exit_one_is_not_a_kill(self):
        p = self.sample("import os\nif False: os._exit(1)\n", "from hooks import policy")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("not judged", p.stdout)
        self.assertIn("0 killed", p.stdout)

    def test_neutral_change_detects_source_pin(self):
        p = self.sample("enabled = True\n", "self.assertEqual(Path('hooks/policy.py').read_text(), 'enabled = True\\n')")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("canary", p.stdout)
        self.assertIn("not judged", p.stdout)
        self.assertIn("0 killed", p.stdout)

    def test_state_does_not_cross_runs(self):
        p = self.sample("a = True\nb = True\n", "Path('marker').touch(exist_ok=False)")
        self.assertEqual(p.returncode, 1, p.stdout)
        self.assertIn("0 killed, 2 survived", p.stdout)

    def test_other_base_cannot_bootstrap(self):
        fixture = MutationBootstrap()
        self.addCleanup(fixture.doCleanups)
        p = fixture.step(None, fixture.HEAD)
        self.assertNotEqual(p.returncode, 0)
        self.assertNotIn("head ran", p.stdout)

    def test_sha_seed(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml")) as f:
            job = f.read().split("  mutants:\n")[1].split("\n  tests:")[0]
        self.assertNotIn("pull_request.number", job)
        self.assertIn("HEAD_SHA: ${{ github.event.pull_request.head.sha }}", job)
        self.assertEqual(job.count('--seed "$HEAD_SHA:$BASE_SHA"'), 2)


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
        runs = [l for l in job if "python3 -I " in l]
        self.assertEqual(len(runs), 3, job)
        for l in runs:
            self.assertNotIn("|", l)
            self.assertIn('--summary "$GITHUB_STEP_SUMMARY"', l)

    def test_the_mutants_job_gates_guard_files_within_a_budget(self):
        job = self.mutants_job()
        self.assertIn("    timeout-minutes: 15", job)
        run = [l for l in job if "python3 -I ../base/skills/verify/mutate.py" in l]
        self.assertEqual(len(run), 1, job)
        self.assertIn(" --guard-only --budget 600 ", run[0])
        self.assertNotIn("--triage", run[0])
        self.assertTrue(run[0].endswith(" -- auto"), run[0])

    def test_the_mutants_job_reads_only(self):
        job = self.mutants_job()
        i = job.index("    permissions:")
        self.assertEqual(job[i + 1].strip(), "contents: read")
        self.assertEqual(job.count("          persist-credentials: false"), 2)
        self.assertIn("          fetch-depth: 0", job)
        self.assertNotIn(": write", "\n".join(job))
        self.assertNotIn("id-token", "\n".join(job))
        self.assertNotIn("secrets.", "\n".join(job))
        self.assertIn("    if: github.event_name == 'pull_request'", job)
        self.assertIn("        shell: bash", job)


class EvidenceNeedsMutants(unittest.TestCase):
    BODY = "## Evidence\nCommit: abc1234\n```\nOK\n```\nNot verified: nothing\n"

    def run_ev(self, body, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(VERIFY, "evidence.py"), *args], input=body,
                              capture_output=True, text=True)

    def test_missing_mutants_block_fails_only_when_needed(self):
        self.assertEqual(load(self, "evidence.py").check(self.BODY), [])
        self.assertEqual(self.run_ev(self.BODY).returncode, 0)
        p = self.run_ev(self.BODY, "--needs-mutants")
        self.assertEqual(p.returncode, 1)
        self.assertIn("no-mutants", p.stdout)

    def test_a_mutants_block_passes(self):
        body = self.BODY + "**Mutants**\n- `hooks/x.py:3` cmp: killed\n"
        self.assertEqual(self.run_ev(body, "--needs-mutants").returncode, 0)

    def test_unlabelled_result_is_not_a_mutants_block(self):
        p = self.run_ev(self.BODY + "A process was killed.\n", "--needs-mutants")
        self.assertEqual(p.returncode, 1)
        self.assertIn("no-mutants", p.stdout)

    def test_an_empty_mutants_label_fails(self):
        self.assertEqual(self.run_ev(self.BODY + "Mutants: to do\n", "--needs-mutants").returncode, 1)


if __name__ == "__main__":
    unittest.main()
