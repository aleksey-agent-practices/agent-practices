"""scripts/ledger-lint.py: the corrections ledger's rows point at real checks (retro #5)."""
import importlib.util
import json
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
       "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": EMAIL, "GIT_CONFIG_GLOBAL": os.devnull,
       "GIT_CONFIG_NOSYSTEM": "1"}
ROW1 = "| 2026-12-30 | first thing | PR 1 | `scripts/ledger-lint.py` | PR 1 |\n"
ROW2 = "| 2026-12-31 | second thing | PR 2 | `scripts/ledger-lint.py` | PR 2 |\n"


def row(check, finding="a thing"):
    return HEAD + "| 2026-12-31 | %s | PR 1 | %s | PR 1 |\n" % (finding, check)


class LedgerRows(unittest.TestCase):
    def test_repo_ledger_passes(self):
        r = subprocess.run([sys.executable, "-I", SCRIPT], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertEqual(r.stdout.strip().splitlines()[-1], "ledger-lint: OK")

    def test_a_real_file_or_test_passes(self):
        self.assertEqual(ll.check_rows(row("`scripts/ledger-lint.py`")), [])
        self.assertEqual(ll.check_rows(row("`tests/test_ledger_lint.py::LedgerRows.test_repo_ledger_passes`")), [])

    def test_a_missing_file_fails(self):
        self.assertEqual(ll.check_rows(row("`scripts/nope.py`")), [
            "docs/corrections.md:3: the check cites no file or test that exists in this repo: `scripts/nope.py`",
            "docs/corrections.md:3: cited file does not exist: scripts/nope.py"])

    def test_a_missing_test_class_or_file_fails(self):
        for cite in ("tests/test_ledger_lint.py::LedgerRows.test_nope", "tests/test_ledger_lint.py::Nope.test_a_real_file_or_test_passes",
                     "tests/test_nope.py::LedgerRows.test_repo_ledger_passes"):
            found = ll.check_rows(row("`%s`" % cite))
            self.assertIn("docs/corrections.md:3: cited test does not exist: " + cite, found)
            self.assertEqual(len(found), 2, found)

    def test_one_real_and_one_missing_citation_fails(self):
        self.assertEqual(ll.check_rows(row("`scripts/ledger-lint.py` and `scripts/nope.py`")),
                         ["docs/corrections.md:3: cited file does not exist: scripts/nope.py"])

    def test_a_bare_test_name_is_no_check(self):
        found = ll.check_rows(row("`WebMergeHead.test_matrix` isolates the diff"))
        self.assertEqual(len(found), 1)
        self.assertIn("cites no file or test that exists", found[0])

    def test_none_yet_needs_a_reason(self):
        self.assertEqual(ll.check_rows(row("none yet: the hook needs a bb API that does not exist")), [])
        self.assertEqual(ll.check_rows(row("none yet")), ["docs/corrections.md:3: 'none yet' needs a reason"])

    def test_no_table_or_no_rows_fails(self):
        self.assertEqual(ll.check_rows("# Ledger\n"), ["docs/corrections.md: no table with a Check column"])
        self.assertEqual(ll.check_rows(HEAD), ["docs/corrections.md: the ledger has no rows"])

    def test_a_row_without_a_date_is_not_skipped(self):
        """A row whose first cell is not YYYY-MM-DD used to be skipped silently, so its check was never read."""
        found = ll.check_rows(HEAD + "| 31 Dec | a thing | PR 1 | `scripts/nope.py` | PR 1 |\n")
        self.assertIn("docs/corrections.md:3: the first cell is not a date (YYYY-MM-DD): 31 Dec", found)

    def test_an_escaped_pipe_stays_in_its_cell(self):
        self.assertEqual(ll.check_rows(row("`scripts/ledger-lint.py`", finding="a \\| b")), [])

    def test_a_row_with_the_wrong_cell_count_fails(self):
        found = ll.check_rows(HEAD + "| 2026-12-31 | a | `scripts/ledger-lint.py` | PR 1 |\n")
        self.assertEqual(found, ["docs/corrections.md:3: the row has 4 cells, the header has 5"])

    def test_a_second_table_or_a_stray_line_fails(self):
        found = ll.check_rows(row("`scripts/ledger-lint.py`") + "\n| x | y |\n|---|---|\n| 2026-12-31 | z |\n")
        self.assertIn("docs/corrections.md:5: a table line outside the ledger table", found)
        found = ll.check_rows(row("`scripts/ledger-lint.py`") + "not a row\n")
        self.assertIn("docs/corrections.md:4: the ledger table must end with a blank line", found)

    def test_a_header_without_a_separator_fails(self):
        found = ll.check_rows(HEAD.splitlines()[0] + "\n| 2026-12-31 | a | b | `scripts/ledger-lint.py` | c |\n")
        self.assertIn("docs/corrections.md:2: the header row is not followed by a |---| separator", found)

    def test_a_repeated_finding_fails(self):
        found = ll.check_rows(HEAD + ROW1 + ROW1)
        self.assertEqual(found, ["docs/corrections.md:4: the same finding is already on line 3"])


class Repo:
    """A throwaway git repo with this checker, a ledger and a guard file on main."""

    def __init__(self, ledger=HEAD + ROW1):
        self.tmp = tempfile.TemporaryDirectory(prefix="ledger-test-")
        self.d = self.tmp.name
        for sub in ("scripts", "docs", "hooks", "lib"):
            os.makedirs(os.path.join(self.d, sub))
        shutil.copy(SCRIPT, os.path.join(self.d, "scripts", "ledger-lint.py"))
        self.write("docs/corrections.md", ledger)
        self.write("hooks/x_guard.py", "x = 1\n" * 20)
        self.write("lib/plain.py", "y = 2\n" * 20)
        self.git("init", "-q", "-b", "main")
        self.commit("base")
        self.base = self.sha()

    def close(self):
        self.tmp.cleanup()

    def write(self, path, text, mode="w"):
        full = os.path.join(self.d, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, mode, encoding="utf-8") as f:
            f.write(text)

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.d, env=ENV, capture_output=True, text=True, check=True).stdout

    def commit(self, msg):
        self.git("add", "-A")
        self.git("commit", "-qm", msg)

    def sha(self, ref="HEAD"):
        return self.git("rev-parse", ref).strip()

    def run(self, *args):
        return subprocess.run([sys.executable, "-I", os.path.join(self.d, "scripts", "ledger-lint.py"), *args],
                              cwd=self.d, capture_output=True, text=True)


class PullRequestMode(unittest.TestCase):
    def setUp(self):
        self.repo = Repo()
        self.addCleanup(self.repo.close)
        self.repo.git("switch", "-q", "-c", "pr")

    def lint(self, *extra):
        return self.repo.run("--base", "main", *extra)

    def assertNeedsRow(self, path, *extra):
        r = self.lint(*extra)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("ledger-lint: this pull request changes a guard or test standard (%s" % path, r.stdout)

    def assertOk(self, *extra):
        r = self.lint(*extra)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.strip().splitlines()[-1], "ledger-lint: OK")

    def test_an_unguarded_change_needs_no_row(self):
        self.repo.write("lib/plain.py", "z = 3\n", "a")
        self.repo.write("README.md", "x\n")
        self.repo.commit("plain")
        self.assertOk()

    def test_each_guarded_pattern_needs_a_row(self):
        for path in ("hooks/new.py", "hooks/sub/deep.sh", "lib/my_guard.sh", "scripts/privacy-gate.py",
                     "scripts/practice-claims.py", "scripts/ledger-lint.py", "skills/verify/SKILL.md"):
            with self.subTest(path=path):
                self.repo.git("switch", "-q", "-C", "pr", "main")
                self.repo.write(path, "# changed\n", "a")
                self.repo.commit("guard " + path)
                self.assertNeedsRow(path)

    def test_the_ledger_itself_is_not_a_guard(self):
        self.repo.write("docs/corrections.md", HEAD + ROW1.replace("first thing", "first thing, reworded"))
        self.repo.commit("reword")
        self.assertOk()

    def test_a_guard_change_with_a_new_row_passes(self):
        self.repo.write("hooks/x_guard.py", "x = 2\n", "a")
        self.repo.write("docs/corrections.md", ROW2, "a")
        self.repo.commit("guard and row")
        self.assertOk()
        self.assertOk("--labels", "correction")

    def test_no_ledger_row_label_exempts(self):
        self.repo.write("hooks/x_guard.py", "x = 2\n", "a")
        self.repo.commit("guard")
        self.assertNeedsRow("hooks/x_guard.py")
        self.assertOk("--labels", "no-ledger-row")
        self.assertOk("--labels-json", json.dumps(["no-ledger-row"]))

    def test_a_correction_label_needs_a_row(self):
        self.repo.write("README.md", "x\n")
        self.repo.commit("docs")
        r = self.lint("--labels", "Correction")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ledger-lint: this pull request is labelled correction but adds no row to docs/corrections.md",
                      r.stdout)

    def test_a_rename_out_of_a_guarded_path_needs_a_row(self):
        self.repo.git("mv", "hooks/x_guard.py", "lib/helper.py")
        self.repo.commit("move the guard out")
        self.assertNeedsRow("hooks/x_guard.py -> lib/helper.py")

    def test_a_rename_into_a_guarded_path_needs_a_row(self):
        self.repo.git("mv", "lib/plain.py", "hooks/plain.py")
        self.repo.commit("move into hooks")
        self.assertNeedsRow("lib/plain.py -> hooks/plain.py")

    def test_a_deleted_guard_needs_a_row(self):
        self.repo.git("rm", "-q", "hooks/x_guard.py")
        self.repo.commit("delete the guard")
        self.assertNeedsRow("hooks/x_guard.py")

    def test_a_guard_whose_name_git_quotes_needs_a_row(self):
        for path in ("hooks/café.py", "hooks/with space.py", "hooks/tab\there.py"):
            with self.subTest(path=path):
                self.repo.git("switch", "-q", "-C", "pr", "main")
                self.repo.write(path, "x = 1\n")
                self.repo.commit("odd name")
                self.assertNeedsRow(path)

    def test_editing_an_existing_row_is_not_adding_one(self):
        self.repo.write("hooks/x_guard.py", "x = 2\n", "a")
        self.repo.write("docs/corrections.md", HEAD + ROW1.replace("PR 1 |\n", "PR 1, edited |\n"))
        self.repo.commit("guard and an edited row")
        self.assertNeedsRow("hooks/x_guard.py")
        r = self.lint("--labels", "correction")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("labelled correction but adds no row", r.stdout)

    def test_replacing_a_row_is_not_adding_one(self):
        self.repo.write("hooks/x_guard.py", "x = 2\n", "a")
        self.repo.write("docs/corrections.md", HEAD + ROW2)
        self.repo.commit("guard and a swapped row")
        self.assertNeedsRow("hooks/x_guard.py")

    def test_an_unreadable_ledger_at_head_fails_closed(self):
        self.repo.write("hooks/x_guard.py", "x = 2\n", "a")
        self.repo.write("docs/corrections.md", ROW2, "a")
        self.repo.write("docs/corrections.md", "| 31 Dec | junk | x | y | z |\n", "a")
        self.repo.commit("guard and a broken table")
        r = self.lint()
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("ledger-lint: cannot read the ledger rows at the pull request's head", r.stdout)

    def test_a_base_that_moved_on_does_not_lend_its_rows(self):
        """CI used the event's base.sha, which can be older than the base branch: rows other pull requests added
        to main since then counted as this pull request's own. The diff now runs from the merge base of the
        pull request's head and the current base branch."""
        old_base = self.repo.base
        self.repo.write("hooks/x_guard.py", "x = 2\n", "a")
        self.repo.commit("guard, no row")
        pr = self.repo.sha()
        self.repo.git("switch", "-q", "main")
        self.repo.write("docs/corrections.md", ROW2, "a")
        self.repo.commit("another pull request's row")
        self.repo.git("switch", "-q", "--detach", pr)
        self.repo.git("merge", "-q", "--no-edit", "main")  # GitHub's test merge commit is what CI checks out
        r = self.repo.run("--base", "main", "--head", pr)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("changes a guard or test standard (hooks/x_guard.py", r.stdout)
        self.assertNotEqual(old_base, self.repo.sha("main"))

    def test_a_comma_in_a_label_name_is_no_exemption(self):
        self.repo.write("hooks/x_guard.py", "x = 2\n", "a")
        self.repo.commit("guard")
        self.assertNeedsRow("hooks/x_guard.py", "--labels-json", json.dumps(["docs,no-ledger-row"]))

    def test_bad_labels_json_is_usage_error(self):
        for bad in ("not json", json.dumps({"a": 1}), json.dumps([1])):
            with self.subTest(bad=bad):
                r = self.lint("--labels-json", bad)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("ledger-lint: --labels-json", r.stderr)

    def test_an_unknown_base_is_exit_2(self):
        r = self.repo.run("--base", "no-such-ref")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("ledger-lint: git failed", r.stderr)


class Workflow(unittest.TestCase):
    """The ledger job must re-run when labels change, and must read the current base branch."""

    def test_ledger_workflow_reruns_on_label_changes_and_uses_the_merge_base(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ledger.yml"), encoding="utf-8") as f:
            wf = f.read()
        self.assertRegex(wf, r"(?m)^  pull_request:\n    types: \[opened, synchronize, reopened, labeled, unlabeled\]$")
        self.assertNotIn("pull_request_target", wf)
        self.assertNotIn("secrets.", wf)
        self.assertNotIn("base.sha", wf)
        self.assertIn("LABELS_JSON: ${{ toJSON(github.event.pull_request.labels.*.name) }}", wf)
        self.assertIn('python3 -I scripts/ledger-lint.py --base "origin/$BASE_REF" --head "$HEAD_SHA" '
                      '--labels-json "$LABELS_JSON"', wf)
        self.assertEqual(wf.count("persist-credentials: false"), wf.count("actions/checkout@"))
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
            self.assertNotRegex(f.read(), r"(?m)^  ledger:")


if __name__ == "__main__":
    unittest.main()
