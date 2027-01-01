"""scripts/practice-claims.py: practice pages claim only what this repository shows."""
import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "practice-claims.py")
spec = importlib.util.spec_from_file_location("practice_claims", SCRIPT)
pc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pc)

HEAD = "# A page\n\n- **Date:** 2026-12-29\n- **Status:** %s\n\n## What it is\n\nA way of working.\n\n"
NOTES = HEAD % "practice notes, not a security control"
REAL = "`hooks/prod_guard.py`, tested by `tests/test_hooks.py::ProdGuard.test_deny_mode`"


def check(text, name="new-page.md"):
    return pc.check_page(name, text)


class PracticeClaims(unittest.TestCase):
    def test_repo_pages_pass(self):
        r = subprocess.run([sys.executable, "-I", SCRIPT], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("practice-claims: OK", r.stdout)

    def test_the_two_agent_pages_are_practice_notes(self):
        for name in ("agent-first.md", "go-in-its-own-thread.md"):
            self.assertNotIn(name, pc.IN_USE)
            with open(os.path.join(ROOT, "practices", name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertEqual(check(text, name), [])
            self.assertIn("**Status:** practice notes", text)

    def test_built_claim_with_a_real_file_and_test_passes(self):
        self.assertEqual(check(NOTES + "## Built and tested\n\n- the prod guard: %s\n" % REAL), [])

    def test_built_claim_without_a_file_fails(self):
        f = check(NOTES + "## Built and tested\n\n- a hook, tested by `tests/test_hooks.py::ProdGuard.test_deny_mode`\n")
        self.assertTrue(any("cites no file" in x for x in f), f)

    def test_built_claim_with_a_missing_file_fails(self):
        f = check(NOTES + "## Built\n\n- `hooks/nothing_here.py`, tested by "
                  "`tests/test_hooks.py::ProdGuard.test_deny_mode`\n")
        self.assertTrue(any("cites no file" in x for x in f), f)

    def test_built_claim_without_a_test_or_with_a_missing_test_fails(self):
        for bullet in ("- `hooks/prod_guard.py` has unit tests",
                       "- `hooks/prod_guard.py`, `tests/test_hooks.py::ProdGuard.test_no_such_test`",
                       "- `hooks/prod_guard.py`, `tests/test_hooks.py::NoSuchClass.test_deny_mode`"):
            f = check(NOTES + "## Built and tested\n\n%s\n" % bullet)
            self.assertTrue(any("cites no test" in x for x in f), (bullet, f))

    def test_built_bold_label_counts_as_a_built_section(self):
        f = check(NOTES + "**What is built and tested here:**\n- a reason hook with unit tests\n")
        self.assertTrue(any("cites no file" in x for x in f), f)

    def test_built_inline_bold_label_counts_too(self):
        f = check(NOTES + "**What is built and tested there:** an approval queue where agents have no write path.\n")
        self.assertTrue(any("cites no file" in x for x in f), f)
        self.assertEqual(check(NOTES + "**Built here:** the prod guard: %s\n" % REAL), [])

    def test_empty_built_section_fails(self):
        f = check(NOTES + "## Built and tested\n\nThe hook and the watcher.\n")
        self.assertTrue(any("lists nothing" in x for x in f), f)

    def test_guarantee_words_fail_outside_a_built_section(self):
        for line in ("Agents cannot set the answer.", "The list controls what agents may do.",
                     "No grant and no standing permission can unlock it.", "The hook enforces the form.",
                     "The watcher covers the rest.", "It ensures safety.", "It prevents merges.",
                     "It blocks the push.", "We guarantee it.", "Bypass is impossible.", "It can't be set."):
            f = check(NOTES + line + "\n")
            self.assertTrue(any("guarantee word" in x for x in f), (line, f))

    def test_saying_what_it_is_not_is_allowed(self):
        self.assertEqual(check(NOTES + "This is practice only, not enforced. It is not a security control.\n"), [])

    def test_fenced_code_is_ignored(self):
        self.assertEqual(check(NOTES + "```\nit cannot be set\n```\n"), [])

    def test_a_new_page_cannot_opt_out_by_status(self):
        for status in ("in use", "built", ""):
            f = check(HEAD % status)
            self.assertTrue(any("must say 'practice notes'" in x for x in f), (status, f))
        self.assertTrue(check("# No status line\n\nIt cannot fail.\n"))

    def test_main_exits_nonzero_on_a_failing_page(self):
        with tempfile.TemporaryDirectory() as d:
            page = os.path.join(d, "bad.md")
            with open(page, "w", encoding="utf-8") as fh:
                fh.write(NOTES + "Agents cannot set it.\n")
            r = subprocess.run([sys.executable, "-I", SCRIPT, page], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("FAIL 1 finding", r.stdout)

    def test_no_pages_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            old = pc.ROOT
            try:
                pc.ROOT = d
                os.makedirs(os.path.join(d, "practices"))
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    code = pc.main(["practice-claims.py"])
            finally:
                pc.ROOT = old
        self.assertEqual(code, 1)
        self.assertIn("no practice pages", out.getvalue())

    def test_an_open_fence_fails_closed(self):
        f = check(NOTES + "```\nit cannot be set, and nothing after this is read\n")
        self.assertTrue(any("never closed" in x for x in f), f)

    def test_paths_outside_the_repo_fail(self):
        for bullet in ("- `../agent-practices/hooks/prod_guard.py`, `tests/test_hooks.py::ProdGuard.test_deny_mode`",
                       "- `./hooks/prod_guard.py`, `tests/test_hooks.py::ProdGuard.test_deny_mode`",
                       "- `hooks/prod_guard.py`, `./tests/test_hooks.py::ProdGuard.test_deny_mode`",
                       "- `hooks/prod_guard.py`, `tests/../tests/test_hooks.py::ProdGuard.test_deny_mode`"):
            f = check(NOTES + "## Built and tested\n\n%s\n" % bullet)
            self.assertTrue(any("cites no" in x for x in f), (bullet, f))

    def test_a_nested_def_is_not_a_test(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", dir=os.path.join(ROOT, "tests"), delete=False) as fh:
            fh.write("class Fake:\n    def helper(self):\n        def test_nested():\n            pass\n")
        try:
            rel = "tests/" + os.path.basename(fh.name)
            self.assertFalse(pc.has_test(rel, "Fake", "test_nested"))
        finally:
            os.unlink(fh.name)

    def test_a_def_inside_a_docstring_is_not_a_test(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", dir=os.path.join(ROOT, "tests"), delete=False) as fh:
            fh.write('class Fake:\n    """\n    def test_doc(self):\n    """\n    def test_real(self):\n        pass\n')
        try:
            rel = "tests/" + os.path.basename(fh.name)
            self.assertFalse(pc.has_test(rel, "Fake", "test_doc"))
            self.assertTrue(pc.has_test(rel, "Fake", "test_real"))
        finally:
            os.unlink(fh.name)

    def test_absolute_and_symlinked_paths_fail(self):
        with tempfile.TemporaryDirectory() as outside:
            target = os.path.join(outside, "real.py")  # a real file outside the repo, so the link never dangles
            with open(target, "w") as fh:
                fh.write("x = 1\n")
            link = os.path.join(ROOT, "hooks", "zz-link-out.py")
            try:
                if os.path.lexists(link):
                    os.unlink(link)  # a stale link from a killed run
                os.symlink(target, link)
                self.assertTrue(os.path.isfile(link))
                for bullet in ("- `%s`, `tests/test_hooks.py::ProdGuard.test_deny_mode`" % target,
                               "- `%s`, `tests/test_hooks.py::ProdGuard.test_deny_mode`" % os.path.join(ROOT, "hooks/prod_guard.py"),
                               "- `hooks/zz-link-out.py`, `tests/test_hooks.py::ProdGuard.test_deny_mode`"):
                    f = check(NOTES + "## Built and tested\n\n%s\n" % bullet)
                    self.assertTrue(any("cites no file" in x for x in f), (bullet, f))
            finally:
                if os.path.lexists(link):
                    os.unlink(link)

    def test_an_unreadable_test_file_has_no_tests(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", dir=os.path.join(ROOT, "tests"), delete=False) as fh:
            fh.write("class Fake:\n    def test_x(self):\n        pass\n    def (:\n")
        try:
            self.assertFalse(pc.has_test("tests/" + os.path.basename(fh.name), "Fake", "test_x"))
        finally:
            os.unlink(fh.name)

    def test_nested_class_and_async_methods(self):
        with tempfile.NamedTemporaryFile("w", suffix=".py", dir=os.path.join(ROOT, "tests"), delete=False) as fh:
            fh.write("class Fake:\n    class Inner:\n        def test_inner(self):\n            pass\n"
                     "    async def test_async(self):\n        pass\n")
        try:
            rel = "tests/" + os.path.basename(fh.name)
            self.assertFalse(pc.has_test(rel, "Fake", "test_inner"))  # a method of a nested class is not Fake's
            self.assertTrue(pc.has_test(rel, "Fake", "test_async"))
        finally:
            os.unlink(fh.name)

    def test_a_closer_needs_nothing_after_it_and_at_most_3_spaces(self):
        for closer in ("``` not a closer", "    ```", "```\u00a0"):
            f = check(NOTES + "```\ncode\n%s\nIt cannot be set.\n" % closer)
            self.assertTrue(any("never closed" in x for x in f), (closer, f))
        for closer in ("   ```", "```  ", "```\t"):
            self.assertEqual(check(NOTES + "```\ncode\n%s\n" % closer), [], closer)

    def test_a_fence_closes_only_with_its_own_kind(self):
        for opener, closer in (("```", "~~~"), ("````", "```"), ("~~~", "```")):
            f = check(NOTES + "%s\ncode\n%s\nIt cannot be set.\n" % (opener, closer))
            self.assertTrue(any("never closed" in x for x in f), (opener, closer, f))
        self.assertEqual(check(NOTES + "````\ncode with ``` inside\n`````\n"), [])

    def test_guarantee_words_in_a_heading_fail(self):
        f = check(NOTES + "## Agents cannot set it\n\nText.\n")
        self.assertTrue(any("guarantee word" in x for x in f), f)

    def test_an_in_use_page_is_not_word_checked(self):
        self.assertEqual(check(HEAD % "in use" + "It blocks the push.\n", "privacy-gate.md"), [])


def body_check(text):
    return pc.check_anchors("PR body", text, evidence_only=True)


class ClaimsCarryAnchors(unittest.TestCase):
    """Retro #4 (31 Dec): built / tested / enforced / covers in Evidence or docs/ need an anchor in the same item."""

    def test_unanchored_claim_in_evidence_fails(self):
        self.assertEqual(len(body_check("## Evidence\n- The parser is tested and covers every case.\n")), 1)

    def test_each_anchor_kind_passes(self):
        for item in ("- tested in `tests/test_practice_claims.py::PracticeClaims.test_repo_pages_pass`",
                     "- built in `scripts/practice-claims.py`",
                     "- tested: https://github.com/aleksey-agent-practices/agent-practices/actions/runs/123",
                     "- tested on the head:\n\n```\nOK\n```"):
            self.assertEqual(body_check("## Evidence\n" + item + "\n"), [], item)

    def test_a_missing_file_or_test_is_no_anchor(self):
        self.assertEqual(len(body_check("## Evidence\n- built in `scripts/nope.py`\n")), 1)
        self.assertEqual(len(body_check("## Evidence\n- tested by `tests/test_practice_claims.py::X.test_nope`\n")), 1)

    def test_negations_quotes_and_not_verified_pass(self):
        for item in ("- Not tested on the Mac.", "- untested on Linux", "- the rule names \"built\" and \"tested\"",
                     "- the `--covers` flag", "- Not verified: the live run is tested only after merge."):
            self.assertEqual(body_check("## Evidence\n" + item + "\n"), [], item)

    def test_only_evidence_sections_are_read_in_a_body(self):
        self.assertEqual(body_check("## What changes\n- tested everywhere\n## Evidence\n- OK in `scripts/practice-claims.py`\n"), [])

    def test_claims_inside_fences_and_tables_are_not_read(self):
        self.assertEqual(body_check("## Evidence\n```\nall tested\n```\n| check | covers |\n|---|---|\n"), [])

    def test_open_fence_fails(self):
        self.assertEqual(len(body_check("## Evidence\n```\ntested\n")), 1)

    def test_docs_mode_reads_every_section(self):
        self.assertEqual(len(pc.check_anchors("docs/x.md", "# Notes\n- enforced by CI\n", evidence_only=False)), 1)

    def test_cli_body_needs_an_evidence_section(self):
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
            fh.write("## What changes\n- a thing\n")
        try:
            r = subprocess.run([sys.executable, "-I", SCRIPT, "--body", fh.name], capture_output=True, text=True)
        finally:
            os.unlink(fh.name)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no Evidence section", r.stdout)

    def test_cli_docs_pass_on_this_repo(self):
        r = subprocess.run([sys.executable, "-I", SCRIPT, "--docs"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        pages = [f for f in os.listdir(os.path.join(ROOT, "practices")) if f.endswith(".md") and f != "README.md"]
        docs = [f for f in os.listdir(os.path.join(ROOT, "docs")) if f.endswith(".md")]
        self.assertTrue(docs)
        self.assertIn("practice-claims: OK; %d page(s) checked" % (len(pages) + len(docs)), r.stdout)

    def test_pull_and_commit_links_anchor(self):
        for item in ("- tested in https://github.com/aleksey-agent-practices/agent-practices/pull/9",
                     "- tested at https://github.com/aleksey-agent-practices/agent-practices/commit/2c45ac0"):
            self.assertEqual(body_check("## Evidence\n" + item + "\n"), [], item)

    def test_other_links_are_no_anchor(self):
        for item in ("- tested: https://example.com/a/b/actions/runs/123",
                     "- tested: https://github.com/a/b/issues/3",
                     "- tested: https://github.com/a/b/commit/zzzzzzz",
                     "- tested: https://github.com/a/b/actions/runs/"):
            f = body_check("## Evidence\n" + item + "\n")
            self.assertEqual(len(f), 1, (item, f))
            self.assertIn("claim with no anchor", f[0])


def run_cli(*args, body=None, raw=None):
    """Run the script as CI does; body (text) or raw (bytes) is written to a temp file passed after --body."""
    with tempfile.TemporaryDirectory() as d:
        argv = list(args)
        if body is not None or raw is not None:
            path = os.path.join(d, "body.md")
            with open(path, "wb") as fh:
                fh.write(raw if raw is not None else body.encode("utf-8"))
            argv += ["--body", path]
        r = subprocess.run([sys.executable, "-I", SCRIPT] + argv, capture_output=True, text=True)
    return r.returncode, r.stdout


def main_in(tree, argv):
    """pc.main with ROOT set to a temp repo holding tree {relative path: text}; returns (exit code, output)."""
    with tempfile.TemporaryDirectory() as d:
        for rel, text in tree.items():
            os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
            with open(os.path.join(d, rel), "w", encoding="utf-8") as fh:
                fh.write(text)
        old = pc.ROOT
        try:
            pc.ROOT = d
            with contextlib.redirect_stdout(io.StringIO()) as out:
                code = pc.main(["practice-claims.py"] + argv)
        finally:
            pc.ROOT = old
    return code, out.getvalue()


class OneSectionReader(unittest.TestCase):
    """Round 1 of #11: one Markdown reader (CommonMark headings, fences and HTML comments) for every check."""

    def assert_unanchored(self, text, claim):
        f = body_check(text)
        self.assertEqual(len(f), 1, f)
        self.assertIn("claim with no anchor", f[0])
        self.assertIn(claim, f[0])

    def test_a_sub_heading_does_not_end_evidence(self):
        self.assert_unanchored("## Evidence\n- OK in `scripts/practice-claims.py`\n### Results\n- tested everywhere\n",
                               "tested everywhere")

    def test_a_bold_label_does_not_end_evidence(self):
        for label in ("**Run**", "**Run:**", "**Run**:"):
            self.assert_unanchored("## Evidence\n- OK\n%s\n- tested everywhere\n" % label, "tested everywhere")

    def test_a_bold_label_evidence_runs_to_the_next_heading(self):
        self.assert_unanchored("**Evidence**\n- OK\n**Run**\n- tested everywhere\n", "tested everywhere")
        self.assertEqual(body_check("**Evidence**\n- OK\n## What changes\n- tested everywhere\n"), [])

    def test_a_heading_of_the_same_or_higher_level_ends_evidence(self):
        self.assertEqual(body_check("### Evidence\n- OK\n## Other\n- tested everywhere\n"), [])
        self.assert_unanchored("# Evidence\n- OK\n## Sub\n#### Deeper\n- tested everywhere\n", "tested everywhere")

    def test_a_not_verified_sub_heading_under_evidence_passes(self):
        self.assertEqual(body_check("## Evidence\n- OK\n### Not verified\n- the live run is tested after merge\n"), [])

    def test_a_longer_closer_closes_the_fence(self):
        self.assert_unanchored("## Evidence\n- tested:\n```\nOK\n````\n- built everywhere\n", "built everywhere")
        self.assert_unanchored("## Evidence\n- tested:\n~~~\nOK\n~~~~~\n- built everywhere\n", "built everywhere")

    def test_a_shorter_or_other_closer_does_not_close(self):
        for opener, closer in (("````", "```"), ("```", "~~~"), ("~~~", "```")):
            f = body_check("## Evidence\n%s\n%s\n- tested everywhere\n" % (opener, closer))
            self.assertEqual(f, ["PR body: a code fence is never closed"], (opener, closer))

    def test_fence_indent_per_commonmark(self):
        self.assert_unanchored("## Evidence\n- tested:\n   ```\nOK\n   ```\n- built everywhere\n", "built everywhere")
        f = body_check("## Evidence\n```\nOK\n    ```\n- built everywhere\n")
        self.assertEqual(f, ["PR body: a code fence is never closed"])

    def test_inline_triple_backticks_are_not_a_fence(self):
        self.assert_unanchored("## Evidence\n```a``` is tested\n", "is tested")

    def test_an_unclosed_html_comment_fails_closed(self):
        f = body_check("## Evidence\n- OK\n<!--\n- tested everywhere\n")
        self.assertEqual(f, ["PR body: an HTML comment is never closed"])

    def test_docs_use_the_same_reader(self):
        f = pc.check_anchors("docs/x.md", "# Notes\n```\nok\n````\n- enforced by CI\n", evidence_only=False)
        self.assertEqual(len(f), 1, f)
        self.assertIn("enforced by CI", f[0])

    def test_practice_sub_heading_under_built_is_built(self):
        f = check(NOTES + "## Built and tested\n\n### Hooks\n\n- a reason hook with unit tests\n")
        self.assertTrue(any("cites no file" in x for x in f), f)

    def test_practice_label_after_built_label_is_built_and_word_checked(self):
        f = check(NOTES + "**Built here:** the prod guard: %s\n**Notes**\n- a reason hook\nIt cannot be bypassed.\n" % REAL)
        self.assertTrue(any("cites no file" in x and "reason hook" in x for x in f), f)
        self.assertTrue(any("guarantee word 'cannot'" in x for x in f), f)


class EvidencePresence(unittest.TestCase):
    """The body needs an Evidence section the reader finds, not a regex hit anywhere in the text."""

    def test_forms_that_are_no_evidence_section(self):
        for body in ("```\n## Evidence\n```\n- all tested\n",
                     "**Evidence:** all tested\n",
                     "## No evidence\n- nothing\n",
                     "#Evidence\n- OK\n",
                     "<!--\n## Evidence\n-->\n- OK\n",
                     "    ## Evidence\n- OK\n",
                     ""):
            code, out = run_cli(body=body)
            self.assertEqual(code, 1, (body, out))
            self.assertIn("practice-claims: pull request body has no Evidence section", out, body)

    def test_an_empty_evidence_section_fails(self):
        code, out = run_cli(body="## Evidence\n\n## Not verified\n- the live run\n")
        self.assertEqual(code, 1, out)
        self.assertIn("practice-claims: PR body: the Evidence section 'Evidence' is empty", out)

    def test_forms_that_are_an_evidence_section(self):
        for body in ("## Evidence (head abc1234)\n- ran the suite: OK\n",
                     "**Evidence**\n- ran the suite: OK\n",
                     "**Evidence:**\n- ran the suite: OK\n",
                     "  ### Evidence ###\n- ran the suite: OK\n"):
            code, out = run_cli(body=body)
            self.assertEqual(code, 0, (body, out))
            self.assertIn("practice-claims: OK; 1 page(s) checked", out)


class CliPaths(unittest.TestCase):
    def test_body_without_a_value(self):
        code, out = run_cli("--body")
        self.assertEqual((code, out.strip()), (1, "practice-claims: FAIL --body needs a file"))

    def test_unreadable_and_non_utf8_bodies_fail(self):
        code, out = run_cli("--body", os.path.join(ROOT, "no-such-dir", "body.md"))
        self.assertEqual(code, 1, out)
        self.assertIn("practice-claims: cannot read the body file", out)
        code, out = run_cli(raw=b"## Evidence\n- \xff\xfe tested\n")
        self.assertEqual(code, 1, out)
        self.assertIn("practice-claims: cannot read the body file", out)
        self.assertNotIn("Traceback", out)

    def test_unknown_flag_fails(self):
        code, out = run_cli("--bogus")
        self.assertEqual((code, out.strip()), (1, "practice-claims: FAIL unknown option --bogus"))

    def test_a_valid_body_passes_and_an_unanchored_one_fails(self):
        code, out = run_cli(body="## Evidence\n- tested by `tests/test_practice_claims.py::PracticeClaims.test_repo_pages_pass`\n")
        self.assertEqual((code, out.strip()), (0, "practice-claims: OK; 1 page(s) checked"))
        code, out = run_cli(body="**Evidence**\n- tested everywhere\n")
        self.assertEqual(code, 1, out)
        self.assertIn("practice-claims: PR body: claim with no anchor", out)

    def test_docs_mode_reads_docs_and_fails_an_unanchored_claim(self):
        page = {"practices/x.md": NOTES}
        code, out = main_in(dict(page, **{"docs/a.md": "# A\n- enforced by CI\n"}), ["--docs"])
        self.assertEqual(code, 1, out)
        self.assertIn("practice-claims: docs/a.md: claim with no anchor", out)
        code, out = main_in(dict(page, **{"docs/a.md": "# A\n- plain text\n"}), ["--docs"])
        self.assertEqual((code, out.strip()), (0, "practice-claims: OK; 2 page(s) checked"))

    def test_docs_mode_without_docs_fails_closed(self):
        code, out = main_in({"practices/x.md": NOTES}, ["--docs"])
        self.assertEqual(code, 1, out)
        self.assertIn("practice-claims: no docs pages found to check", out)


if __name__ == "__main__":
    unittest.main()
