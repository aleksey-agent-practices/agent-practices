"""scripts/rules-lint.py: every must/never rule names its check (retro #7)."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "rules-lint.py")
spec = importlib.util.spec_from_file_location("rules_lint", SCRIPT)
rl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rl)


class RulesLint(unittest.TestCase):
    def counts(self, text):
        return rl.check(text)[1]

    def test_an_untagged_rule_is_missing(self):
        self.assertEqual(self.counts("- Agents must name the goal.\n")["missing"], 1)

    def test_a_check_tag_passes(self):
        c = self.counts("- Agents must name the goal (check: scripts/goal-lint.py).\n")
        self.assertEqual((c["rules"], c["checked"], c["missing"]), (1, 1, 0))

    def test_check_none_needs_a_reason(self):
        self.assertEqual(self.counts("- Never do X (check: none, nothing can see X yet)\n")["none"], 1)
        self.assertEqual(self.counts("- Never do X (check: none)\n")["missing"], 1)

    def test_paragraphs_and_numbered_items_count(self):
        c = self.counts("Keep it short. Never paste keys.\n\n1. **Needs me**: what the owner must do.\n")
        self.assertEqual(c["rules"], 2)

    def test_headings_code_tables_and_plain_bullets_are_not_rules(self):
        text = ("# What must stay his\n- `never` in code\n| must | never |\n```\nnever\n```\n"
                "- A plain step.\n")
        self.assertEqual(self.counts(text)["rules"], 0)

    def test_a_continuation_line_belongs_to_its_bullet(self):
        c = self.counts("- Agents must name the goal\n  in every report (check: scripts/goal-lint.py)\n")
        self.assertEqual((c["rules"], c["checked"]), (1, 1))

    def test_the_tag_must_end_the_rule(self):
        self.assertEqual(self.counts("- (check: x) Agents must name the goal.\n")["missing"], 1)

    def run_cli(self, text, *flags):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "AGENTS.md")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            return subprocess.run([sys.executable, "-I", SCRIPT, *flags, path], capture_output=True, text=True)

    def test_cli_exit_codes_and_json(self):
        text = "- Never do X (check: none, not seen yet)\n- Agents must do Y.\n- Agents must do Z (check: z-lint).\n"
        r = self.run_cli(text)
        self.assertEqual(r.returncode, 1)
        lines = r.stdout.splitlines()
        self.assertEqual(lines[0], "rules-lint: line 2: a must/never rule names no check: - Agents must do Y.")
        self.assertEqual(lines[-1], "rules-lint: FAIL; 3 rule(s), 1 with a check, 1 check: none, 1 missing")
        j = self.run_cli(text, "--json")
        self.assertEqual(j.returncode, 1)
        data = json.loads(j.stdout)
        self.assertEqual({k: data[k] for k in ("rules", "checked", "none", "missing")},
                         {"rules": 3, "checked": 1, "none": 1, "missing": 1})
        self.assertEqual(data["findings"], [lines[0][len("rules-lint: "):]])

    def test_cli_clean_file_exits_zero(self):
        text = "- Agents must do Z (check: z-lint).\n"
        r = self.run_cli(text)
        self.assertEqual((r.returncode, r.stdout),
                         (0, "rules-lint: OK; 1 rule(s), 1 with a check, 0 check: none, 0 missing\n"))
        j = self.run_cli(text, "--json")
        self.assertEqual(j.returncode, 0)
        self.assertEqual(json.loads(j.stdout)["findings"], [])

    def test_cli_usage_read_error_and_unclosed_fence_fail(self):
        r = subprocess.run([sys.executable, "-I", SCRIPT], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("usage: rules-lint.py", r.stderr)
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run([sys.executable, "-I", SCRIPT, os.path.join(d, "absent.md")],
                               capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertTrue(r.stdout.startswith("rules-lint: FAIL cannot read "), r.stdout)
        r = self.run_cli("- Must do X (check: x)\n````\nnever\n```\n")
        self.assertEqual((r.returncode, r.stdout),
                         (2, "rules-lint: FAIL line 2: a code fence is never closed\n"))
        j = self.run_cli("````\n", "--json")
        self.assertEqual(j.returncode, 2)
        self.assertEqual(json.loads(j.stdout)["error"], "line 1: a code fence is never closed")

    # --- evasion forms (fix round 1) ---
    def test_case_variants_are_rules(self):
        for line in ("- Agents MUST name the goal.", "- Never paste keys.", "- NEVER paste keys.",
                     "- Agents Must name it."):
            self.assertEqual(self.counts(line + "\n")["missing"], 1, line)

    def test_emphasis_does_not_hide_the_word(self):
        for line in ("- Agents _must_ name the goal.", "- __NEVER__ paste keys.", "- **never** paste keys.",
                     "- *Must* name it.", "- Agents ~~must~~ name it."):
            self.assertEqual(self.counts(line + "\n")["missing"], 1, line)

    def test_double_backtick_code_span_is_code(self):
        self.assertEqual(self.counts("- the ``never`` keyword and ``a ` must`` text\n")["rules"], 0)

    def test_all_list_markers_count(self):
        text = "* Must a.\n+ Must b.\n1) Must c.\n2. Must d.\n"
        self.assertEqual(self.counts(text)["missing"], 4)

    def test_nested_lists_count_each_item(self):
        text = ("- Parent step\n  - child must x\n    1. grandchild NEVER y\n"
                "       wrapped (check: y-lint)\n- Sibling must z (check: z-lint)\n")
        c = self.counts(text)
        self.assertEqual((c["rules"], c["checked"], c["missing"]), (3, 2, 1))
        self.assertEqual(rl.check(text)[0], ["line 2: a must/never rule names no check: - child must x"])

    def test_a_tag_after_a_blank_line_does_not_count(self):
        self.assertEqual(self.counts("- Agents must name the goal.\n\n  (check: goal-lint)\n")["missing"], 1)

    def test_tag_forms(self):
        self.assertEqual(self.counts("- Must x (CHECK: x-lint).\n")["checked"], 1)
        self.assertEqual(self.counts("- Must x (check: x-lint);\n")["checked"], 1)
        self.assertEqual(self.counts("- Must x (check: )\n")["missing"], 1)
        self.assertEqual(self.counts("- Must x (check: none.py)\n")["checked"], 1)

    def test_none_reason_boundary(self):
        self.assertEqual(self.counts("- Must x (check: none, abcdefg)\n")["missing"], 1)
        self.assertEqual(self.counts("- Must x (check: none, abcdefgh)\n")["none"], 1)

    def test_a_longer_fence_is_not_closed_by_a_shorter_one(self):
        text = "````md\n```\nnever here\n```\n````\n- Agents must name the goal.\n"
        c = self.counts(text)
        self.assertEqual((c["rules"], c["missing"]), (1, 1))

    def test_a_closer_with_an_info_string_does_not_close(self):
        text = "```\n```py\n- never here\n```\n- Agents must name the goal.\n"
        self.assertEqual(self.counts(text)["rules"], 1)

    def test_tilde_fence_and_mixed_markers(self):
        text = "~~~\n```\nnever\n~~~\n- Must a.\n```\nnever\n~~~\n```\n- Must b.\n"
        self.assertEqual(self.counts(text)["missing"], 2)

    def test_a_fence_right_after_a_list_marker(self):
        text = "- ```\n  - never here\n  ```\n- Must b.\n"
        self.assertEqual(self.counts(text)["rules"], 1)

    def test_a_fence_inside_a_bullet_ends_with_the_bullet(self):
        text = "- Steps:\n\n  ```\n  never here\n  ```\n- Must b.\n- Item\n  ```\n  code\nMust c.\n"
        c = self.counts(text)
        self.assertEqual((c["rules"], c["missing"]), (2, 2))

    def test_an_indented_fence_line_is_not_a_fence(self):
        self.assertEqual(self.counts("    ```\n- Must b.\n")["missing"], 1)

    def test_a_closer_indented_four_spaces_does_not_close(self):
        text = "```\n    ```\n- never here\n```\n- Must b.\n"
        self.assertEqual(self.counts(text)["rules"], 1)

    def test_an_unclosed_fence_fails_closed(self):
        with self.assertRaises(ValueError):
            rl.check("- Must a (check: x)\n```\nnever\n")

    def test_skipped_forms_one_by_one(self):
        for text in ("# What must stay his\n", "- `never` in code\n", "| must | never |\n",
                     "```\nnever\n```\n", "~~~\nnever\n~~~\n", "- A plain step.\n"):
            self.assertEqual(self.counts(text)["rules"], 0, text)

    def test_core_agents_md_rules_are_counted(self):
        """The shipped core/AGENTS.md is read (its rules are not tagged yet: that text edit is the owner's)."""
        with open(os.path.join(ROOT, "core", "AGENTS.md"), encoding="utf-8") as fh:
            findings, counts = rl.check(fh.read())
        self.assertGreater(counts["rules"], 0)
        self.assertEqual(counts["missing"], len(findings))


if __name__ == "__main__":
    unittest.main()
