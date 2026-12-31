"""scripts/rules-lint.py: every must/never rule names its check (retro #7)."""
import importlib.util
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

    def test_cli_exit_codes_and_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".md", delete=False) as fh:
            fh.write("- Never do X (check: none, not seen yet)\n- Agents must do Y.\n")
        try:
            r = subprocess.run([sys.executable, "-I", SCRIPT, fh.name], capture_output=True, text=True)
            self.assertEqual(r.returncode, 1)
            self.assertIn("1 check: none, 1 missing", r.stdout)
            r = subprocess.run([sys.executable, "-I", SCRIPT, "--json", fh.name], capture_output=True, text=True)
            self.assertIn('"none": 1', r.stdout)
        finally:
            os.unlink(fh.name)

    def test_core_agents_md_rules_are_counted(self):
        """The shipped core/AGENTS.md is read (its rules are not tagged yet: that text edit is the owner's)."""
        with open(os.path.join(ROOT, "core", "AGENTS.md"), encoding="utf-8") as fh:
            findings, counts = rl.check(fh.read())
        self.assertGreater(counts["rules"], 0)
        self.assertEqual(counts["missing"], len(findings))


if __name__ == "__main__":
    unittest.main()
