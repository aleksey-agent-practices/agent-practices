"""install.sh into a scratch HOME, for both targets: dry run writes nothing, a real run writes the block, the
skills and the hooks, a second run changes nothing, and text and hooks that are not ours are kept."""
import json
import os
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def snapshot(root):
    out = {}
    for base, _, files in os.walk(root):
        for f in files:
            p = os.path.join(base, f)
            with open(p, "rb") as fh:
                out[os.path.relpath(p, root)] = fh.read()
    return out


class Install(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = os.path.join(self.tmp.name, "home")
        self.data = os.path.join(self.tmp.name, "bbdata")
        os.makedirs(os.path.join(self.home, ".claude"))
        os.makedirs(self.data)
        with open(os.path.join(self.home, ".claude", "CLAUDE.md"), "w") as f:
            f.write("# My own rules\nkeep me\n")
        with open(os.path.join(self.home, ".claude", "settings.json"), "w") as f:
            json.dump({"model": "x", "hooks": {"PreToolUse": [
                {"matcher": "Bash", "hooks": [{"type": "command", "command": "my-own-hook"}]}]}}, f)

    def tearDown(self):
        self.tmp.cleanup()

    def install(self, *args):
        env = {"HOME": self.home, "PATH": os.environ["PATH"]}
        r = subprocess.run(["sh", os.path.join(ROOT, "install.sh"), *args], capture_output=True, text=True,
                           env=env, stdin=subprocess.DEVNULL)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout

    def check_target(self, target, extra, instructions, skills_dir):
        before = snapshot(self.tmp.name)
        out = self.install("--target", target, "--dry-run", *extra)
        self.assertIn("would ", out)
        self.assertEqual(snapshot(self.tmp.name), before, "dry run wrote something")

        out = self.install("--target", target, *extra)
        self.assertNotIn("no changes", out)
        with open(instructions) as f:
            text = f.read()
        self.assertEqual(text.count("<!-- agent-practices:begin -->"), 1)
        with open(os.path.join(ROOT, "core", "AGENTS.md")) as f:
            self.assertIn(f.read().strip()[:200], text)
        for skill in ("report-cards", "verify", "budget-pick", "practices-contribute"):
            self.assertTrue(os.path.isfile(os.path.join(skills_dir, skill, "SKILL.md")), skill)
        self.assertTrue(os.path.isfile(os.path.join(skills_dir, "verify", "templates", "evidence.md")))
        with open(os.path.join(self.home, ".claude", "settings.json")) as f:
            settings = json.load(f)
        commands = [h["command"] for e in settings["hooks"]["PreToolUse"] for h in e["hooks"]]
        self.assertIn("my-own-hook", commands)
        self.assertEqual(sum("/agent-practices/hooks/" in c for c in commands), 2)
        self.assertEqual(settings["model"], "x")
        backups = [f for f in os.listdir(os.path.join(self.home, ".claude")) if ".agent-practices-backup-" in f]
        self.assertEqual(len(backups), 1)

        after_first = snapshot(self.tmp.name)
        out = self.install("--target", target, *extra)
        self.assertIn("install: no changes", out)
        self.assertEqual(snapshot(self.tmp.name), after_first, "second run changed files")
        written = "\n".join(k for k in after_first)
        self.assertNotIn("overlays", written)

    def test_claude_code(self):
        self.check_target("claude-code", [], os.path.join(self.home, ".claude", "CLAUDE.md"),
                          os.path.join(self.home, ".claude", "skills"))
        with open(os.path.join(self.home, ".claude", "CLAUDE.md")) as f:
            self.assertTrue(f.read().startswith("# My own rules\nkeep me\n"))

    def test_bb(self):
        self.check_target("bb", ["--data-dir", self.data], os.path.join(self.data, "AGENTS.md"),
                          os.path.join(self.data, "skills"))

    def test_foreign_skill_folder_is_not_touched(self):
        foreign = os.path.join(self.home, ".claude", "skills", "verify")
        os.makedirs(foreign)
        with open(os.path.join(foreign, "SKILL.md"), "w") as f:
            f.write("someone else's skill\n")
        out = self.install("--target", "claude-code")
        self.assertIn("skipped skill verify", out)
        with open(os.path.join(foreign, "SKILL.md")) as f:
            self.assertEqual(f.read(), "someone else's skill\n")

    def test_block_is_replaced_not_duplicated(self):
        path = os.path.join(self.home, ".claude", "CLAUDE.md")
        with open(path, "a") as f:
            f.write("\n<!-- agent-practices:begin -->\nold\n<!-- agent-practices:end -->\nafter\n")
        self.install("--target", "claude-code")
        with open(path) as f:
            text = f.read()
        self.assertEqual(text.count("<!-- agent-practices:begin -->"), 1)
        self.assertNotIn("\nold\n", text)
        self.assertIn("after", text)

    def test_bb_needs_data_dir(self):
        r = subprocess.run(["sh", os.path.join(ROOT, "install.sh"), "--target", "bb"], capture_output=True,
                           text=True, env={"HOME": self.home, "PATH": os.environ["PATH"]})
        self.assertNotEqual(r.returncode, 0)


if __name__ == "__main__":
    unittest.main()
