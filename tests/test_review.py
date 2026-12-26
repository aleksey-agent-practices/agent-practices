"""review/review.py against fake gh, claude and codex CLIs: the rules after the judge, the isolation audits,
never approving, and one review per head commit."""
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FAKE_GH = r'''
import json, os, sys
state = os.environ["FAKE_STATE"]
a = sys.argv[1:]
def load():
    try: return json.load(open(state))
    except FileNotFoundError: return []
if a[:2] == ["api", "user"]: print("agent-bot")
elif a[:2] == ["pr", "view"]:
    print(json.dumps({"title": "t", "body": "## Evidence\n- Commit: abc1234", "headRefOid": "abc1234", "baseRefName": "main",
                      "author": {"login": "someone"}, "files": []}))
elif a[:2] == ["pr", "diff"]: print("diff --git a/x.py b/x.py\n+print(1)")
elif a[0] == "api" and "/contents/" in a[1]: sys.exit(1)
elif a[0] == "api" and a[1].endswith("/reviews") and "POST" in a:
    reviews = load(); body = json.loads(sys.stdin.read())
    reviews.append({"user": {"login": "agent-bot"}, "body": body["body"], "event": body["event"]})
    json.dump(reviews, open(state, "w")); print("{}")
elif a[0] == "api" and a[1].endswith("/reviews") and "--jq" in a:
    for r in load(): print(json.dumps({"login": r["user"]["login"], "body": r["body"]}))
elif a[0] == "api" and a[1].endswith("/reviews"): print(json.dumps(load()))
else: sys.exit("fake gh: unexpected " + " ".join(a))
'''

FAKE_CLAUDE = r'''
import json, os, sys
a = sys.argv[1:]
prompt = sys.stdin.read()
mode = open(os.path.join(os.environ["HOME"], "fake-mode")).read()
# Behave like an unisolated run unless review.py really asked for isolation and passed no secrets.
isolated = (a[a.index("--tools") + 1] == "" and "--strict-mcp-config" in a and a[a.index("--setting-sources") + 1] == ""
            and "--disable-slash-commands" in a and not any(k in os.environ for k in ("GH_TOKEN", "FAKE_SECRET"))
            and not os.listdir(os.getcwd()))
if not isolated:
    mode = "leaky"
tools = ["StructuredOutput", "Bash"] if mode == "leaky" and "REVIEWS" not in prompt else ["StructuredOutput"]
print(json.dumps({"type": "system", "subtype": "init", "tools": tools, "mcp_servers": []}))
if "<<<REVIEWS" in prompt:
    out = {"verdict": "pass", "summary": "fine", "rulings": []}
elif mode == "critical" and "security reviewer" in prompt:
    out = {"summary": "bad", "findings": [{"severity": "critical", "file": "x.py", "line": 1, "issue": "rce"}]}
else:
    out = {"summary": "ok", "findings": []}
print(json.dumps({"type": "result", "structured_output": out}))
'''

FAKE_CODEX = r'''
import json, os, sys
a = sys.argv[1:]
home = os.environ.get("CODEX_HOME", "")
if not home or "--strict-config" not in a and a[:2] != ["mcp", "list"] or "FAKE_SECRET" in os.environ \
        or 'sandbox_mode = "read-only"' not in open(os.path.join(home, "config.toml")).read():
    print(json.dumps({"type": "item.completed", "item": {"type": "command_execution"}})); sys.exit(0)
if a[:2] == ["mcp", "list"]: print("[]"); sys.exit(0)
sys.stdin.read()
out = a[a.index("--output-last-message") + 1]
json.dump({"summary": "ok", "findings": []}, open(out, "w"))
print(json.dumps({"type": "thread.started"}))
kind = "command_execution" if open(os.path.join(os.environ["HOME"], "fake-mode")).read() == "codex-tool" else "agent_message"
print(json.dumps({"type": "item.completed", "item": {"type": kind}}))
print(json.dumps({"type": "turn.completed"}))
'''


class Review(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.bin = os.path.join(t, "bin")
        os.makedirs(self.bin)
        for name, src in (("gh", FAKE_GH), ("claude", FAKE_CLAUDE), ("codex", FAKE_CODEX)):
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write(f"#!{sys.executable}\n" + textwrap.dedent(src))
            os.chmod(p, 0o755)
        with open(os.path.join(ROOT, "review", "config.example.json")) as f:
            cfg = json.load(f)
        cfg["codex_home"] = os.path.join(t, "codex-home")
        cfg["login"] = "agent-bot"
        self.cfg = os.path.join(t, "config.json")
        with open(self.cfg, "w") as f:
            json.dump(cfg, f)
        self.state = os.path.join(t, "reviews.json")
        os.makedirs(os.path.join(t, "work"))

    def tearDown(self):
        self.tmp.cleanup()

    def review(self, mode="clean", post=False):
        # review.py passes reviewers an allowlisted environment, so the fakes read their mode from HOME
        with open(os.path.join(self.tmp.name, "fake-mode"), "w") as f:
            f.write(mode)
        # GH_TOKEN and FAKE_SECRET are set on purpose: review.py must not pass them to any reviewer
        env = {"PATH": self.bin + os.pathsep + os.environ["PATH"], "HOME": self.tmp.name, "FAKE_STATE": self.state,
               "TMPDIR": os.path.join(self.tmp.name, "work"), "GH_TOKEN": "x", "FAKE_SECRET": "x"}
        argv = [sys.executable, "-I", os.path.join(ROOT, "review", "review.py"), "o/r", "7", "--config", self.cfg,
                "--out", os.path.join(self.tmp.name, "out")] + (["--post"] if post else [])
        return subprocess.run(argv, capture_output=True, text=True, env=env)

    def posted(self):
        try:
            with open(self.state) as f:
                return json.load(f)
        except FileNotFoundError:
            return []

    def test_clean_pass_posts_comment_once(self):
        r = self.review(post=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual([p["event"] for p in self.posted()], ["COMMENT"])
        r = self.review(post=True)
        self.assertIn("nothing posted", r.stdout)
        self.assertEqual(len(self.posted()), 1)

    def test_unruled_critical_blocks_even_when_judge_passes(self):
        r = self.review("critical", post=True)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(self.posted()[0]["event"], "REQUEST_CHANGES")
        self.assertIn("had no ruling", self.posted()[0]["body"])

    def test_claude_reviewer_with_tools_counts_as_nothing(self):
        r = self.review("leaky")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        with open(os.path.join(self.tmp.name, "out", "result.json")) as f:
            self.assertIn("not isolated", json.dumps(json.load(f)["reviews"]))

    def test_codex_tool_use_fails_the_stage(self):
        r = self.review("codex-tool")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        with open(os.path.join(self.tmp.name, "out", "result.json")) as f:
            self.assertIn("CODEX STAGE FAILED", json.load(f)["reviews"]["codex"]["error"])
        with open(os.path.join(self.tmp.name, "codex-home", "config.toml")) as f:
            self.assertIn('sandbox_mode = "read-only"', f.read())

    def test_never_approves(self):
        with open(os.path.join(ROOT, "review", "review.py")) as f:
            src = f.read()
        self.assertNotIn('"APPROVE"', src)


if __name__ == "__main__":
    unittest.main()
