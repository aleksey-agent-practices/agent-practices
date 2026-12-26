"""prod-guard: decisions on real hook input."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_hook(script, event, extra_env=None):
    env = {**os.environ, **(extra_env or {})}
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "hooks", script)], input=json.dumps(event),
                       capture_output=True, text=True, env=env, timeout=10)
    assert r.returncode == 0, r.stderr
    if not r.stdout.strip():
        return None
    return json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"]


class ProdGuard(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.hosts = os.path.join(self.tmp.name, "prod-hosts")
        with open(self.hosts, "w") as f:
            f.write("# comment\nprod.example.com\nPROD-ALIAS\n")
        self.env = {"PROD_GUARD_HOSTS": self.hosts, "HOME": self.tmp.name}

    def tearDown(self):
        self.tmp.cleanup()

    def decide(self, tool, data, env=None):
        return run_hook("prod_guard.py", {"tool_name": tool, "tool_input": data, "cwd": self.tmp.name},
                        env or self.env)

    def test_command_naming_prod_asks(self):
        self.assertEqual(self.decide("Bash", {"command": "curl https://PROD.example.com/x"}), "ask")
        self.assertEqual(self.decide("Bash", {"command": "deploy prod-alias"}), "ask")

    def test_script_that_names_prod_asks(self):
        script = os.path.join(self.tmp.name, "rollback.sh")
        with open(script, "w") as f:
            f.write("#!/bin/sh\nremote-login prod-alias restart\n")
        self.assertEqual(self.decide("Bash", {"command": "bash rollback.sh --test"}), "ask")

    def test_browser_target_asks(self):
        self.assertEqual(self.decide("WebFetch", {"url": "https://prod.example.com/admin"}), "ask")
        self.assertEqual(self.decide("mcp__browser__navigate", {"url": "https://prod.example.com"}), "ask")

    def test_deny_mode(self):
        with open(self.hosts, "a") as f:
            f.write("mode: deny\n")
        self.assertEqual(self.decide("Bash", {"command": "ping prod.example.com"}), "deny")

    def test_bad_input_asks_with_or_without_hosts(self):
        for env in (self.env, {"PROD_GUARD_HOSTS": os.path.join(self.tmp.name, "missing"), "HOME": self.tmp.name}):
            for raw in ("not json", "[1]"):
                r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "hooks", "prod_guard.py")], input=raw,
                                   capture_output=True, text=True, env={**os.environ, **env})
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"], "ask")

    def test_unreadable_hosts_file_asks(self):
        bad = os.path.join(self.tmp.name, "bad-hosts")
        with open(bad, "wb") as f:
            f.write(b"prod.example.com\n\xff\xfe broken\n")  # not valid UTF-8
        folder = os.path.join(self.tmp.name, "hosts-is-a-folder")
        os.makedirs(folder)
        bom = os.path.join(self.tmp.name, "bom-hosts")
        with open(bom, "wb") as f:
            f.write(b"\xef\xbb\xbfprod.example.com\n")
        dangling = os.path.join(self.tmp.name, "dangling-hosts")
        os.symlink(os.path.join(self.tmp.name, "nowhere"), dangling)
        fifo = os.path.join(self.tmp.name, "fifo-hosts")
        os.mkfifo(fifo)
        with self.subTest(path="bom"):  # a BOM must not hide the first host
            env = {"PROD_GUARD_HOSTS": bom, "HOME": self.tmp.name}
            self.assertEqual(self.decide("Bash", {"command": "curl https://prod.example.com/x"}, env), "ask")
        for path in (bad, folder, dangling, fifo):
            with self.subTest(path=path):
                env = {"PROD_GUARD_HOSTS": path, "HOME": self.tmp.name}
                self.assertEqual(self.decide("Bash", {"command": "ls -la"}, env), "ask")

    def test_inline_comment_after_mode(self):
        with open(self.hosts, "a") as f:
            f.write("mode: deny   # deny instead of asking\n")
        self.assertEqual(self.decide("Bash", {"command": "ping prod.example.com"}), "deny")

    def test_guard_config_is_protected_even_without_hosts(self):
        env = {"PROD_GUARD_HOSTS": os.path.join(self.tmp.name, "missing"), "HOME": self.tmp.name}
        for tool, data in [("Bash", {"command": "rm ~/.config/agent-practices/prod-hosts"}),
                           ("Bash", {"command": "sed -i d ~/.claude/settings.json"}),
                           ("Edit", {"file_path": os.path.join(self.tmp.name, ".claude", "settings.json")}),
                           ("Write", {"file_path": "/x/.local/share/agent-practices/hooks/prod_guard.py"})]:
            with self.subTest(tool=tool, data=data):
                self.assertEqual(self.decide(tool, data, env), "ask")

    def test_cd_then_edit_is_protected(self):
        env = {"PROD_GUARD_HOSTS": os.path.join(self.tmp.name, "missing"), "HOME": self.tmp.name}
        for command in ["cd ~/.config && rm -rf agent-practices",
                        "cd ~/.local/share; rm -r agent-practices",
                        "cd ~/.claude && sed -i d settings.json",
                        "cd .claude\nrm settings" + ".local.json",
                        "cd ~/.config; cd agent-practices; : > prod-hosts"]:
            with self.subTest(command=command):
                self.assertEqual(self.decide("Bash", {"command": command}, env), "ask")

    def test_similar_names_pass(self):
        env = {"PROD_GUARD_HOSTS": os.path.join(self.tmp.name, "missing"), "HOME": self.tmp.name}
        for command in ["cat webpack.config.js settings.json", "cd ~/.config && ls", "git -C agent-practices status"]:
            with self.subTest(command=command):
                self.assertIsNone(self.decide("Bash", {"command": command}, env))

    def test_unrelated_passes(self):
        self.assertIsNone(self.decide("Bash", {"command": "ls -la"}))
        self.assertIsNone(self.decide("Write", {"file_path": "runbook.md", "content": "prod.example.com"}))

    def test_no_hosts_file_passes(self):
        env = {"PROD_GUARD_HOSTS": os.path.join(self.tmp.name, "missing"), "HOME": self.tmp.name}
        self.assertIsNone(self.decide("Bash", {"command": "curl prod.example.com"}, env))


if __name__ == "__main__":
    unittest.main()
