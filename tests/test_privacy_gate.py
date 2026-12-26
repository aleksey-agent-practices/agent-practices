"""Privacy gate: planted cases must fail, the clean tree must pass. Planted strings are built at run time,
so this file itself never contains a real-looking token, email, address or private word."""
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GATE = os.path.join(ROOT, "scripts", "privacy-gate.py")
WORD = "zq" + "plantedword"  # the test deny-list entry


def gate(*args, denylist_value=WORD, cwd=None):
    env = {k: v for k, v in os.environ.items() if k != "PRIVACY_DENYLIST"}
    if denylist_value is not None:
        env["PRIVACY_DENYLIST"] = denylist_value
    return subprocess.run([sys.executable, "-I", GATE, *args], capture_output=True, text=True, env=env,
                          cwd=cwd or ROOT)


PLANTED = {
    "github-token": "token " + "gh" + "p_" + "A1b2C3d4" * 5,
    "fine-grained-token": "github" + "_pat_" + "x" * 60,
    "aws-key": "AK" + "IA" + "ABCDEFGHIJKLMNOP",
    "private-key": "-" * 5 + "BEGIN RSA PRIVATE KEY" + "-" * 5,
    "api-key": "sk" + "-ant-" + "z" * 30,
    "assignment": 'api_key = "' + "q7" * 10 + '"',
    "email": "someone" + "@" + "corp-mail" + ".io",
    "ip": "connect to 10." + "20.30.40",
    "host": "see https://internal" + ".corp-site.com/x",
    "home-path": "/ho" + "me/alice/notes.txt",
    "mac-home": "/Us" + "ers/bob/x",
    "id": "see " + "th" + "r_" + "k3x9qm2p7a",
    "denylist": "this line mentions " + WORD.upper() + " in caps",
}


S = "secret:"
RULE = {"github-token": S + "github-token", "fine-grained-token": S + "github-token", "aws-key": S + "aws-key",
        "private-key": S + "private-key", "api-key": S + "api-key", "assignment": S + "assignment",
        "email": "email", "ip": "ip", "host": "host", "home-path": "home-path", "mac-home": "home-path",
        "id": "id", "denylist": "denylist", "slack": S + "slack-token", "google": S + "google-key",
        "jwt": S + "jwt", "windows-home": "home-path", "internal-host": "host"}
PLANTED.update({
    "slack": "xo" + "xb-" + "1234567890-abcdef",
    "google": "AI" + "za" + "B" * 35,
    "jwt": "ey" + "J" + "a" * 12 + ".ey" + "J" + "b" * 12 + "." + "c" * 12,
    "windows-home": "C:" + "\\Us" + "ers\\carol\\x",
    "internal-host": "build01." + "co" + "rp." + "inter" + "nal",
})


class PlantedCases(unittest.TestCase):
    def test_each_planted_case_fails(self):
        with tempfile.TemporaryDirectory() as d:
            for name, text in PLANTED.items():
                with self.subTest(name=name):
                    path = os.path.join(d, f"{name}.txt")
                    with open(path, "w") as f:
                        f.write("clean line\n" + text + "\n")
                    r = gate(path, cwd=d)
                    self.assertEqual(r.returncode, 1, f"{name} passed the gate:\n{r.stdout}{r.stderr}")
                    self.assertIn(f"{name}.txt:2: {RULE[name]}", r.stdout)

    def test_denylist_hit_does_not_print_the_word(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write(PLANTED["denylist"] + "\n")
            r = gate(path, cwd=d)
            self.assertEqual(r.returncode, 1)
            self.assertNotIn(WORD.lower(), (r.stdout + r.stderr).lower())

    def test_hidden_denylist_locations(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "secret-spot.md")
            with open(path, "w") as f:
                f.write("clean\n" + PLANTED["denylist"] + "\n" + PLANTED["email"] + "\n")
            r = gate(path, "--hide-denylist-locations", cwd=d)
            self.assertEqual(r.returncode, 1)
            self.assertIn("1 deny-list hit(s); locations hidden", r.stdout)
            self.assertNotIn("secret-spot.md:2", r.stdout)
            self.assertIn("secret-spot.md:3: email", r.stdout)  # other rules still show where
            self.assertIn("FAIL 2 finding(s)", r.stdout)

    def test_denylist_in_file_name(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, f"notes-{WORD}.md")
            with open(path, "w") as f:
                f.write("clean\n")
            self.assertEqual(gate(path, cwd=d).returncode, 1)

    def test_denylist_word_boundaries(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write(f"{WORD}suffix and prefix{WORD}\n")  # not whole words: no hit
            self.assertEqual(gate(path, cwd=d).returncode, 0)
            with open(path, "w") as f:
                f.write("an id like zz_12345\n")
            self.assertEqual(gate(path, cwd=d, denylist_value="zz_").returncode, 1)  # prefix entry ending in _

    def test_denylist_wildcards(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write(WORD + "Client\n")
            self.assertEqual(gate(path, cwd=d).returncode, 0)
            self.assertEqual(gate(path, cwd=d, denylist_value=WORD + "*").returncode, 1)

    def test_method_calls_are_not_hosts(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.py")
            with open(path, "w") as f:
                f.write("x = threading" + ".local()\n")
            self.assertEqual(gate(path, cwd=d).returncode, 0)

    def test_data_added_then_removed_in_history_fails(self):
        with tempfile.TemporaryDirectory() as d:
            ident = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                     "GIT_AUTHOR_EMAIL": "t" + "@" + "example.com", "GIT_COMMITTER_EMAIL": "t" + "@" + "example.com"}

            def git(*a):
                subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, env=ident)
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "base")
            with open(os.path.join(d, "notes.md"), "w") as f:
                f.write(PLANTED["email"] + "\n")
            git("add", "notes.md")
            git("commit", "-q", "-m", "add")
            with open(os.path.join(d, "notes.md"), "w") as f:
                f.write("clean\n")
            git("commit", "-q", "-am", "remove")
            r = gate(cwd=d)
            self.assertEqual(r.returncode, 0, r.stdout)  # the tree is clean
            r = gate("--commits", "HEAD~2..HEAD", cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout)  # the history is not
            self.assertIn("notes.md (added lines):1: email", r.stdout)
            # an added line that itself starts with "++ " is still added content
            with open(os.path.join(d, "notes.md"), "w") as f:
                f.write("clean\n++ " + PLANTED["email"] + "\n")
            git("commit", "-q", "-am", "plus-plus")
            r = gate("--commits", "HEAD~1..HEAD", cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("notes.md (added lines):1: email", r.stdout)

    def test_tracked_symlink_is_not_followed(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            with open(os.path.join(outside, "runner.txt"), "w") as f:
                f.write(PLANTED["email"] + "\n")
            subprocess.run(["git", "-C", d, "init", "-q"], check=True)
            os.symlink(os.path.join(outside, "runner.txt"), os.path.join(d, "link.md"))
            subprocess.run(["git", "-C", d, "add", "link.md"], check=True)
            r = gate(cwd=d, denylist_value=WORD)
            # the link's own text (a temp path) is scanned; the file it points to is never read
            self.assertNotIn("email", r.stdout)
            self.assertIn("1 item(s) scanned", r.stdout)

    def test_binary_files_are_scanned_not_skipped(self):
        cases = {
            "nul.bin": b"\x00\x01" + PLANTED["email"].encode() + b"\x00",
            "utf16.txt": "﻿".encode("utf-16-le") + ("clean\n" + PLANTED["email"]).encode("utf-16-le"),
            "utf16-nobom.bin": b"\x00\x00" + PLANTED["email"].encode("utf-16-le"),
            "deny.bin": b"\x00" + PLANTED["denylist"].encode() + b"\x00",
        }
        for name, data in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, name)
                with open(path, "wb") as f:
                    f.write(data)
                r = gate(path, cwd=d)
                self.assertEqual(r.returncode, 1, f"{name} passed:\n{r.stdout}")
                self.assertIn("1 binary scanned as text runs", r.stdout)

    def test_binary_added_in_history_is_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            ident = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                     "GIT_AUTHOR_EMAIL": "t" + "@" + "example.com", "GIT_COMMITTER_EMAIL": "t" + "@" + "example.com"}

            def git(*a):
                subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, env=ident)
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "base")
            with open(os.path.join(d, "blob.bin"), "wb") as f:
                f.write(b"\x00\x01" + PLANTED["email"].encode("utf-16-le") + b"\x00")
            git("add", "blob.bin")
            git("commit", "-q", "-m", "add")
            os.remove(os.path.join(d, "blob.bin"))
            git("commit", "-q", "-am", "remove")
            r = gate("--commits", "HEAD~2..HEAD", cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("blob.bin (added lines)", r.stdout)

    def test_unreadable_file_fails_closed(self):
        if os.geteuid() == 0:
            self.skipTest("root reads everything")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "locked.md")
            with open(path, "w") as f:
                f.write("clean\n")
            os.chmod(path, 0)
            try:
                subprocess.run(["git", "-C", d, "init", "-q"], check=True)
                r = gate(cwd=d)
            finally:
                os.chmod(path, 0o600)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("locked.md: unscanned: unreadable", r.stdout)

    def test_denylist_from_untracked_file(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, ".privacy-denylist"), "w") as f:
                f.write("# comment\n" + WORD + "\n")
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write(WORD + "\n")
            r = gate(path, denylist_value=None, cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)

    def test_missing_denylist_fails_clearly(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write("clean\n")
            r = gate(path, denylist_value=None, cwd=d)
            self.assertEqual(r.returncode, 2)
            self.assertIn("no deny list", r.stderr)

    def test_missing_denylist_allowed_runs_builtin_rules_with_notice(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write("clean\n")
            r = gate("--allow-missing-denylist", path, denylist_value=None, cwd=d)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("deny list SKIPPED", r.stderr)
            self.assertIn("(SKIPPED)", r.stdout)
            with open(path, "w") as f:
                f.write(PLANTED["github-token"] + "\n" + PLANTED["id"] + "\n")
            r = gate("--allow-missing-denylist", path, denylist_value=None, cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("secret:github-token", r.stdout)
            self.assertIn(": id", r.stdout)

    def test_code_identifiers_are_not_ids(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.py")
            with open(path, "w") as f:
                f.write("en" + "v_variable = ho" + "st_allowed(x) + ms" + "g_count2_total\n")
            self.assertEqual(gate(path, cwd=d).returncode, 0, gate(path, cwd=d).stdout)

    def test_allowed_hosts_and_file_names_pass(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write("https://github.com/x/y and api.github.com, prod.example.com, README.md install.sh "
                        "card.mjs settings.json e.at(1) ~/.claude/CLAUDE.md version 1.2.3\n")
            r = gate(path, cwd=d)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_commit_messages(self):
        with tempfile.TemporaryDirectory() as d:
            ident = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                     "GIT_AUTHOR_EMAIL": "t" + "@" + "example.com", "GIT_COMMITTER_EMAIL": "t" + "@" + "example.com"}

            def git(*a):
                subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, env=ident)
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "clean")
            git("commit", "-q", "--allow-empty",
                "-m", "mentions " + WORD)
            r = gate("--commits", "HEAD~1..HEAD", os.path.join(d, ".git", "HEAD"), cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("commit ", r.stdout)
            git("commit", "-q", "--allow-empty", "-m", "x\n\nCo-Authored-By: Bot <" + "noreply" + "@" + "example.org>")
            r = gate("--commits", "HEAD~1..HEAD", os.path.join(d, ".git", "HEAD"), cwd=d)
            self.assertEqual(r.returncode, 0, r.stdout)  # a no-reply trailer is fine in a commit message
            git("commit", "-q", "--allow-empty", "-m", "x\n\nCo-Authored-By: Bot <" + "bob" + "@" + "example.org>")
            r = gate("--commits", "HEAD~1..HEAD", os.path.join(d, ".git", "HEAD"), cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout)  # a real address is not


class CleanSeed(unittest.TestCase):
    def test_repo_passes(self):
        r = gate()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
