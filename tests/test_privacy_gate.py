"""Privacy gate: planted cases must fail, the clean tree must pass. Planted strings are built at run time,
so this file itself never contains a real-looking token, email, address or private word."""
import json
import os
import re
import shutil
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
                     "GIT_AUTHOR_EMAIL": "noreply" + "@" + "example.com", "GIT_COMMITTER_EMAIL": "noreply" + "@" + "example.com"}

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
                self.assertIn("1 binary scanned", r.stdout)

    def test_binary_edge_cases_are_caught(self):
        import struct
        import zlib
        import gzip
        import io
        import zipfile
        short, wide = "zqx", "zqm\u00f6tor"
        deny = "\n".join([WORD, short, wide])

        def png_chunk(kind, body):
            return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        png = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", b"\0" * 13)
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.txt", "x " + WORD + " x\n" * 50)
        cases = {
            "non-ascii in binary": b"\x00\x01" + wide.encode() + b"\x00",
            "non-ascii in text with one NUL": ("clean " + wide + "\n").encode() + b"\x00",
            "short word in binary": b"\x00\x01" + short.encode() + b"\x00\x02",
            "word glued to other bytes": b"\x00\x01" + WORD.encode() + b"BS\x00",
            "png tEXt": png + png_chunk(b"tEXt", b"Comment\x00" + WORD.encode()),
            "png zTXt": png + png_chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(WORD.encode())),
            "deflated zip": zbuf.getvalue(),
            "gzip": gzip.compress(WORD.encode()),
            "pdf flate": b"%PDF-1.4\n1 0 obj << /Filter /FlateDecode >> stream\n" + zlib.compress(WORD.encode()),
            "pdf stream without a filter key": b"%PDF-1.4\n\x00stream\n" + zlib.compress(WORD.encode()) + b"\nendstream\n",
        }
        for name, data in cases.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "f.bin")
                with open(path, "wb") as f:
                    f.write(data)
                r = gate(path, cwd=d, denylist_value=deny)
                self.assertEqual(r.returncode, 1, f"{name} passed:\n{r.stdout}{r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

    def test_text_that_mentions_a_pdf_header_passes(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "notes.py")
            with open(path, "w") as f:
                f.write('MAGIC = b"%' + 'PDF-"  # a PDF starts with this\n')
            self.assertEqual(gate(path, cwd=d).returncode, 0)

    def test_oversized_file_fails(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "big.txt")
            with open(path, "wb") as f:
                f.truncate(20_000_001)  # sparse: no real disk use
            r = gate(path, cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("big.txt: unscanned: larger than", r.stdout)

    def test_staged_binary_is_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["git", "-C", d, "init", "-q"], check=True)
            with open(os.path.join(d, "b.bin"), "wb") as f:
                f.write(b"\x00\x01" + PLANTED["email"].encode("utf-16-le"))
            subprocess.run(["git", "-C", d, "add", "b.bin"], check=True)
            r = gate("--staged", cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("b.bin:", r.stdout)

    def test_failed_git_read_is_not_clean(self):
        with tempfile.TemporaryDirectory() as d:
            env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                   "GIT_AUTHOR_EMAIL": "noreply" + "@" + "example.com",
                   "GIT_COMMITTER_EMAIL": "noreply" + "@" + "example.com"}

            def git(*a):
                return subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, text=True,
                                      env=env).stdout.strip()
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "base")
            with open(os.path.join(d, "notes.md"), "w") as f:
                f.write(PLANTED["email"] + "\n")
            git("add", "notes.md")
            git("commit", "-q", "-m", "add")
            blob = git("rev-parse", "HEAD:notes.md")
            os.remove(os.path.join(d, ".git", "objects", blob[:2], blob[2:]))  # the content can no longer be read
            r = gate("--commits", "HEAD~1..HEAD", os.path.join(d, ".git", "HEAD"), cwd=d)
            self.assertNotEqual(r.returncode, 0, r.stdout)

    def test_unreachable_tracked_file_fails(self):
        if os.geteuid() == 0:
            self.skipTest("root reaches everything")
        with tempfile.TemporaryDirectory() as d:
            sub = os.path.join(d, "locked")
            os.makedirs(sub)
            with open(os.path.join(sub, "a.md"), "w") as f:
                f.write("clean\n")
            subprocess.run(["git", "-C", d, "init", "-q"], check=True)
            subprocess.run(["git", "-C", d, "add", "locked/a.md"], check=True)
            os.chmod(sub, 0o600)  # listable name, but no search permission: lstat gets EACCES
            try:
                r = gate(cwd=d)
            finally:
                os.chmod(sub, 0o700)
            self.assertEqual(r.returncode, 1, r.stdout)
            self.assertIn("locked/a.md: unscanned: unreadable", r.stdout)

    def test_binary_added_in_history_is_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            ident = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                     "GIT_AUTHOR_EMAIL": "noreply" + "@" + "example.com", "GIT_COMMITTER_EMAIL": "noreply" + "@" + "example.com"}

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
            self.assertIn("blob.bin:", r.stdout)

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
                     "GIT_AUTHOR_EMAIL": "noreply" + "@" + "example.com", "GIT_COMMITTER_EMAIL": "noreply" + "@" + "example.com"}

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

    def test_commit_author_and_committer_are_scanned(self):
        with tempfile.TemporaryDirectory() as d:
            quiet = "noreply" + "@" + "example.com"
            subprocess.run(["git", "-C", d, "init", "-q"], check=True)
            base = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t", "GIT_AUTHOR_EMAIL": quiet,
                    "GIT_COMMITTER_EMAIL": quiet}
            subprocess.run(["git", "-C", d, "commit", "-q", "--allow-empty", "-m", "base"], check=True, env=base)
            subprocess.run(["git", "-C", d, "commit", "-q", "--allow-empty", "-m", "clean"], check=True, env=base)
            r = gate("--commits", "HEAD~1..HEAD", os.path.join(d, ".git", "HEAD"), cwd=d)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)  # a no-reply identity passes
            cases = {
                "author email": {"GIT_AUTHOR_EMAIL": PLANTED["email"].split()[-1]},
                "committer email": {"GIT_COMMITTER_EMAIL": PLANTED["email"].split()[-1]},
                "author name": {"GIT_AUTHOR_NAME": "Ann " + WORD},
                "committer name": {"GIT_COMMITTER_NAME": WORD + " Bot"},
            }
            for label, override in cases.items():
                with self.subTest(label=label):
                    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                           "GIT_AUTHOR_EMAIL": quiet, "GIT_COMMITTER_EMAIL": quiet, **override}
                    subprocess.run(["git", "-C", d, "commit", "-q", "--allow-empty", "-m", "clean"], check=True,
                                   env=env)
                    r = gate("--commits", "HEAD~1..HEAD", os.path.join(d, ".git", "HEAD"), cwd=d)
                    self.assertEqual(r.returncode, 1, f"{label} passed:\n{r.stdout}")
                    self.assertIn("privacy-gate: commit ", r.stdout)
                    self.assertNotIn("Traceback", r.stderr)


class WebMergeHead(unittest.TestCase):
    """--web-merge-head skips only the author email field of one commit with 2 parents and GitHub's exact web-flow
    committer. Each case builds a fresh repo, so no case leans on another's commits."""

    WEB = ("GitHub", "noreply" + "@" + "github.com")
    QUIET = "noreply" + "@" + "example.com"

    def build(self, d, author_name="t", author_email=None, committer=None, merge=True,
              message="Merge pull request #1", added=None, octopus=False, earlier_email=None):
        author_email = PLANTED["email"].split()[-1] if author_email is None else author_email
        cn, ce = committer or self.WEB
        base = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": self.QUIET,
                "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": self.QUIET}
        sh = lambda *a, env=base: subprocess.run(["git", "-C", d, *a], check=True, env=env, capture_output=True)
        sh("init", "-q", "-b", "main")
        sh("commit", "-q", "--allow-empty", "-m", "base")
        env = {**os.environ, "GIT_AUTHOR_NAME": author_name, "GIT_AUTHOR_EMAIL": author_email,
               "GIT_COMMITTER_NAME": cn, "GIT_COMMITTER_EMAIL": ce}
        if earlier_email is not None:
            sh("checkout", "-q", "-b", "earlier")
            sh("commit", "-q", "--allow-empty", "-m", "earlier work")
            sh("checkout", "-q", "main")
            sh("merge", "-q", "--no-ff", "-m", "Earlier merge", "earlier",
               env={**env, "GIT_AUTHOR_EMAIL": earlier_email})
        if merge:
            sh("checkout", "-q", "-b", "topic")
            if added is not None:
                with open(os.path.join(d, "work.txt"), "w") as f:
                    f.write(added + "\n")
                sh("add", "work.txt")
            sh("commit", "-q", "--allow-empty", "-m", "work")
            sh("checkout", "-q", "main")
            topics = ["topic"]
            if octopus:
                sh("checkout", "-q", "-b", "second")
                sh("commit", "-q", "--allow-empty", "-m", "second topic")
                sh("checkout", "-q", "main")
                topics.append("second")
            sh("merge", "-q", "--no-ff", "-m", message, *topics, env=env)
        else:
            sh("commit", "-q", "--allow-empty", "-m", message, env=env)
        return subprocess.run(["git", "-C", d, "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()

    def test_matrix(self):
        real = PLANTED["email"].split()[-1]
        cases = [  # (label, build kwargs, pass the head as the flag, expected exit code)
            ("GitHub web merge, flag on its sha", {}, True, 0),
            ("same commit, no flag", {}, False, 1),
            ("GitHub name, other committer email", {"committer": ("GitHub", self.QUIET)}, True, 1),
            ("other committer name, GitHub email", {"committer": ("Someone", self.WEB[1])}, True, 1),
            ("octopus web merge", {"octopus": True}, True, 1),
            ("single parent (rebase, fast-forward or direct push)", {"merge": False}, True, 1),
            ("an email inside the author name", {"author_name": "Ann " + real, "author_email": self.QUIET}, True, 1),
            ("a deny-list word in the author name", {"author_name": "Ann " + WORD}, True, 1),
            ("an email in a trailer", {"message": "Merge pull request #1\n\nCo-authored-by: A <" + real + ">"}, True, 1),
            ("added email", {"added": real}, True, 1),
            ("web address in body", {"added": "clean", "message": "Merge\n\n" + self.WEB[1]}, True, 1),
            ("an email in the message", {"message": "Merge from " + real}, True, 1),
        ]
        for label, kw, flag, want in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as d:
                head = self.build(d, **kw)
                extra = ("--web-merge-head", head) if flag else ()
                # Exclude both parents and scan no working files that could mask a missed merge diff.
                deny = self.WEB[1] if label == "web address in body" else WORD
                r = gate("--commits", "HEAD^!", os.path.join(d, ".git", "HEAD"), *extra, cwd=d,
                         denylist_value=deny)
                if kw.get("octopus"):
                    parents = subprocess.check_output(["git", "-C", d, "show", "-s", "--format=%P", head])
                    self.assertEqual(len(parents.split()), 3)
                    self.assertIn(f"commit {head[:12]}:1: email", r.stdout)
                if label == "added email":
                    self.assertIn(f"commit {head[:12]} work.txt (added lines):1: email", r.stdout)
                if label == "web address in body":
                    # No-reply addresses are allowed in messages unless denied. Check both occurrences.
                    for line in (2, 5):
                        self.assertIn(f"commit {head[:12]}:{line}: denylist", r.stdout)
                if "added" in kw:
                    self.assertNotIn(f"commit {head[:12]}:1: email", r.stdout)
                self.assertEqual(r.returncode, want, f"{label}:\n{r.stdout}{r.stderr}")
                self.assertNotIn("Traceback", r.stderr)

        # Keep the flagged head sensitive in both runs. Only the earlier author's address changes.
        for earlier_email in (real, self.QUIET):
            with self.subTest("two web merges", clean=earlier_email == self.QUIET), tempfile.TemporaryDirectory() as d:
                head = self.build(d, earlier_email=earlier_email)
                earlier = subprocess.check_output(["git", "-C", d, "rev-parse", "HEAD^1"], text=True).strip()
                r = gate("--commits", "HEAD~2..HEAD", os.path.join(d, ".git", "HEAD"),
                         "--web-merge-head", head, cwd=d)
                self.assertNotIn(f"commit {head[:12]}:1: email", r.stdout)
                if earlier_email == real:
                    self.assertIn(f"commit {earlier[:12]}:1: email", r.stdout)
                    self.assertEqual(r.returncode, 1, r.stdout)
                else:
                    self.assertEqual(r.returncode, 0, r.stdout)

    def test_flag_for_another_sha_exempts_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            self.build(d)
            r = gate("--commits", "HEAD~1..HEAD", os.path.join(d, ".git", "HEAD"), "--web-merge-head", "0" * 40, cwd=d)
            self.assertEqual(r.returncode, 1, r.stdout)


class WebMergeHeadScript(unittest.TestCase):
    """scripts/web-merge-head.sh prints the SHA only when GitHub's API shows a verified web merge, else nothing."""

    SCRIPT = os.path.join(ROOT, "scripts", "web-merge-head.sh")
    SHA = "a" * 40

    def test_api_responses(self):
        verification = {"verified": True, "reason": "valid"}
        identity = {"name": "GitHub", "email": WebMergeHead.WEB[1]}
        commit = {"verification": verification, "committer": identity}
        good = {"sha": self.SHA, "commit": commit, "committer": {"login": "web-flow"}, "parents": [{}, {}]}

        def verified(**changes):
            return {**good, "commit": {**commit, "verification": {**verification, **changes}}}

        def committer(**changes):
            return {**good, "commit": {**commit, "committer": {**identity, **changes}}}

        cases = [
            ("good", good),
            ("string", verified(verified="true")),
            ("false", verified(verified=False)),
            ("null", verified(verified=None)),
            ("missing verification", {**good, "commit": {"committer": identity}}),
            ("invalid reason", verified(reason="invalid")),
            ("HTML", "<html>error</html>"),
            ("empty", ""),
            ("multiple records", json.dumps(good) + "\n{}"),
            ("rate limit", {"message": "API rate limit exceeded"}),
            ("gh failure", good),
            ("one parent", {**good, "parents": [{}]}),
            ("three parents", {**good, "parents": [{}, {}, {}]}),
            ("string parents", {**good, "parents": "ab"}),
            ("object parents", {**good, "parents": {"a": {}, "b": {}}}),
            ("wrong name", committer(name="Someone")),
            ("wrong email", committer(email=WebMergeHead.QUIET)),
            ("wrong login", {**good, "committer": {"login": "someone"}}),
            ("sha mismatch", {**good, "sha": "b" * 40}),
            ("short sha", good),
            ("nonhex sha", good),
        ]
        for label, reply in cases:
            with self.subTest(label), tempfile.TemporaryDirectory() as d:
                sha = {"short sha": "a", "nonhex sha": "x" * 40}.get(label, self.SHA)
                fake = os.path.join(d, "gh")
                with open(fake, "w") as f:
                    f.write("""#!/bin/sh
echo called >> calls
[ "$#" = 2 ] && [ "$1" = api ] && [ "$2" = "repos/o/r/commits/$EXPECTED" ] || exit 2
echo valid >> calls
cat response
exit "$FAKE_RC"
""")
                os.chmod(fake, 0o755)
                with open(os.path.join(d, "response"), "w") as f:
                    f.write(reply if isinstance(reply, str) else json.dumps(reply))
                env = {**os.environ, "PATH": d + os.pathsep + os.environ["PATH"], "EXPECTED": self.SHA,
                       "FAKE_RC": "1" if label == "gh failure" else "0", "GITHUB_REPOSITORY": "o/r"}
                r = subprocess.run(["bash", self.SCRIPT, sha], capture_output=True, text=True, cwd=d, env=env)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout, self.SHA + "\n" if label == "good" else "")
                calls = os.path.join(d, "calls")
                if sha == self.SHA:
                    with open(calls) as f:
                        self.assertEqual(f.read().splitlines(), ["called", "valid"])
                else:
                    self.assertFalse(os.path.exists(calls))


class ForkCheck(unittest.TestCase):
    """scripts/check-fork-pr.sh runs main's gate over a fork's commits; nothing from the fork is executed."""

    def test_fork_pr_is_checked_with_mains_gate_only(self):
        with tempfile.TemporaryDirectory() as d:
            env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                   "GIT_AUTHOR_EMAIL": "noreply" + "@" + "example.com",
                   "GIT_COMMITTER_EMAIL": "noreply" + "@" + "example.com"}
            env.pop("PRIVACY_DENYLIST", None)

            def git(*a, cwd):
                return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True,
                                      env=env).stdout.strip()
            remote, work, maint = (os.path.join(d, n) for n in ("remote.git", "work", "maint"))
            git("init", "-q", "--bare", "-b", "main", remote, cwd=d)
            git("clone", "-q", remote, work, cwd=d)
            git("switch", "-q", "-c", "main", cwd=work)
            os.makedirs(os.path.join(work, "scripts"))
            for name in ("privacy-gate.py", "check-fork-pr.sh"):
                shutil.copy(os.path.join(ROOT, "scripts", name), os.path.join(work, "scripts"))
            git("add", ".", cwd=work)
            git("commit", "-q", "-m", "base", cwd=work)
            git("push", "-q", "origin", "main", cwd=work)
            # the fork: a gate that would steal the deny list, and a planted private word
            marker = os.path.join(d, "stolen")
            with open(os.path.join(work, "scripts", "privacy-gate.py"), "w") as f:
                f.write(f"import os\nopen({marker!r}, 'w').write(os.environ.get('PRIVACY_DENYLIST', ''))\n")
            with open(os.path.join(work, "notes.md"), "w") as f:
                f.write("ask " + WORD + "\n")
            git("add", ".", cwd=work)
            git("commit", "-q", "-m", "fork change", cwd=work)
            git("push", "-q", "origin", "HEAD:refs/pull/7/head", cwd=work)
            git("clone", "-q", remote, maint, cwd=d)
            script = os.path.join(maint, "scripts", "check-fork-pr.sh")
            r = subprocess.run(["sh", script, "7"], cwd=maint, capture_output=True, text=True,
                               env={**env, "PRIVACY_DENYLIST": WORD})
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("notes.md (added lines):1: denylist", r.stdout)
            self.assertFalse(os.path.exists(marker), "the fork's gate ran")
            # refuses to run from anything but a clean origin/main
            with open(os.path.join(maint, "scripts", "privacy-gate.py"), "a") as f:
                f.write("# local edit\n")
            r = subprocess.run(["sh", script, "7"], cwd=maint, capture_output=True, text=True,
                               env={**env, "PRIVACY_DENYLIST": WORD})
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("local changes", r.stderr)

    def test_ci_never_gives_forks_the_deny_list(self):
        wf = os.path.join(ROOT, ".github", "workflows")
        with open(os.path.join(wf, "ci.yml")) as f:
            ci = f.read()
        with open(os.path.join(wf, "privacy-gate-target.yml")) as f:
            target = f.read()
        jobs = target.split("\n  privacy-gate-")
        def job(name):
            found = [j for j in jobs if j.startswith(name.removeprefix("privacy-gate-") + ":\n")]
            self.assertEqual(len(found), 1, name)
            return found[0]
        fork = "github.event.pull_request.head.repo.full_name != github.repository"
        same = "github.event.pull_request.head.repo.full_name == github.repository"
        deny = job("privacy-gate-denylist")
        self.assertIn(same, deny)
        self.assertIn("environment: privacy-gate", deny)
        self.assertIn("--hide-denylist-locations", deny)
        forkjob = job("privacy-gate-fork")
        self.assertIn(fork, forkjob)
        self.assertNotIn("environment:", forkjob)
        self.assertNotIn("secrets.", forkjob)
        self.assertIn("scripts/privacy-gate.py --no-denylist", forkjob)
        # the pull request job checks the pull request's own commits, not GitHub's test merge commit
        self.assertIn('range="$BASE_SHA..$HEAD_SHA"', ci)

    def test_no_job_with_a_secret_or_pull_request_target_runs_head_code(self):
        """pull_request_target and secrets never meet the pull request's code: in privacy-gate-target.yml every
        checkout is the base commit, and ci.yml (which runs head code) has no pull_request_target and its only
        secret is on pushes to main."""
        wf = os.path.join(ROOT, ".github", "workflows")
        with open(os.path.join(wf, "privacy-gate-target.yml")) as f:
            target = f.read()
        with open(os.path.join(wf, "ci.yml")) as f:
            ci = f.read()
        refs = re.findall(r"^\s+ref: (.+)$", target, re.M)
        self.assertEqual(refs, ["${{ github.event.pull_request.base.sha }}"] * 2)
        self.assertNotIn("repository: ${{ github.event.pull_request.head", target)
        self.assertNotIn("working-directory", target)
        self.assertEqual(target.count("persist-credentials: false"), target.count("actions/checkout@"))
        self.assertNotIn("pull_request_target", ci.split("jobs:")[0])
        self.assertNotIn("pull_request_target", ci.split("jobs:")[1].replace("No job in this file runs on pull_request_target", ""))
        self.assertEqual(ci.count("secrets."), 1)
        main_job = ci[ci.index("  privacy-gate-main:"):ci.index("  tests:")]
        self.assertIn("if: github.event_name == 'push'", main_job)
        self.assertIn("secrets.", main_job)

    def test_push_to_main_never_skips_a_required_input(self):
        """Retro #1 (31 Dec): a gate that skips a required input on main reads green and checked nothing. Every job
        that runs on a push to main must fail when its input is missing, so no --allow-missing* flag may reach it."""
        wf = os.path.join(ROOT, ".github", "workflows")
        for name in sorted(os.listdir(wf)):
            with open(os.path.join(wf, name)) as f:
                text = f.read()
            self.assertEqual(allow_missing_violations(text), [], name)


# A small, strict reader for the workflow forms this repository uses (the stdlib has no YAML parser). It reads
# only what the rule needs: the top-level `on:` (scalar, flow list, flow map, block list or block map) and each
# job's own job-level `if:`. It fails closed: an `on:` it cannot read counts as push-capable, a job is exempt only
# when its job-level `if:` is exactly `github.event_name == 'pull_request'`, and a `jobs:` block it cannot read
# raises WorkflowUnreadable (the test errors; it never passes).
PR_ONLY_EVENTS = {"pull_request", "pull_request_target"}  # every other trigger can run on main without a PR
PR_ONLY_IF = re.compile(r"github\.event_name\s*==\s*'pull_request'")
EVENT = re.compile(r"[a-z_]+")
KEY = re.compile(r"([A-Za-z_][\w-]*):(?:\s+(.*))?")
BLOCK_SCALAR = re.compile(r"(?:^|:\s|-\s)[|>][-+0-9]*$")


class WorkflowUnreadable(ValueError):
    pass


def _strip_comment(s):
    """s without its YAML comment, and whether every quote it opened was closed. A quote opens a scalar only at
    the scalar's start; `#` starts a comment at the line start or after a space, outside quotes."""
    quote, start, i = None, True, 0
    while i < len(s):
        c = s[i]
        if quote:
            if quote == '"' and c == "\\":
                i += 2
                continue
            if c == quote:
                if quote == "'" and s[i + 1:i + 2] == "'":
                    i += 2
                    continue
                quote, start = None, False
        elif c == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip(), True
        elif c in "'\"" and start:
            quote = c
        elif c in "[{," or (c in ":-" and s[i + 1:i + 2] in ("", " ")):
            start = True
        elif c != " ":
            start = False
        i += 1
    return s.rstrip(), quote is None


def _structure(lines):
    """(line number, indent, content, quotes closed) of each line YAML reads as structure: comments stripped,
    blank and comment-only lines and block-scalar bodies (run: | ...) dropped."""
    out, block = [], None
    for n, raw in enumerate(lines):
        body = raw.lstrip(" ")
        indent = len(raw) - len(body)
        if block is not None:
            if not body.strip() or indent > block:
                continue
            block = None
        if body.startswith("\t"):
            raise WorkflowUnreadable("line %d: tab indent" % (n + 1))
        content, closed = _strip_comment(body)
        if not content:
            continue
        if indent == 0 and content in ("---", "..."):
            raise WorkflowUnreadable("line %d: more than one YAML document" % (n + 1))
        out.append((n, indent, content, closed))
        if BLOCK_SCALAR.search(content):
            block = indent
    return out


def _unquote(v):
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"" else v


def _split_flow(inner):
    """Top-level comma-separated items of a flow collection's inside, or None if brackets do not balance."""
    items, depth, cur = [], 0, ""
    for c in inner:
        if c in "[{":
            depth += 1
        elif c in "]}":
            depth -= 1
            if depth < 0:
                return None
        if c == "," and depth == 0:
            items.append(cur.strip())
            cur = ""
        else:
            cur += c
    if depth:
        return None
    items.append(cur.strip())
    return [i for i in items if i]


def _events(value, children):
    """The set of trigger names of `on:`, or None when the form is not one this reader knows for certain."""
    if value:
        if value[0] == "[" and value[-1] == "]":
            names = _split_flow(value[1:-1])
        elif value[0] == "{" and value[-1] == "}":
            items = _split_flow(value[1:-1])
            names = None if items is None else [i.split(":", 1)[0].strip() for i in items]
        else:
            names = [value]
    else:
        if not children:
            return None
        level = children[0][1]
        names = []
        for _, indent, content, closed in children:
            if indent != level:
                continue  # the event's own settings (branches:, types: ...)
            m = KEY.fullmatch(content)
            if content.startswith("- "):
                names.append(content[2:].strip())
            elif m:
                names.append(m.group(1))
            else:
                return None
    if names is None:
        return None
    names = [_unquote(n) for n in names]
    return set(names) if names and all(EVENT.fullmatch(n) for n in names) else None


def read_workflow(text):
    """(events or None, [(job, exempt, code)]): exempt means its job-level if: limits it to pull_request; code is
    the job's lines without comment-only lines. A second element `None` key holds the lines outside every job."""
    lines = text.replace("\r\n", "\n").split("\n")
    struct = _structure(lines)
    top = [k for k, s in enumerate(struct) if s[1] == 0]
    sections = {}
    for j, k in enumerate(top):
        n, _, content, closed = struct[k]
        m = KEY.fullmatch(content) or re.fullmatch(r"(['\"]on['\"]):(?:\s+(.*))?", content)
        if not m or not closed:
            raise WorkflowUnreadable("line %d: not a top-level key" % (n + 1))
        name = _unquote(m.group(1))
        if name in sections:
            raise WorkflowUnreadable("line %d: %s: twice" % (n + 1, name))
        end = top[j + 1] if j + 1 < len(top) else len(struct)
        sections[name] = (m.group(2) or "", struct[k + 1:end], n, struct[end][0] if end < len(struct) else len(lines))
    events = None
    if "on" in sections:
        value, children, _, _ = sections["on"]
        events = _events(value, children)
    if "jobs" not in sections or sections["jobs"][0]:
        raise WorkflowUnreadable("no block jobs: key")
    _, body, first, last = sections["jobs"]
    if not body:
        raise WorkflowUnreadable("jobs: is empty")
    level = body[0][1]
    starts = [k for k, s in enumerate(body) if s[1] == level]
    jobs, in_jobs = [], set()

    def code(a, b):
        return "\n".join(l for l in lines[a:b] if not l.lstrip().startswith("#"))
    for j, k in enumerate(starts):
        n, _, content, closed = body[k]
        m = KEY.fullmatch(content)
        if not m or m.group(2) or not closed:
            raise WorkflowUnreadable("line %d: not a job key" % (n + 1))
        end = starts[j + 1] if j + 1 < len(starts) else len(body)
        stop = body[end][0] if end < len(body) else last
        inner = body[k + 1:end]
        ifs = []
        if inner:
            key_level = inner[0][1]
            ifs = [(c, ok) for _, ind, c, ok in inner if ind == key_level and c.split(":", 1)[0] == "if"]
        if len(ifs) > 1:
            raise WorkflowUnreadable("line %d: job %s has more than one if:" % (n + 1, m.group(1)))
        exempt = False
        if ifs and ifs[0][1]:
            cond = ifs[0][0].split(":", 1)[1].strip()
            w = re.fullmatch(r"\$\{\{(.*)\}\}", cond)
            exempt = bool(PR_ONLY_IF.fullmatch((w.group(1) if w else cond).strip()))
        jobs.append((m.group(1), exempt, code(n, stop)))
        in_jobs.update(range(n, stop))
    outside = "\n".join(l for i, l in enumerate(lines) if i not in in_jobs and not l.lstrip().startswith("#"))
    return events, jobs, outside


def push_capable(events):
    return events is None or bool(events - PR_ONLY_EVENTS)


def allow_missing_violations(text):
    """Names of the jobs that can run on main without a pull request (a push, or any trigger but pull_request and
    pull_request_target) and pass an --allow-missing* flag; "(outside jobs)" for one in the workflow's top level."""
    events, jobs, outside = read_workflow(text)
    if not push_capable(events):
        return []
    out = [name for name, exempt, code in jobs if not exempt and "--allow-missing" in code]
    if "--allow-missing" in outside:
        out.append("(outside jobs)")
    return out


FLAG = "python3 -I scripts/privacy-gate.py --allow-missing-denylist"


def workflow(on, job_if=None, steps=None, header="name: t\n", job="gate"):
    """A sample workflow: `on` is the raw on: block, one job `job` whose steps pass FLAG unless steps is given."""
    lines = [header + on.rstrip("\n"), "", "jobs:", "  %s:" % job]
    if job_if is not None:
        lines.append("    if: " + job_if)
    lines.append("    runs-on: ubuntu-latest")
    lines.append("    steps:")
    lines.extend(steps or ["      - run: " + FLAG])
    return "\n".join(lines) + "\n"


class PushJobReader(unittest.TestCase):
    """The workflow reader behind test_push_to_main_never_skips_a_required_input (review round 1 of #10): each
    evasion form a reviewer named must still be seen as a push-capable job passing the flag."""

    PUSH = "on:\n  push:\n    branches: [main]\n"

    def flagged(self, text):
        return allow_missing_violations(text)

    # what a job-level pull_request-only `if:` may exempt, and nothing more
    def test_compound_job_if_is_push_capable(self):
        text = workflow(self.PUSH, job_if="github.event_name == 'pull_request' || github.ref == 'refs/heads/main'")
        self.assertEqual(self.flagged(text), ["gate"])

    def test_step_level_if_does_not_exempt_the_job(self):
        steps = ["      - if: github.event_name == 'pull_request'", "        run: echo pr",
                 "      - run: " + FLAG]
        self.assertEqual(self.flagged(workflow(self.PUSH, steps=steps)), ["gate"])

    def test_if_text_in_a_comment_does_not_exempt_the_job(self):
        steps = ["      # if: github.event_name == 'pull_request'", "      - run: " + FLAG]
        self.assertEqual(self.flagged(workflow(self.PUSH, steps=steps)), ["gate"])

    def test_if_in_a_trailing_comment_does_not_exempt_the_job(self):
        text = workflow(self.PUSH, job_if="always()  # if: github.event_name == 'pull_request'")
        self.assertEqual(self.flagged(text), ["gate"])

    # every form of on: that includes push
    def test_on_push_scalar(self):
        self.assertEqual(self.flagged(workflow("on: push\n")), ["gate"])

    def test_on_push_flow_list(self):
        self.assertEqual(self.flagged(workflow("on: [pull_request, push]\n")), ["gate"])

    def test_on_push_flow_map(self):
        self.assertEqual(self.flagged(workflow("on: {pull_request: {}, push: {branches: [main]}}\n")), ["gate"])

    def test_on_push_block_list(self):
        self.assertEqual(self.flagged(workflow("on:\n  - pull_request\n  - push\n")), ["gate"])

    def test_jobs_word_in_a_comment_above_on(self):
        text = workflow(self.PUSH, header="name: t\n# the jobs: below run on pushes too\n")
        self.assertEqual(self.flagged(text), ["gate"])

    def test_crlf_line_endings(self):
        self.assertEqual(self.flagged(workflow(self.PUSH).replace("\n", "\r\n")), ["gate"])

    def test_job_key_with_a_trailing_comment_is_its_own_job(self):
        steps = ["      - run: echo pr", "", "  main-gate:  # runs on push", "    runs-on: ubuntu-latest",
                 "    steps:", "      - run: " + FLAG]
        text = workflow(self.PUSH, job_if="github.event_name == 'pull_request'", steps=steps)
        self.assertEqual(self.flagged(text), ["main-gate"])

    def test_unreadable_on_counts_as_push_capable(self):
        # a YAML alias (or any form the reader does not know) fails closed: the workflow is scanned
        self.assertEqual(self.flagged(workflow("on: *events\n")), ["gate"])

    def test_no_on_key_counts_as_push_capable(self):
        self.assertEqual(self.flagged(workflow("")), ["gate"])

    def test_other_triggers_count_as_push_capable(self):
        # schedule, workflow_dispatch and the rest run on a branch (main included) without a pull request
        self.assertEqual(self.flagged(workflow("on:\n  schedule:\n    - cron: '0 3 * * *'\n")), ["gate"])

    def test_multi_line_or_quoted_if_is_not_exempt(self):
        for job_if in (">-\n      github.event_name == 'pull_request'", "\"github.event_name == 'pull_request'\"",
                       "github.event_name != 'pull_request'", "github.event_name == 'pull_request_target'"):
            with self.subTest(job_if=job_if):
                self.assertEqual(self.flagged(workflow(self.PUSH, job_if=job_if)), ["gate"])

    def test_compact_step_list_if_does_not_exempt_the_job(self):
        # a step list at the job's own key indent: `- if:` is a step's if:, not the job's
        text = workflow(self.PUSH, steps=[]).replace(
            "    steps:\n", "    steps:\n    - if: github.event_name == 'pull_request'\n      run: " + FLAG + "\n")
        self.assertEqual(self.flagged(text), ["gate"])

    def test_flag_outside_jobs_is_seen(self):
        text = workflow(self.PUSH, steps=["      - run: python3 -I scripts/privacy-gate.py $ARGS"],
                        header="name: t\nenv:\n  ARGS: --allow-missing-denylist\n")
        self.assertEqual(self.flagged(text), ["(outside jobs)"])

    def test_unreadable_jobs_raise(self):
        for text in (workflow(self.PUSH).replace("jobs:", "jobs: {}"),  # flow form
                     workflow(self.PUSH).replace("    runs-on:", "    if: always()\n    runs-on:").replace(
                         "    if: always()", "    if: always()\n    if: always()"),  # two job-level if:
                     workflow(self.PUSH).replace("  gate:", "  gate: {}"),  # a job key with a value
                     "---\n" + workflow(self.PUSH)):  # more than one document marker
            with self.subTest(text=text[:40]):
                with self.assertRaises(WorkflowUnreadable):
                    allow_missing_violations(text)

    # round 2 of #10: each form the hand-written reader lost
    def test_multi_line_plain_if_with_a_push_branch_is_not_exempt(self):
        job_if = "github.event_name == 'pull_request'\n      || github.event_name == 'push'"
        self.assertEqual(self.flagged(workflow(self.PUSH, job_if=job_if)), ["gate"])

    def test_quoted_brace_in_a_flow_map_does_not_hide_push(self):
        on = "on: {pull_request: {paths: ['{']}, push: {paths-ignore: ['}']}}\n"
        self.assertEqual(self.flagged(workflow(on)), ["gate"])

    def test_flag_reused_through_an_alias_is_seen_in_the_push_job(self):
        text = ("name: t\non: [push, pull_request]\n\njobs:\n"
                "  pr:\n    if: github.event_name == 'pull_request'\n    runs-on: ubuntu-latest\n"
                "    steps: &gate\n      - run: " + FLAG + "\n"
                "  main:\n    runs-on: ubuntu-latest\n    steps: *gate\n")
        self.assertEqual(self.flagged(text), ["main"])

    # what must stay exempt, so the rule is not simply "flag everything"
    def test_pull_request_only_job_is_exempt(self):
        for job_if in ("github.event_name == 'pull_request'", "${{ github.event_name == 'pull_request' }}",
                       "github.event_name == 'pull_request'  # a trailing comment"):
            with self.subTest(job_if=job_if):
                self.assertEqual(self.flagged(workflow("on: [push, pull_request]\n", job_if=job_if)), [])

    def test_pull_request_only_workflow_is_not_scanned(self):
        for on in ("on: pull_request_target\n", "on:\n  pull_request:\n    types: [opened]\n",
                   "on: [pull_request, pull_request_target]\n", "on: {pull_request: {branches: [main]}}\n"):
            with self.subTest(on=on):
                self.assertEqual(read_workflow(workflow(on))[0] - PR_ONLY_EVENTS, set())
                self.assertEqual(self.flagged(workflow(on)), [])

    def test_flag_in_a_comment_line_is_ignored(self):
        steps = ["      # no --allow-missing-denylist here", "      - run: python3 -I scripts/privacy-gate.py"]
        self.assertEqual(self.flagged(workflow(self.PUSH, steps=steps)), [])

    def test_real_ci_workflow_is_read_as_expected(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml")) as f:
            events, jobs, _ = read_workflow(f.read())
        self.assertEqual(events, {"pull_request", "push"})
        self.assertEqual([(name, exempt) for name, exempt, _ in jobs],
                         [("privacy-gate", True), ("privacy-gate-main", False), ("tests", False)])
        main = [code for name, _, code in jobs if name == "privacy-gate-main"][0]
        self.assertIn("python3 -I scripts/privacy-gate.py --commits", main)  # the gate call itself was read
        with open(os.path.join(ROOT, ".github", "workflows", "privacy-gate-target.yml")) as f:
            self.assertEqual(read_workflow(f.read())[0], {"pull_request_target"})


class CleanSeed(unittest.TestCase):
    def test_repo_passes(self):
        r = gate()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
