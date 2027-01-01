"""budget-pick, evidence.py, contribute.py and the report-card validator, on real input."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILLS = os.path.join(ROOT, "skills")


def run(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, **kw)


class BudgetPick(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = os.path.join(SKILLS, "budget-pick", "budget.example.json")

    def tearDown(self):
        self.tmp.cleanup()

    def pick(self, usage, kind):
        path = os.path.join(self.tmp.name, "usage.json")
        with open(path, "w") as f:
            json.dump({"accounts": usage}, f)
        r = run([sys.executable, "-I", os.path.join(SKILLS, "budget-pick", "budget-pick"), "pick", "--kind", kind,
                 "--config", self.cfg, "--usage", path])
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    @staticmethod
    def acct(label, week, five=0.1, days=3):
        reset = int((time.time() + days * 86400) * 1000)
        return {"label": label, "enabled": True, "status": "ready", "limitWindows": [
            {"windowMinutes": 10080, "utilization": week, "resetAt": reset},
            {"windowMinutes": 300, "utilization": five, "resetAt": reset}]}

    def test_review_stays_on_claude(self):
        usage = [self.acct("personal-claude", 0.5), self.acct("codex", 0.1)]
        self.assertEqual(self.pick(usage, "review"), "claude-personal")
        self.assertEqual(self.pick(usage, "build"), "codex")

    def test_last_resort_only_when_nothing_else(self):
        usage = [self.acct("personal-claude", 0.95), self.acct("work-claude", 0.0, days=0.1), self.acct("codex", 0.97)]
        self.assertEqual(self.pick(usage, "review"), "claude-work")
        usage[0] = self.acct("personal-claude", 0.5)
        self.assertEqual(self.pick(usage, "review"), "claude-personal")

    def test_wait_when_full_or_five_hour_busy(self):
        usage = [self.acct("personal-claude", 0.95), self.acct("codex", 0.2, five=0.95)]
        self.assertEqual(self.pick(usage, "build"), "wait")

    def test_orchestrate_up_to_its_own_cap(self):
        usage = [self.acct("personal-claude", 0.97), self.acct("codex", 0.2)]
        self.assertEqual(self.pick(usage, "orchestrate"), "claude-personal")
        self.assertEqual(self.pick(usage, "build"), "codex")

    def test_missing_config_fails(self):
        r = run([sys.executable, "-I", os.path.join(SKILLS, "budget-pick", "budget-pick"), "pick",
                 "--config", os.path.join(self.tmp.name, "none.json")])
        self.assertEqual(r.returncode, 2)
        self.assertIn("no config", r.stderr)


class Evidence(unittest.TestCase):
    def check(self, body, *args):
        return run([sys.executable, "-I", os.path.join(SKILLS, "verify", "evidence.py"), *args], input=body)

    def test_complete(self):
        body = "## Evidence\n\n- Commit: abc1234\n\n```\n$ make test\nOK\n```\n\n- Not verified: CI on macOS\n"
        self.assertEqual(self.check(body, "--head", "abc1234def").returncode, 0)

    def test_incomplete(self):
        r = self.check("## Evidence\n\nIt works.\n")
        self.assertEqual(r.returncode, 1)
        for rule in ("no-proof", "no-commit", "no-not-verified"):
            self.assertIn(rule, r.stdout)

    def test_template_alone_fails(self):
        with open(os.path.join(ROOT, "templates", "evidence.md")) as f:
            self.assertEqual(self.check(f.read()).returncode, 1)

    def test_empty_not_verified_followed_by_a_sibling_fails(self):
        body = "## Evidence\n- Commit: abc1234\n- Artifacts: run.log\n- Not verified:\n- Side effects: none\n"
        r = self.check(body)
        self.assertEqual(r.returncode, 1)
        self.assertIn("no-not-verified", r.stdout)
        nested = "## Evidence\n- Commit: abc1234\n- Artifacts: run.log\n- Not verified:\n  - CI on macOS\n"
        self.assertEqual(self.check(nested).returncode, 0)

    def test_stale_commit(self):
        body = "## Evidence\n- Commit: abc1234\n- Artifacts: run.log\n- Not verified: nothing\n"
        self.assertEqual(self.check(body, "--head", "fff9999").returncode, 1)


class Contribute(unittest.TestCase):
    def test_new_then_submit_dry_run(self):
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            os.makedirs(os.path.join(repo, "scripts"))
            shutil.copy(os.path.join(ROOT, "scripts", "privacy-gate.py"), os.path.join(repo, "scripts"))
            subprocess.run(["git", "init", "-q", repo], check=True)
            tool = os.path.join(SKILLS, "practices-contribute", "contribute.py")
            env = {**os.environ, "PRIVACY_DENYLIST": "zq" + "planted" + chr(0x77) + "ord"}
            r = run([sys.executable, "-I", tool, "new", "--repo", repo, "--slug", "small-prs", "--title", "Small PRs"])
            self.assertEqual(r.returncode, 0, r.stderr)
            page = os.path.join(repo, "practices", "small-prs.md")
            r = run([sys.executable, "-I", tool, "submit", "--repo", repo, "--slug", "small-prs", "--dry-run"], env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("template comments", r.stderr)
            with open(page) as f:
                text = f.read()
            import re
            text = re.sub(r"<!--.*?-->", "Filled in.", text, flags=re.S)
            with open(page, "w") as f:
                f.write(text + "\nAsk " + "zq" + "planted" + chr(0x77) + "ord" + " first.\n")
            r = run([sys.executable, "-I", tool, "submit", "--repo", repo, "--slug", "small-prs", "--dry-run"], env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("privacy gate failed", r.stderr)
            with open(page, "w") as f:
                f.write(text)
            r = run([sys.executable, "-I", tool, "submit", "--repo", repo, "--slug", "small-prs", "--dry-run"], env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("gh pr create --draft", r.stdout)
            self.assertIn("git switch -c practice/small-prs refs/remotes/origin/main", r.stdout)
            self.assertNotIn("push -u origin main", r.stdout)
            # the changelog line is committed with the page, by pathspec
            with open(os.path.join(repo, "CHANGELOG.md"), "w") as f:
                f.write("- practice: small-prs\n")
            r = run([sys.executable, "-I", tool, "submit", "--repo", repo, "--slug", "small-prs", "--dry-run"], env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("commit -m practice: small-prs -- practices/small-prs.md CHANGELOG.md", r.stdout)
            # anything else already staged stops the run
            with open(os.path.join(repo, "other.txt"), "w") as f:
                f.write("x\n")
            subprocess.run(["git", "-C", repo, "add", "other.txt"], check=True)
            r = run([sys.executable, "-I", tool, "submit", "--repo", repo, "--slug", "small-prs", "--dry-run"], env=env)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("other files are already staged (other.txt)", r.stderr)

    def contribute_setup(self, d, email):
        """A local bare remote with main, and a clone on a branch holding an ungated local commit."""
        ident = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                 "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_EMAIL": email, "PRIVACY_DENYLIST": "zq" + "planted" + chr(0x77) + "ord"}

        def git(*a, cwd=None):
            return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True,
                                  env=ident).stdout.strip()
        remote, repo = os.path.join(d, "remote.git"), os.path.join(d, "repo")
        git("init", "-q", "--bare", "-b", "main", remote)
        git("clone", "-q", remote, repo)
        git("switch", "-q", "-c", "main", cwd=repo)
        os.makedirs(os.path.join(repo, "scripts"))
        shutil.copy(os.path.join(ROOT, "scripts", "privacy-gate.py"), os.path.join(repo, "scripts"))
        git("add", ".", cwd=repo)
        git("commit", "-q", "-m", "base", cwd=repo)
        git("push", "-q", "origin", "main", cwd=repo)
        git("switch", "-q", "-c", "work", cwd=repo)  # local work, never gated, never meant for the remote
        with open(os.path.join(repo, "notes.md"), "w") as f:
            f.write("call " + "someone" + "@" + "corp-mail" + ".io\n")
        git("add", "notes.md", cwd=repo)
        git("commit", "-q", "-m", "local notes", cwd=repo)
        tool = os.path.join(SKILLS, "practices-contribute", "contribute.py")
        run([sys.executable, "-I", tool, "new", "--repo", repo, "--slug", "small-prs", "--title", "Small PRs"])
        page = os.path.join(repo, "practices", "small-prs.md")
        import re
        with open(page) as f:
            text = re.sub(r"<!--.*?-->", "Filled in.", f.read(), flags=re.S)
        with open(page, "w") as f:
            f.write(text)
        fake = os.path.join(d, "bin")
        os.makedirs(fake)
        with open(os.path.join(fake, "gh"), "w") as f:
            f.write("#!/bin/sh\necho fake-gh \"$@\"\n")
        os.chmod(os.path.join(fake, "gh"), 0o755)
        env = {**ident, "PATH": fake + os.pathsep + os.environ["PATH"]}
        r = run([sys.executable, "-I", tool, "submit", "--repo", repo, "--slug", "small-prs"], env=env)
        return r, remote, git

    def test_submit_pushes_only_the_page_commit(self):
        """A real submit against a local bare remote: an earlier, ungated local commit is not pushed."""
        with tempfile.TemporaryDirectory() as d:
            r, remote, git = self.contribute_setup(d, "noreply" + "@" + "example.com")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            pushed = git("log", "--format=%s", "main..practice/small-prs", cwd=remote)
            self.assertEqual(pushed, "practice: small-prs")
            files = git("ls-tree", "-r", "--name-only", "practice/small-prs", cwd=remote).split()
            self.assertNotIn("notes.md", files)

    def test_submit_refuses_a_private_commit_identity(self):
        with tempfile.TemporaryDirectory() as d:
            r, remote, git = self.contribute_setup(d, "ann" + "@" + "corp-mail" + ".io")
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("nothing was pushed", r.stderr)
            self.assertEqual(git("branch", "--list", "practice/*", cwd=remote), "")


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class ReportCards(unittest.TestCase):
    card = os.path.join(SKILLS, "report-cards", "card.mjs")

    def test_examples_validate_and_build(self):
        ex = os.path.join(SKILLS, "report-cards", "examples")
        for name in sorted(os.listdir(ex)):
            with self.subTest(name=name):
                r = run(["node", self.card, "check", os.path.join(ex, name)])
                self.assertEqual(r.returncode, 0, r.stderr)
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "card.html")
            r = run(["node", self.card, "html", os.path.join(ex, "2-pr-review.json"), "-o", out])
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out) as f:
                self.assertIn("data-report-card", f.read())

    def check_spec(self, blocks, env=None):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            with open(p, "w") as f:
                json.dump({"v": 1, "title": "t", "blocks": blocks}, f)
            return run(["node", self.card, "check", p], env={**os.environ, **(env or {})})

    VERDICT = {"type": "verdict", "status": "ok", "label": "OK", "text": "All good."}

    def test_rejects_a_secret(self):
        bad = dict(self.VERDICT, text="token " + "gh" + "p_" + "a" * 36)
        r = self.check_spec([bad])
        self.assertEqual(r.returncode, 1)
        self.assertIn("secret", r.stderr)

    def test_link_allowlist(self):
        action = {"type": "owner_action", "title": "x", "link": {"label": "l", "url": "https://other.example.org/x"}}
        r = self.check_spec([self.VERDICT, action])
        self.assertEqual(r.returncode, 1)
        self.assertIn("allowed HTTPS host", r.stderr)
        r = self.check_spec([self.VERDICT, action], env={"REPORT_CARDS_LINK_HOSTS": "other.example.org"})
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_first_block_must_be_a_verdict_and_md_escapes(self):
        r = self.check_spec([{"type": "text", "text": "hi"}])
        self.assertEqual(r.returncode, 1)
        self.assertIn("first block must be a verdict", r.stderr)
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.json")
            with open(p, "w") as f:
                json.dump({"v": 1, "title": "t", "blocks": [dict(self.VERDICT, text="a <b>bold</b> claim")]}, f)
            out = os.path.join(d, "c.html")
            r = run(["node", self.card, "html", p, "-o", out])
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out) as f:
                self.assertNotIn("<b>bold</b>", f.read())  # spec data is inlined as escaped JSON, never as HTML

if __name__ == "__main__":
    unittest.main()
