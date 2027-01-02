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
WORD = "zq" + "planted" + chr(0x77) + "ord"  # the test deny-list entry


def gate(*args, denylist_value=WORD, cwd=None, ci=None):
    # Hermetic: the gate reads GITHUB_* to refuse an optional deny list outside pull requests, so the suite
    # must not inherit the runner's own event (it runs on pushes to main too). `ci` sets them explicitly.
    env = {k: v for k, v in os.environ.items() if k != "PRIVACY_DENYLIST" and not k.startswith("GITHUB_")}
    env.update(ci or {})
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

    def test_denylist_entry_catches_its_spaced_and_joined_spellings(self):
        # A deny-list entry is a name, not a byte string: "Zq Planted" must also catch "ZqPlanted", "zq-planted"
        # and "zq_planted", and a joined "ZqPlanted" must catch "Zq Planted" (1 Jan 2027: the joined spelling slipped).
        spaced, joined = "Zq" + "x Planted" + "name", "Zq" + "xPlanted" + "name"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            for entry in (spaced, joined):
                for text in ("Zq" + "xPlanted" + "name", "zq" + "x planted" + "name", "zq" + "x-planted" + "name",
                             "zq" + "x_planted" + "name", "ZQ" + "X  PLANTED" + "NAME", "zq" + "x.planted" + "name"):
                    with open(path, "w") as f:
                        f.write("see " + text + " here\n")
                    with self.subTest(entry=entry, text=text):
                        self.assertEqual(gate(path, cwd=d, denylist_value=entry).returncode, 1)
            with open(path, "w") as f:
                f.write("a zq" + "xplantednamesuffix word and the separate words zq" + "x and planted" + "name\n")
            self.assertEqual(gate(path, cwd=d, denylist_value=spaced).returncode, 0)  # boundaries still hold

    def test_denylist_entry_forms_all_normalise_to_one_name(self):
        # Round 1 of the spacing PR: separators inside an entry, acronyms, all-lowercase joined entries, non-ASCII
        # case steps and letter-digit steps all missed some spellings. One normalisation: separators inside the
        # entry are dropped, and any spelling may put separators between any two of its characters.
        cases = [
            ("zor" + "bix-quell", ["Zor" + "bix Quell", "Zor" + "bixQuell", "zor" + "bix_quell", "zor" + "bix.quell"]),
            ("XML" + "Quellz", ["XML" + " Quellz", "xml" + "-quellz", "XML" + "Quellz"]),
            ("morg" + "dahlx", ["Morg" + " Dahlx", "MORG" + "-DAHLX", "morg" + "_dahlx", "Morg" + "Dahlx"]),
            ("\u00c4rger" + "Quellx", ["\u00c4rger" + " Quellx", "\u00e4rger" + "-quellx"]),
            ("Agent" + "7Corpx", ["Agent" + " 7 Corpx", "agent" + "-7-corpx"]),
        ]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            for entry, texts in cases:
                for text in texts:
                    with open(path, "w", encoding="utf-8") as f:
                        f.write("see " + text + " here\n")
                    with self.subTest(entry=entry, text=text):
                        self.assertEqual(gate(path, cwd=d, denylist_value=entry).returncode, 1)
            with open(path, "w") as f:
                f.write("x" + "morgdahlx and morgdahlx" + "y and morg" + " then dahlx\n")
            self.assertEqual(gate(path, cwd=d, denylist_value="morg" + "dahlx").returncode, 0)  # ends keep boundaries
            with open(path, "w") as f:
                f.write("an id like zz_12345 and zz12345\n")
            self.assertEqual(gate(path, cwd=d, denylist_value="zz_").returncode, 1)  # a trailing "_" stays literal

    def test_unicode_spellings_on_both_sides(self):
        # Round 2 of the spacing PR: NBSP, zero-width and format characters, decomposed accents and "ß"/"SS"
        # were spellings one side normalised and the other did not. Each form is tried as the entry and as the text.
        base = "Caf\u00e9 Zorq" + "uelle Stra\u00dfe"  # a made-up three-word name with an accent and a sharp s
        forms = {
            "composed": base,
            "decomposed": "Cafe\u0301 Zorq" + "uelle Stra\u00dfe",
            "nbsp": base.replace(" ", "\u00a0"),
            "zero-width": base.replace(" ", "\u200b"),
            "soft-hyphen": base.replace(" ", "\u00ad"),
            "word-joiner": base.replace(" ", "\u2060"),
            "sharp-s-upper": "CAF\u00c9 ZORQ" + "UELLE STRASSE",
            "joined": base.replace(" ", ""),
        }
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            for ename, entry in forms.items():
                for tname, text in forms.items():
                    with open(path, "w", encoding="utf-8") as f:
                        f.write("see " + text + " here\n")
                    with self.subTest(entry=ename, text=tname):
                        self.assertEqual(gate(path, cwd=d, denylist_value=entry).returncode, 1)

    def test_inner_separators_do_not_count_toward_the_length(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write("version v 10 x and ab\n")
            for value in ("1.0", "a-b", "a\u00a0b", "x\u200by"):
                with self.subTest(value=value):
                    self.assertEqual(gate(path, cwd=d, denylist_value=value).returncode, 2)

    def test_long_near_miss_lines_scan_in_linear_time(self):
        # A near miss on every position, with every kind of separator: one 100k-character line.
        entry = "a " * 6 + "b"
        line = ("a\u00a0" * 6 + "a_") * (100_000 // 14)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w", encoding="utf-8") as f:
                f.write(line + "\n")
            t = __import__("time").monotonic()
            r = gate(path, cwd=d, denylist_value=entry)
            took = __import__("time").monotonic() - t
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertLess(took, 5.0)

    def load_gate(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("privacy_gate_under_test", GATE)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    @staticmethod
    def main_rule(entry):
        # The matcher main had before this PR, as the floor: the new one must flag everything it flagged.
        open_left, open_right = entry.startswith("*"), entry.endswith("*")
        core = entry.strip("*")
        left = r"(?<![A-Za-z0-9])" if core[0].isalnum() and not open_left else ""
        right = r"(?![A-Za-z0-9])" if core[-1].isalnum() and not open_right else ""
        return re.compile(left + re.escape(core) + right, re.IGNORECASE)

    def test_every_bmp_neighbour_flags_at_least_what_main_flagged(self):
        # Round 3 of the spacing PR: boundaries were checked on the folded line, so a neighbour that folds to an
        # ASCII letter (a superscript digit, "\u2122", "\u00df", a ligature, a full-width letter) hid a name main
        # flagged. Every BMP code point is tried before and after each entry.
        g = self.load_gate()
        entries = ["morg" + "dahl", "Zorbix" + " Quell", "zz" + "_", "*" + "vexor", "Agent" + "7", "Caf\u00e9" + "x"]
        for entry in entries:
            new, old = g.DenyMatcher([entry]), self.main_rule(entry)
            word = entry.strip("*")
            missed = []
            for cp in range(0x10000):
                if 0xD800 <= cp <= 0xDFFF:
                    continue
                c = chr(cp)
                for text in (c + word, word + c, "a " + c + word + " b"):
                    if old.search(text) and not new.search(text):
                        missed.append(hex(cp))
            with self.subTest(entry=entry):
                self.assertEqual(missed[:10], [])

    def test_every_bmp_letter_in_the_entry_flags_at_least_what_main_flagged(self):
        # Round 4 of the spacing PR: the per-code-point fold differed from the regex engine's IGNORECASE table for
        # the dotless "\u0131" and the dotted "\u0130", so main flagged spellings this head missed. Here the entry's
        # own letters vary: every BMP code point replaces each letter in turn, and whatever main flags must flag.
        g = self.load_gate()
        for entry in ["Kili" + "mor", "Zorbix" + " Quell", "*" + "vexor", "Agent" + "7", "Sorb" + "ix"]:
            new, old = g.DenyMatcher([entry]), self.main_rule(entry)
            word = entry.strip("*")
            missed = []
            for i in range(len(word)):
                for cp in range(0x10000):
                    if 0xD800 <= cp <= 0xDFFF:
                        continue
                    text = "a " + word[:i] + chr(cp) + word[i + 1:] + " b"
                    if old.search(text) and not new.search(text):
                        missed.append((i, hex(cp)))
            with self.subTest(entry=entry):
                self.assertEqual(missed[:10], [])

    def test_the_reported_case_table_spellings_flag(self):
        g = self.load_gate()
        m = g.DenyMatcher(["Kili" + "mor"])
        for text in ("K\u0131l\u0131" + "mor", "K\u0130L\u0130" + "MOR", "\u212aili" + "mor", "KILI" + "MOR"):
            with self.subTest(text=text):
                self.assertTrue(m.search(text))

    def test_combining_marks_in_any_order(self):
        g = self.load_gate()
        m = g.DenyMatcher(["Nh\u1ec7" + "tam"])
        for text in ("Nh\u1ec7" + "tam", "Nhe\u0323\u0302" + "tam", "Nhe\u0302\u0323" + "tam", "Nh\u1eb9\u0302" + "tam",
                     "NH\u1ec6" + "TAM", "nh e\u0302\u0323 " + "tam"):
            with self.subTest(text=ascii(text)):
                self.assertTrue(m.search(text))
        for order in ("e\u0323\u0302", "e\u0302\u0323"):  # the same in the entry
            with self.subTest(entry=ascii(order)):
                self.assertTrue(g.DenyMatcher(["Nh" + order + "tam"]).search("nh\u1ec7" + "tam"))
        # Since round 5 the skeleton keeps only letters and digits, so accents drop out: a name without its mark
        # is flagged too. That over-flags, which fails closed.
        self.assertTrue(m.search("Nhe\u0302" + "tam"))
        self.assertTrue(m.search("Nhe" + "tam"))

    def test_hangul_composed_and_decomposed(self):
        import unicodedata
        g = self.load_gate()
        word = "\ud55c\uad6d" + "\uc5b4"
        for entry, text in ((word, unicodedata.normalize("NFD", word)), (unicodedata.normalize("NFD", word), word),
                            (word, "\ud55c \uad6d" + "\uc5b4")):
            with self.subTest(entry=ascii(entry), text=ascii(text)):
                self.assertTrue(g.DenyMatcher([entry]).search("x " + text + " y"))
        self.assertFalse(g.DenyMatcher([word]).search("\ud55c\uad6d"))

    def test_leading_literal_separator(self):
        g = self.load_gate()
        m = g.DenyMatcher(["_" + "vexorid"])
        for text in ("x_vexor" + "id", "a _VEXOR" + "ID b", "_vex or" + "id"):
            with self.subTest(text=text):
                self.assertTrue(m.search(text))
        for text in ("vexor" + "id", "a vexor" + "id b", "-vexor" + "id"):
            with self.subTest(text=text):
                self.assertFalse(m.search(text))

    def test_a_match_inside_a_length_changing_fold(self):
        # "\u00df" folds to "ss" and "\ufb01" to "fi": a match may start or end inside such an expansion, and the
        # neighbour is then the expanding character itself (not ASCII, so it does not block).
        g = self.load_gate()
        self.assertTrue(g.DenyMatcher(["Stra" + "sse"]).search("die Stra\u00df" + "e hier"))
        self.assertTrue(g.DenyMatcher(["sorb" + "ix"]).search("Kla\u00df" + "orbix"))  # starts inside the "ss"
        self.assertTrue(g.DenyMatcher(["quel" + "fi"]).search("quel" + "\ufb01"))
        self.assertTrue(g.DenyMatcher(["quel" + "f"]).search("quel" + "\ufb01"))  # ends inside the "fi"
        self.assertFalse(g.DenyMatcher(["Stra" + "sse"]).search("Strasse" + "nbahn"))

    def test_spellings_are_caught_in_commits_staged_files_and_binary_data(self):
        entry = "Zorbix" + " Quell"
        spelled = "zorbix\u00a0" + "QUELL"
        with tempfile.TemporaryDirectory() as d:
            ident = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                     "GIT_AUTHOR_EMAIL": "noreply" + "@" + "example.com", "GIT_COMMITTER_EMAIL": "noreply" + "@" + "example.com"}

            def git(*a):
                subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, env=ident)
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "clean")
            git("commit", "-q", "--allow-empty", "-m", "mentions " + spelled)
            r = gate("--commits", "HEAD~1..HEAD", os.path.join(d, ".git", "HEAD"), cwd=d, denylist_value=entry)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            with open(os.path.join(d, "s.md"), "w", encoding="utf-8") as f:
                f.write("see zor-bix_quell\n")
            git("add", "s.md")
            r = gate("--staged", cwd=d, denylist_value=entry)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("s.md:", r.stdout)
            for name, data in (("a.bin", b"\x00\x01xzorbix" + b"quellx\x00"),
                               ("b.bin", b"\x00\x00" + ("Zorbix Qu" + "ell").encode("utf-16-le"))):
                path = os.path.join(d, name)
                with open(path, "wb") as f:
                    f.write(data)
                with self.subTest(name=name):
                    r = gate(path, cwd=d, denylist_value=entry)
                    self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                    self.assertIn("1 binary scanned", r.stdout)
                os.remove(path)

    def test_no_character_that_is_not_a_letter_or_digit_splits_a_name(self):
        # Round 5: the skeleton dropped a fixed list of separators, and each review found the next class it left
        # out (U+2010, U+2212, U+034F, "/", "\u00b7"). Now every BMP code point that is not a letter or digit after
        # the fold (and the Hangul fillers) is tried between the two words of an entry, singly and doubled.
        g = self.load_gate()
        m = g.DenyMatcher(["Zorbix" + " Quell"])
        missed = []
        for cp in range(0x10000):
            if 0xD800 <= cp <= 0xDFFF:
                continue
            c = chr(cp)
            if not all(g.is_sep(f) for f in g.fold(c)[0]):
                continue
            for text in ("zorbix" + c + "quell", "a ZORBIX" + c + c + "QUELL b"):
                if not m.search(text):
                    missed.append(hex(cp))
        self.assertEqual(missed[:10], [])
        for c in ("\u2010", "\u2212", "\u034f", "/", "\u00b7", "\u3164", "\x07", "\u2800"):
            with self.subTest(c=ascii(c)):
                self.assertTrue(m.search("Zorbix" + c + "Quell"))

    def test_the_stated_cost_text_joined_by_punctuation_is_flagged(self):
        # The cost of the letters-and-digits skeleton, stated in the docstring: punctuation between the parts of a
        # name no longer hides it. Ordinary prose is not flagged: this repository's own files pass with
        # made-up entries (test_ordinary_text_is_not_flagged).
        g = self.load_gate()
        m = g.DenyMatcher(["foo" + "bar"])
        for text in ("foo/" + "bar", "foo." + "bar()", '"foo" + "' + 'bar"', "f.o.o.b.a.r"):
            with self.subTest(text=text):
                self.assertTrue(m.search(text))

    def test_ordinary_text_is_not_flagged(self):
        # False positives: every tracked text file of this repository (docs, scripts, tests), scanned with three
        # made-up entries, has no hit. This file is left out: it spells those entries on purpose.
        g = self.load_gate()
        m = g.DenyMatcher(["Zorbix" + " Quell", "Kili" + "mor", "Nh\u1ec7" + "tam"])
        files = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True, check=True).stdout.split()
        hits = []
        for name in files:
            if name == "tests/test_privacy_gate.py":
                continue
            try:
                with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                    for number, line in enumerate(f, 1):
                        if m.search(line):
                            hits.append(f"{name}:{number}")
            except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
                continue
        self.assertGreater(len(files), 20)
        self.assertEqual(hits, [])

    def test_a_reordered_mark_run_at_a_match_boundary(self):
        g = self.load_gate()
        m = g.DenyMatcher(["morg" + "dahl"])
        for text in ("\u0323\u0302morg" + "dahl", "morg" + "dahl\u0302\u0323 x", "x \u0302\u0323morg" + "dahl\u0323\u0302"):
            with self.subTest(text=ascii(text)):
                self.assertTrue(m.search(text))
        self.assertFalse(m.search("xmorg" + "dahl\u0323\u0302"))  # the ASCII "x" still blocks

    def test_the_blocked_candidate_retry_on_the_skeleton_path(self):
        # Spellings the literal matcher misses ("-" for the space), so only the skeleton's retry loop can find them.
        g = self.load_gate()
        m = g.DenyMatcher(["Zorbix" + " Quell"])
        self.assertTrue(m.search("xzorbix-" + "quell then zorbix-" + "quell"))
        self.assertTrue(m.search("zorbix-" + "quellx zorbix-" + "quellxx zorbix-" + "quell"))
        self.assertFalse(m.search("xzorbix-" + "quell then zorbix-" + "quellx"))

    def test_literal_only_hits_in_commits_staged_files_and_binary_data(self):
        # The dotless and dotted i are caught by main's literal matcher (IGNORECASE), not the skeleton; check
        # that path end to end too.
        entry = "Kili" + "mor"
        spelled = "K\u0131l\u0131" + "mor"
        with tempfile.TemporaryDirectory() as d:
            ident = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_COMMITTER_NAME": "t",
                     "GIT_AUTHOR_EMAIL": "noreply" + "@" + "example.com", "GIT_COMMITTER_EMAIL": "noreply" + "@" + "example.com"}

            def git(*a):
                subprocess.run(["git", "-C", d, *a], check=True, capture_output=True, env=ident)
            git("init", "-q")
            git("commit", "-q", "--allow-empty", "-m", "clean")
            git("commit", "-q", "--allow-empty", "-m", "mentions " + spelled)
            r = gate("--commits", "HEAD~1..HEAD", os.path.join(d, ".git", "HEAD"), cwd=d, denylist_value=entry)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            with open(os.path.join(d, "s.md"), "w", encoding="utf-8") as f:
                f.write("see K\u0130L\u0130" + "MOR\n")
            git("add", "s.md")
            r = gate("--staged", cwd=d, denylist_value=entry)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            path = os.path.join(d, "a.bin")
            with open(path, "wb") as f:
                f.write(b"\x00\x01" + spelled.encode("utf-8") + b"\x00")
            r = gate(path, cwd=d, denylist_value=entry)
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("1 binary scanned", r.stdout)

    def test_round_three_neighbours(self):
        g = self.load_gate()
        m = g.DenyMatcher(["morg" + "dahl"])
        for text in ("Morg" + "dahl\u00b9 wrote", "see morg" + "dahl\u00b2", "morg" + "dahl\u2122", "morg" + "dahl\u00df",
                     "\ufb01morg" + "dahl", "\u2461morg" + "dahl", "\u339amorg" + "dahl", "\uff2d\uff2f\uff32\uff27morg" + "dahl",
                     "morg" + "dahl\u0301 x", "morg" + "dahl\u2026 x"):
            with self.subTest(text=text):
                self.assertTrue(m.search(text))
        for text in ("xmorg" + "dahl", "morg" + "dahly", "9morg" + "dahl"):  # an ASCII neighbour still blocks
            with self.subTest(text=text):
                self.assertFalse(m.search(text))

    def test_a_blocked_first_candidate_does_not_hide_a_later_one(self):
        g = self.load_gate()
        m = g.DenyMatcher(["morg" + "dahl"])
        self.assertTrue(m.search("xmorg" + "dahl then morg" + "dahl"))
        self.assertTrue(m.search("morg" + "dahlx morg" + "dahlxx morg" + "dahl"))
        self.assertFalse(m.search("xmorg" + "dahl then morg" + "dahlx"))

    def test_prefix_entry_needs_its_literal_separator(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write("an id like zz12345 and zz 12345\n")
            self.assertEqual(gate(path, cwd=d, denylist_value="zz" + "_").returncode, 0)
            with open(path, "w") as f:
                f.write("an id like zz_12345\n")
            self.assertEqual(gate(path, cwd=d, denylist_value="zz" + "_").returncode, 1)

    def test_a_finding_names_its_file_and_line_and_never_the_entry(self):
        entry = "Zorbix" + " Quell"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "notes.md")
            with open(path, "w", encoding="utf-8") as f:
                f.write("clean\nclean\nsee zorbix\u00a0quell here\n")
            r = gate(path, cwd=d, denylist_value=entry)
            out = r.stdout + r.stderr
            self.assertEqual(r.returncode, 1, out)
            self.assertIn("notes.md:3: denylist", out)
            for word in ("zorbix", "quell"):
                self.assertNotIn(word, out.lower())

    def test_a_too_short_denylist_entry_is_a_setup_error(self):
        # 1 Jan 2027: a deny-list secret that held only "-" matched every hyphen and gave 1,520 findings on main.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.md")
            with open(path, "w") as f:
                f.write("clean-text\n")
            for value in ("-", "ab", "*x*", "---", WORD + "\n-", "Q" + "j", "*" + "Vq" + "*", "W" + " k", WORD + "\n" + "Zy"):
                with self.subTest(value=value):
                    r = gate(path, cwd=d, denylist_value=value)
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                    self.assertIn("too short", r.stdout + r.stderr)
                    for entry in value.split("\n"):  # never printed: neither the short entry nor the others
                        core = entry.strip("* ")
                        if len(core) >= 2 and core.isalpha():
                            self.assertNotIn(core, r.stdout + r.stderr)
                            self.assertNotIn(core.lower(), (r.stdout + r.stderr).lower())
            self.assertEqual(gate(path, cwd=d, denylist_value="abc").returncode, 0)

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


# .github/workflows/privacy-gate-pr.yml as GitHub reads it (PyYAML; `on` loads as True), pinned whole: any added
# step, input, env value, secret reference or trigger is a diff here. Change it only together with the workflow,
# in a reviewed pull request; the property tests in ForkCheck say why each value is what it is.
PGPR_DENYLIST_JOB = {'if': "github.event.workflow_run.event == 'pull_request' && "
                           'github.event.workflow_run.head_repository.full_name == github.repository',
                     'runs-on': 'ubuntu-latest',
                     'environment': 'privacy-gate',
                     'permissions': {'contents': 'read'},
                     'concurrency': {'group': 'privacy-gate-denylist-${{ github.event.workflow_run.head_sha }}',
                                     'cancel-in-progress': False},
                     'steps': [{'name': 'Check out the trusted gate (main only)',
                                'uses': 'actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
                                'with': {'ref': '${{ github.sha }}',
                                         'fetch-depth': 0,
                                         'persist-credentials': False}},
                               {'name': 'Fetch the change as git objects (no checkout)',
                                'env': {'MAIN_SHA': '${{ github.sha }}',
                                        'HEAD_SHA': '${{ github.event.workflow_run.head_sha }}'},
                                'run': 'printf \'%s\' "$HEAD_SHA" | grep -qE \'^[0-9a-f]{40}$\'\n'
                                       'git fetch -q --no-tags origin "$HEAD_SHA"\n'
                                       'git cat-file -e "$HEAD_SHA^{commit}"\n'
                                       'test "$(git rev-parse HEAD)" = "$MAIN_SHA"\n'
                                       'test -z "$(git status --porcelain)"\n'},
                               {'name': 'Privacy gate with the deny list',
                                'id': 'gate',
                                'env': {'PRIVACY_DENYLIST': '${{ secrets.PRIVACY_DENYLIST }}',
                                        'MAIN_SHA': '${{ github.sha }}',
                                        'HEAD_SHA': '${{ github.event.workflow_run.head_sha }}'},
                                'run': 'python3 -I scripts/privacy-gate.py --hide-denylist-locations --commits '
                                       '"$MAIN_SHA..$HEAD_SHA"'},
                               {'name': 'Token of the privacy-gate App (commit statuses only)',
                                'id': 'status_token',
                                'if': 'always()',
                                'uses': 'actions/create-github-app-token@acaece7d8da19e4b5d04e168913c70a76932682e',
                                'with': {'client-id': '${{ secrets.PRIVACY_GATE_APP_CLIENT_ID }}',
                                         'private-key': '${{ secrets.PRIVACY_GATE_APP_KEY }}',
                                         'permission-statuses': 'write'}},
                               {'name': "Post the result on the pull request's head commit",
                                'if': "always() && steps.status_token.outcome == 'success'",
                                'env': {'GH_TOKEN': '${{ steps.status_token.outputs.token }}',
                                        'REPO': '${{ github.repository }}',
                                        'HEAD_SHA': '${{ github.event.workflow_run.head_sha }}',
                                        'OUTCOME': '${{ steps.gate.outcome }}',
                                        'RUN_URL': '${{ github.server_url }}/${{ github.repository '
                                                   '}}/actions/runs/${{ github.run_id }}'},
                                'run': 'printf \'%s\' "$HEAD_SHA" | grep -qE \'^[0-9a-f]{40}$\'\n'
                                       'state=failure; desc="deny list: findings or the gate did not run"\n'
                                       'if [ "$OUTCOME" = "success" ]; then state=success; desc="deny list: '
                                       'clean"; fi\n'
                                       'gh api -X POST "repos/$REPO/statuses/$HEAD_SHA" -f state="$state" -f '
                                       'context=privacy-gate-pr \\\n'
                                       '  -f description="$desc" -f target_url="$RUN_URL" > /dev/null\n'}]}
PGPR_FORK_JOB = {'if': "github.event.workflow_run.event == 'pull_request' && "
                       'github.event.workflow_run.head_repository.full_name != github.repository',
                 'runs-on': 'ubuntu-latest',
                 'permissions': {'contents': 'read', 'statuses': 'write'},
                 'concurrency': {'group': 'privacy-gate-fork-${{ github.event.workflow_run.head_sha }}',
                                 'cancel-in-progress': False},
                 'steps': [{'name': 'Check out the trusted gate (main only)',
                            'uses': 'actions/checkout@11d5960a326750d5838078e36cf38b85af677262',
                            'with': {'ref': '${{ github.sha }}', 'fetch-depth': 0, 'persist-credentials': False}},
                           {'name': 'Fetch the change as git objects (no checkout)',
                            'env': {'MAIN_SHA': '${{ github.sha }}',
                                    'HEAD_SHA': '${{ github.event.workflow_run.head_sha }}'},
                            'run': 'printf \'%s\' "$HEAD_SHA" | grep -qE \'^[0-9a-f]{40}$\'\n'
                                   'git fetch -q --no-tags origin "$HEAD_SHA"\n'
                                   'git cat-file -e "$HEAD_SHA^{commit}"\n'
                                   'test "$(git rev-parse HEAD)" = "$MAIN_SHA"\n'
                                   'test -z "$(git status --porcelain)"\n'},
                           {'name': 'Privacy gate, built-in rules (no deny list on forks)',
                            'id': 'gate',
                            'env': {'MAIN_SHA': '${{ github.sha }}',
                                    'HEAD_SHA': '${{ github.event.workflow_run.head_sha }}'},
                            'run': 'python3 -I scripts/privacy-gate.py --no-denylist --commits '
                                   '"$MAIN_SHA..$HEAD_SHA"'},
                           {'name': "Post the result on the pull request's head commit",
                            'if': 'always()',
                            'env': {'GH_TOKEN': '${{ github.token }}',
                                    'REPO': '${{ github.repository }}',
                                    'HEAD_SHA': '${{ github.event.workflow_run.head_sha }}',
                                    'OUTCOME': '${{ steps.gate.outcome }}',
                                    'RUN_URL': '${{ github.server_url }}/${{ github.repository }}/actions/runs/${{ '
                                               'github.run_id }}'},
                            'run': 'printf \'%s\' "$HEAD_SHA" | grep -qE \'^[0-9a-f]{40}$\'\n'
                                   'state=failure; desc="fork: built-in rules failed or did not run"\n'
                                   'if [ "$OUTCOME" = "success" ]; then state=success; desc="fork: built-in rules '
                                   'only, not the deny list"; fi\n'
                                   'gh api -X POST "repos/$REPO/statuses/$HEAD_SHA" -f state="$state" -f '
                                   'context=privacy-gate-fork \\\n'
                                   '  -f description="$desc" -f target_url="$RUN_URL" > /dev/null\n'}]}
PRIVACY_GATE_PR_YML = {
    "name": 'privacy-gate-pr',
    True: {'workflow_run': {'workflows': ['ci'], 'types': ['completed']}},  # `on:`
    "permissions": {'contents': 'read'},
    "jobs": {"privacy-gate-denylist": PGPR_DENYLIST_JOB, "privacy-gate-fork": PGPR_FORK_JOB},
}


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
        """The routing is pinned as whole values of the loaded YAML, never as substrings: each job's `if:` equals
        one constant, and only the deny-list job has an environment."""
        _, deny, fork = self._pr_jobs()
        pr = "github.event.workflow_run.event == 'pull_request'"
        self.assertEqual(deny["if"], pr + " && github.event.workflow_run.head_repository.full_name == github.repository")
        self.assertEqual(fork["if"], pr + " && github.event.workflow_run.head_repository.full_name != github.repository")
        self.assertEqual(deny["environment"], "privacy-gate")
        self.assertNotIn("environment", fork)
        self.assertEqual(sorted(deny), ["concurrency", "environment", "if", "permissions", "runs-on", "steps"])
        self.assertEqual(sorted(fork), ["concurrency", "if", "permissions", "runs-on", "steps"])
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml")) as f:
            ci = f.read()
        # the pull request job checks the pull request's own commits, not GitHub's test merge commit
        self.assertIn('range="$BASE_SHA..$HEAD_SHA"', ci)

    def test_no_job_with_a_secret_or_pull_request_target_runs_head_code(self):
        """Secrets never meet the pull request's code: privacy-gate-pr.yml runs on workflow_run (main's copy), every
        checkout is main, the head commit is only fetched as objects, and values from the triggering run reach a
        step only through env. ci.yml (which runs head code) has no pull_request_target, and its only secret is on
        pushes to main. No workflow uses pull_request_target: GitHub blocks it on public repositories by default."""
        wf = os.path.join(ROOT, ".github", "workflows")
        with open(os.path.join(wf, "privacy-gate-pr.yml")) as f:
            target = f.read()
        with open(os.path.join(wf, "ci.yml")) as f:
            ci = f.read()
        events, jobs, _ = read_workflow(target)
        self.assertEqual(events, {"workflow_run"})
        self.assertEqual([name for name, _, _ in jobs], ["privacy-gate-denylist", "privacy-gate-fork"])
        refs = re.findall(r"^\s+ref: (.+)$", target, re.M)
        self.assertEqual(refs, ["${{ github.sha }}"] * 2)
        self.assertNotIn("repository: ${{", target)
        self.assertNotIn("working-directory", target)
        self.assertEqual(target.count("persist-credentials: false"), target.count("actions/checkout@"))
        for line in target.splitlines():
            if "${{" in line and "github.event" in line:  # event data only in env values and job conditions
                stripped = line.strip()
                self.assertTrue(re.match(r"^(if|[A-Z_]+): ", stripped) or stripped.startswith("group:"), line)
        for name in os.listdir(wf):
            with open(os.path.join(wf, name)) as f:
                self.assertNotIn("pull_request_target", read_workflow(f.read())[0], name)
        self.assertNotIn("pull_request_target", ci.split("jobs:")[0])
        self.assertNotIn("pull_request_target", ci.split("jobs:")[1].replace("No job in this file runs on pull_request_target", ""))
        self.assertEqual(ci.count("secrets."), 1)
        main_job = ci[ci.index("  privacy-gate-main:"):ci.index("  tests:")]
        self.assertIn("if: github.event_name == 'push'", main_job)
        self.assertIn("secrets.", main_job)

    # The two jobs of privacy-gate-pr.yml, read as YAML (not as text). A commit status belongs to the SHA
    # repository-wide and the newest one of a context wins, so the jobs must never share a context, and the one
    # the ruleset requires ("privacy-gate-pr") is posted only by the deny-list job, with the privacy-gate App's
    # token (docs/privacy-gate-pr.md).
    def _pr_jobs(self):
        with open(os.path.join(ROOT, ".github", "workflows", "privacy-gate-pr.yml")) as f:
            doc = _load(f.read())
        self.assertEqual(sorted(doc["jobs"]), ["privacy-gate-denylist", "privacy-gate-fork"])
        return doc, doc["jobs"]["privacy-gate-denylist"], doc["jobs"]["privacy-gate-fork"]

    def _post_step(self, job):
        posts = [s for s in job["steps"] if "/statuses/$HEAD_SHA" in s.get("run", "")]
        self.assertEqual(len(posts), 1)
        return posts[0]

    def test_the_whole_workflow_is_exactly_as_reviewed(self):
        """The guard for privacy-gate-pr.yml: the loaded file equals PRIVACY_GATE_PR_YML, job by job. A new step
        (git apply, cherry-pick, `git show ... | python3`), input, env value, secret reference or trigger fails
        here by construction, whether or not a property test below names it."""
        doc, deny, fork = self._pr_jobs()
        self.assertEqual(deny, PGPR_DENYLIST_JOB)
        self.assertEqual(fork, PGPR_FORK_JOB)
        self.assertEqual(doc, PRIVACY_GATE_PR_YML)

    def test_the_trigger_is_a_completed_ci_run(self):
        doc = self._pr_jobs()[0]
        self.assertEqual(doc[True], {"workflow_run": {"workflows": ["ci"], "types": ["completed"]}})
        self.assertEqual(set(doc), {"name", True, "permissions", "jobs"})

    def test_each_job_posts_its_own_context(self):
        _, deny, fork = self._pr_jobs()
        contexts = {name: re.findall(r"-f context=(\S+)", self._post_step(job)["run"])
                    for name, job in (("deny", deny), ("fork", fork))}
        self.assertEqual(contexts, {"deny": ["privacy-gate-pr"], "fork": ["privacy-gate-fork"]})
        # no other workflow, and no other step, posts the required context
        wf = os.path.join(ROOT, ".github", "workflows")
        for name in os.listdir(wf):
            with open(os.path.join(wf, name)) as f:
                text = f.read()
            expected = 1 if name == "privacy-gate-pr.yml" else 0
            self.assertEqual(len(re.findall(r"context=privacy-gate-pr\b(?!-)", text)), expected, name)

    def test_the_required_context_is_posted_with_the_app_token_only(self):
        _, deny, fork = self._pr_jobs()
        apps = [s for s in deny["steps"] if s.get("uses", "").startswith("actions/create-github-app-token@")]
        self.assertEqual(len(apps), 1)
        self.assertEqual(apps[0], {
            "name": "Token of the privacy-gate App (commit statuses only)",
            "id": "status_token",
            "if": "always()",
            "uses": "actions/create-github-app-token@acaece7d8da19e4b5d04e168913c70a76932682e",
            "with": {"client-id": "${{ secrets.PRIVACY_GATE_APP_CLIENT_ID }}",
                     "private-key": "${{ secrets.PRIVACY_GATE_APP_KEY }}",
                     "permission-statuses": "write"},
        })  # no owner, repositories or other permission-* input: this repository, statuses only
        post = self._post_step(deny)
        self.assertEqual(post["env"]["GH_TOKEN"], "${{ steps.status_token.outputs.token }}")
        self.assertEqual(post["if"], "always() && steps.status_token.outcome == 'success'")
        # the deny-list job's own GITHUB_TOKEN cannot post statuses; only the fork job's can (its own context)
        self.assertEqual(deny["permissions"], {"contents": "read"})
        self.assertEqual(fork["permissions"], {"contents": "read", "statuses": "write"})
        self.assertEqual(self._post_step(fork)["env"]["GH_TOKEN"], "${{ github.token }}")
        self.assertEqual(self._pr_jobs()[0]["permissions"], {"contents": "read"})  # the workflow default

    def test_the_status_is_a_failure_unless_the_gate_step_succeeded(self):
        for job in self._pr_jobs()[1:]:
            gates = [s for s in job["steps"] if "scripts/privacy-gate.py" in s.get("run", "")]
            self.assertEqual([s.get("id") for s in gates], ["gate"])
            post = self._post_step(job)
            self.assertEqual(post["env"]["OUTCOME"], "${{ steps.gate.outcome }}")
            lines = post["run"].splitlines()
            self.assertEqual(len(lines), 5, lines)
            self.assertEqual(lines[0], "printf '%s' \"$HEAD_SHA\" | grep -qE '^[0-9a-f]{40}$'")
            self.assertRegex(lines[1], r'^state=failure; desc="[^"$`]+"$')
            self.assertRegex(lines[2], r'^if \[ "\$OUTCOME" = "success" \]; then state=success; desc="[^"$`]+"; fi$')
            self.assertRegex(lines[3], r'^gh api -X POST "repos/\$REPO/statuses/\$HEAD_SHA" -f state="\$state" '
                                       r'-f context=privacy-gate-(pr|fork) \\$')
            self.assertEqual(lines[4].strip(), '-f description="$desc" -f target_url="$RUN_URL" > /dev/null')
            self.assertTrue(post["if"].startswith("always()"))

    def test_every_head_sha_is_the_triggering_runs_and_checked(self):
        for job in self._pr_jobs()[1:]:
            for step in job["steps"]:
                env = step.get("env", {})
                if "HEAD_SHA" in env:
                    self.assertEqual(env["HEAD_SHA"], "${{ github.event.workflow_run.head_sha }}", step["name"])
                if "MAIN_SHA" in env:
                    self.assertEqual(env["MAIN_SHA"], "${{ github.sha }}", step["name"])
                if "$HEAD_SHA" in step.get("run", "") and step.get("id") != "gate":
                    self.assertTrue(step["run"].startswith("printf '%s' \"$HEAD_SHA\" | grep -qE '^[0-9a-f]{40}$'\n"),
                                    step["name"])

    def test_each_gate_step_is_mains_gate_over_exactly_the_pull_requests_commits(self):
        """The whole gate step is one value: the range, the flags and the env. Dropping --commits, or widening the
        range, would post a success without checking the pull request's commits."""
        _, deny, fork = self._pr_jobs()
        def gate(job):
            found = [s for s in job["steps"] if s.get("id") == "gate"]
            self.assertEqual(len(found), 1)
            return found[0]
        shas = {"MAIN_SHA": "${{ github.sha }}", "HEAD_SHA": "${{ github.event.workflow_run.head_sha }}"}
        self.assertEqual(gate(deny), {
            "name": "Privacy gate with the deny list",
            "id": "gate",
            "env": {"PRIVACY_DENYLIST": "${{ secrets.PRIVACY_DENYLIST }}", **shas},
            "run": 'python3 -I scripts/privacy-gate.py --hide-denylist-locations --commits "$MAIN_SHA..$HEAD_SHA"',
        })
        self.assertEqual(gate(fork), {
            "name": "Privacy gate, built-in rules (no deny list on forks)",
            "id": "gate",
            "env": shas,
            "run": 'python3 -I scripts/privacy-gate.py --no-denylist --commits "$MAIN_SHA..$HEAD_SHA"',
        })

    def test_each_secret_is_read_by_one_step_only(self):
        """Which step reads which secret, as a set: nothing outside those steps (job keys, other steps, the
        workflow's top level) mentions a secret."""
        doc, deny, fork = self._pr_jobs()
        # Any string that names `secret` in any spelling (secrets['X'], toJSON(secrets), a lower-case name) must be
        # exactly one whole `${{ secrets.NAME }}` value, or the test fails.
        whole = re.compile(r"\$\{\{ secrets\.([A-Z][A-Z0-9_]*) \}\}")
        def names(value, where):
            found = []
            for text in _strings(value):
                if "secret" in text.lower():
                    m = whole.fullmatch(text)
                    self.assertIsNotNone(m, "%s: %r" % (where, text))
                    found.append(m.group(1))
            return found
        readers = {}
        for job_name, job in doc["jobs"].items():
            self.assertEqual(names({k: v for k, v in job.items() if k != "steps"}, job_name), [], job_name)
            for step in job["steps"]:
                for name in names(step, step["name"]):
                    readers.setdefault(name, set()).add((job_name, step["name"]))
        self.assertEqual(names({k: v for k, v in doc.items() if k != "jobs"}, "top level"), [])
        token = ("privacy-gate-denylist", "Token of the privacy-gate App (commit statuses only)")
        self.assertEqual(readers, {
            "PRIVACY_DENYLIST": {("privacy-gate-denylist", "Privacy gate with the deny list")},
            "PRIVACY_GATE_APP_CLIENT_ID": {token},
            "PRIVACY_GATE_APP_KEY": {token},
        })

    def test_only_the_fork_job_skips_the_deny_list(self):
        _, deny, fork = self._pr_jobs()
        def gate(job):
            return [s for s in job["steps"] if s.get("id") == "gate"][0]
        self.assertNotIn("--no-denylist", json.dumps(deny))
        self.assertEqual(gate(deny)["env"]["PRIVACY_DENYLIST"], "${{ secrets.PRIVACY_DENYLIST }}")
        self.assertIn("--no-denylist", gate(fork)["run"])
        self.assertNotIn("secret", json.dumps(fork).lower())

    def test_the_head_is_fetched_as_objects_and_never_checked_out(self):
        for job in self._pr_jobs()[1:]:
            checkouts = [s for s in job["steps"] if s.get("uses", "").startswith("actions/checkout@")]
            self.assertEqual([s["with"]["ref"] for s in checkouts], ["${{ github.sha }}"])
            fetch = [s for s in job["steps"] if "git fetch" in s.get("run", "")]
            self.assertEqual(len(fetch), 1)
            self.assertEqual(fetch[0]["run"], "\n".join([
                "printf '%s' \"$HEAD_SHA\" | grep -qE '^[0-9a-f]{40}$'",
                'git fetch -q --no-tags origin "$HEAD_SHA"',
                'git cat-file -e "$HEAD_SHA^{commit}"',
                'test "$(git rev-parse HEAD)" = "$MAIN_SHA"',
                'test -z "$(git status --porcelain)"',
            ]) + "\n")
            for step in job["steps"]:
                text = step.get("run", "")
                for verb in ("checkout", "switch", "worktree", "reset", "restore", "merge", "pull"):
                    self.assertNotRegex(text, r"\bgit\s+%s\b" % verb, step["name"])

    def test_each_job_has_its_own_concurrency_and_never_cancels_a_running_job(self):
        doc, deny, fork = self._pr_jobs()
        self.assertNotIn("concurrency", doc)
        self.assertEqual(deny["concurrency"], {"group": "privacy-gate-denylist-${{ github.event.workflow_run.head_sha }}",
                                               "cancel-in-progress": False})
        self.assertEqual(fork["concurrency"], {"group": "privacy-gate-fork-${{ github.event.workflow_run.head_sha }}",
                                               "cancel-in-progress": False})

    def test_ci_grants_no_status_or_check_writes(self):
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml")) as f:
            ci = _load(f.read())
        blocks = [ci.get("permissions")] + [job.get("permissions") for job in ci["jobs"].values()]
        for perms in blocks:
            if perms is None:
                continue
            self.assertIsInstance(perms, dict, perms)  # never write-all
            for scope in ("statuses", "checks"):
                self.assertNotEqual(perms.get(scope), "write", perms)
        self.assertEqual(ci["permissions"], {"contents": "read"})

    def test_push_to_main_never_skips_a_required_input(self):
        """Retro #1 (31 Dec): a gate that skips a required input on main reads green and checked nothing. Every job
        that runs on a push to main must fail when its input is missing, so no --allow-missing* flag may reach it."""
        wf = os.path.join(ROOT, ".github", "workflows")
        names = sorted(n for n in os.listdir(wf) if n.endswith((".yml", ".yaml")))
        self.assertIn("ci.yml", names)
        for name in names:
            with open(os.path.join(wf, name), encoding="utf-8") as f:
                text = f.read()
            self.assertEqual(allow_missing_violations(text), [], name)


# The workflows are read with PyYAML (yaml.safe_load), the same YAML GitHub reads, so aliases, quoting, flow and
# multi-line forms resolve to real values; no text is matched. GitHub's ubuntu runners ship python3-yaml. The rule
# fails closed: an `on:` value of an unknown shape, or no `on:` at all, counts as push-capable; a job is exempt
# only when its job-level `if:` is a string that is exactly `github.event_name == 'pull_request'` (bare or in
# ${{ }}); a file that does not load, a duplicate key, or a `jobs:` that is not a map of maps raises
# WorkflowUnreadable, so the test errors and never passes.
try:
    import yaml
except ImportError:  # the test must fail, not skip: without PyYAML nothing would be checked
    yaml = None

PR_ONLY_EVENTS = {"pull_request", "pull_request_target"}  # every other trigger can run on main without a PR
PR_ONLY_IF = "github.event_name == 'pull_request'"


class WorkflowUnreadable(ValueError):
    pass


def _load(text):
    if yaml is None:
        raise AssertionError("PyYAML is missing (python3-yaml): the workflow check cannot run, so it fails")

    class StrictLoader(yaml.SafeLoader):
        pass

    def mapping(loader, node, deep=False):
        keys = set()
        for k, _ in node.value:
            key = loader.construct_object(k, deep=True)
            if key in keys:
                raise WorkflowUnreadable("line %d: duplicate key %r" % (k.start_mark.line + 1, key))
            keys.add(key)
        return loader.construct_mapping(node, deep=True)
    StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)
    try:
        return yaml.load(text, Loader=StrictLoader)
    except yaml.YAMLError as e:
        raise WorkflowUnreadable(str(e)) from e


def _events(on):
    """The set of trigger names of the loaded `on:` value, or None when its shape is not str, list or map of str."""
    if isinstance(on, str):
        names = [on]
    elif isinstance(on, list):
        names = on
    elif isinstance(on, dict):
        names = list(on)
    else:
        return None
    return set(names) if names and all(isinstance(n, str) for n in names) else None


def _exempt(cond):
    if not isinstance(cond, str):
        return False
    cond = cond.strip()
    if cond.startswith("${{") and cond.endswith("}}"):
        cond = cond[3:-2].strip()
    return cond == PR_ONLY_IF


def _strings(value):
    """Every string in a loaded value: map keys and values, list items, scalars."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def read_workflow(text):
    """(events or None, [(job, exempt, strings)], strings outside jobs) of one workflow file."""
    doc = _load(text)
    if not isinstance(doc, dict):
        raise WorkflowUnreadable("not a map at the top level")
    ons = [k for k in doc if k is True or k == "on"]  # YAML 1.1 reads a bare `on` key as the boolean True
    if len(ons) > 1:
        raise WorkflowUnreadable("on: twice (as `on` and as true)")
    events = _events(doc[ons[0]]) if ons else None
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs or not all(isinstance(j, dict) for j in jobs.values()):
        raise WorkflowUnreadable("jobs: is not a non-empty map of jobs")
    out = [(str(name), _exempt(job.get("if")), list(_strings(job))) for name, job in jobs.items()]
    outside = [s for k, v in doc.items() if k != "jobs" for s in _strings(v)]
    return events, out, outside


def push_capable(events):
    return events is None or bool(events - PR_ONLY_EVENTS)


def allow_missing_violations(text):
    """Names of the jobs that can run on main without a pull request (a push, or any trigger but pull_request and
    pull_request_target) and pass an --allow-missing* flag; "(outside jobs)" for one in the workflow's top level."""
    events, jobs, outside = read_workflow(text)
    if not push_capable(events):
        return []
    out = [name for name, exempt, strings in jobs if not exempt and any("--allow-missing" in s for s in strings)]
    if any("--allow-missing" in s for s in outside):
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
    lines.extend(steps if steps is not None else ["      - run: " + FLAG])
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
        # an on: value of any shape but str, list or map of names fails closed: the workflow is scanned
        for on in ("on: 42\n", "on: [push, [pull_request]]\n", "on:\n", "on: []\n"):
            with self.subTest(on=on):
                self.assertEqual(self.flagged(workflow(on)), ["gate"])

    def test_bare_and_quoted_on_keys_are_both_read(self):
        # YAML 1.1 loads a bare `on` key as the boolean True; a quoted "on" stays a string
        self.assertEqual(read_workflow(workflow("on: pull_request\n"))[0], {"pull_request"})
        self.assertEqual(read_workflow(workflow("'on': pull_request\n"))[0], {"pull_request"})

    def test_no_on_key_counts_as_push_capable(self):
        self.assertEqual(self.flagged(workflow("")), ["gate"])

    def test_other_triggers_count_as_push_capable(self):
        # schedule, workflow_dispatch and the rest run on a branch (main included) without a pull request
        self.assertEqual(self.flagged(workflow("on:\n  schedule:\n    - cron: '0 3 * * *'\n")), ["gate"])

    def test_multi_line_or_other_if_is_not_exempt(self):
        for job_if in ("|\n      github.event_name == 'pull_request'\n      || github.event_name == 'push'",
                       "github.event_name != 'pull_request'", "github.event_name == 'pull_request_target'",
                       "[github.event_name == 'pull_request']", "true"):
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
        on_twice = workflow(self.PUSH).replace("jobs:", "'on': pull_request\njobs:")
        for text in ("name: t\non: push\njobs: {}\n",  # no job at all
                     "name: t\non: push\n",  # no jobs: key
                     workflow(self.PUSH).replace("    runs-on:", "    if: always()\n    runs-on:").replace(
                         "    if: always()", "    if: github.event_name == 'pull_request'\n    if: always()"),
                     workflow(self.PUSH).replace("jobs:", "jobs:\n  gate: run-this\n  other:"),  # a job not a map
                     workflow("on: *events\n"),  # an undefined alias
                     workflow(self.PUSH) + "---\nname: second\n",  # two documents
                     on_twice,  # on as true and as "on"
                     "- just\n- a list\n"):
            with self.subTest(text=text[:40]):
                with self.assertRaises(WorkflowUnreadable):
                    allow_missing_violations(text)

    def test_duplicate_if_key_cannot_hide_the_last_value(self):
        # PyYAML alone keeps the last of two equal keys; the strict loader refuses both orders
        for first, second in (("github.event_name == 'pull_request'", "always()"),
                              ("always()", "github.event_name == 'pull_request'")):
            text = workflow(self.PUSH, job_if=first).replace("    runs-on:", "    if: %s\n    runs-on:" % second)
            with self.assertRaises(WorkflowUnreadable):
                allow_missing_violations(text)

    def test_flag_and_if_look_alike_inside_a_run_block(self):
        # text inside a run: | body is the step's string, never the job's if:, and a flag there is seen
        for look_alike in ("if: github.event_name == 'pull_request'", "# if: github.event_name == 'pull_request'"):
            steps = ["      - run: |", "          " + look_alike, "          " + FLAG]
            with self.subTest(look_alike=look_alike):
                self.assertEqual(self.flagged(workflow(self.PUSH, steps=steps)), ["gate"])

    def test_missing_pyyaml_fails_not_skips(self):
        global yaml
        saved, yaml = yaml, None
        try:
            with self.assertRaisesRegex(AssertionError, "PyYAML is missing"):
                allow_missing_violations(workflow(self.PUSH))
        finally:
            yaml = saved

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
                       "github.event_name == 'pull_request'  # a trailing comment",
                       "\"github.event_name == 'pull_request'\"",  # YAML quoting: the same string
                       ">-\n      github.event_name == 'pull_request'"):  # folded: the same string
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
        with open(os.path.join(ROOT, ".github", "workflows", "ci.yml"), encoding="utf-8") as f:
            events, jobs, _ = read_workflow(f.read())
        self.assertEqual(events, {"pull_request", "push"})
        self.assertEqual([(name, exempt) for name, exempt, _ in jobs],
                         [("privacy-gate", True), ("privacy-gate-main", False), ("tests", False)])
        strings = {name: "\n".join(found) for name, _, found in jobs}
        self.assertIn('python3 -I scripts/privacy-gate.py --commits "$range"', strings["privacy-gate-main"])
        # the pull request job keeps its flag (it is exempt, not unread)
        self.assertIn("privacy-gate.py --allow-missing-denylist", strings["privacy-gate"])
        with open(os.path.join(ROOT, ".github", "workflows", "privacy-gate-pr.yml")) as f:
            self.assertEqual(read_workflow(f.read())[0], {"workflow_run"})


class OptionalDenylistOnlyOnPullRequests(unittest.TestCase):
    """The gate itself refuses to make the deny list optional on GitHub Actions unless the event is a pull
    request (review of #10, round 3: abbreviations and --no-denylist skipped the list on a push to main)."""

    SPELLINGS = ["--allow-missing-denylist", "--allow", "--allow-miss", "--no-denylist", "--no-d"]

    def clean_file(self, d):
        path = os.path.join(d, "a.md")
        with open(path, "w") as f:
            f.write("clean\n")
        return path

    def test_every_spelling_is_refused_on_a_push(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.clean_file(d)
            for flag in self.SPELLINGS:
                with self.subTest(flag=flag):
                    r = gate(flag, path, denylist_value=None, cwd=d,
                             ci={"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "push"})
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_other_events_and_a_missing_event_are_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.clean_file(d)
            for event in ["schedule", "workflow_dispatch", "merge_group", ""]:
                for flag in ["--allow-missing-denylist", "--no-denylist"]:
                    with self.subTest(event=event, flag=flag):
                        ci = {"GITHUB_ACTIONS": "true"}
                        if event:
                            ci["GITHUB_EVENT_NAME"] = event
                        r = gate(flag, path, denylist_value=None, cwd=d, ci=ci)
                        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                        self.assertIn("only on pull requests", r.stderr)

    def run_event(self, flag, payload):
        with tempfile.TemporaryDirectory() as d:
            path = self.clean_file(d)
            ev = os.path.join(d, "event.json")
            with open(ev, "w") as f:
                f.write(payload)
            return gate(flag, path, denylist_value=None, cwd=d,
                        ci={"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_run", "GITHUB_EVENT_PATH": ev})

    def test_a_workflow_run_after_a_pull_request_allows_only_no_denylist(self):
        # privacy-gate-pr.yml's fork job: --no-denylist on a workflow_run that follows a pull_request run.
        pr = '{"workflow_run": {"event": "pull_request"}}'
        r = self.run_event("--no-denylist", pr)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self.run_event("--allow-missing-denylist", pr)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        for payload in ('{"workflow_run": {"event": "push"}}', '{"workflow_run": {}}', "{}", "[]", "broken", ""):
            with self.subTest(payload=payload):
                r = self.run_event("--no-denylist", payload)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("only on pull requests", r.stderr)
        with tempfile.TemporaryDirectory() as d:  # no event file at all
            r = gate("--no-denylist", self.clean_file(d), denylist_value=None, cwd=d,
                     ci={"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_run"})
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

    def test_a_workflow_run_refuses_both_flags_and_an_empty_deny_list(self):
        # The fork job may pass --no-denylist only; with --allow-missing-denylist next to it the gate still refuses.
        # The deny-list job with the secret unset, empty or blank fails, so its status is a failure.
        with tempfile.TemporaryDirectory() as d:
            path = self.clean_file(d)
            ev = os.path.join(d, "event.json")
            with open(ev, "w") as f:
                f.write('{"workflow_run": {"event": "pull_request"}}')
            ci = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "workflow_run", "GITHUB_EVENT_PATH": ev}
            for flags in (["--no-denylist", "--allow-missing-denylist"], ["--allow-missing-denylist", "--no-denylist"]):
                with self.subTest(flags=flags):
                    r = gate(*flags, path, denylist_value=None, cwd=d, ci=ci)
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            for value in (None, "", "\n", "  \n\t\n"):
                with self.subTest(denylist=value):
                    r = gate("--hide-denylist-locations", path, denylist_value=value, cwd=d, ci=ci)
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                    self.assertIn("no deny list", r.stdout + r.stderr)

    def test_abbreviations_are_refused_everywhere(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.clean_file(d)
            for flag in ["--allow", "--allow-miss", "--no-d", "--hide"]:
                with self.subTest(flag=flag):
                    r = gate(flag, path, denylist_value=None, cwd=d)
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                    self.assertIn("unrecognized arguments", r.stderr)

    def test_pull_request_events_keep_both_flags(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.clean_file(d)
            for event in ["pull_request", "pull_request_target"]:
                ci = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": event}
                r = gate("--allow-missing-denylist", path, denylist_value=None, cwd=d, ci=ci)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("deny list SKIPPED", r.stderr)
                r = gate("--no-denylist", path, denylist_value=None, cwd=d, ci=ci)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_deny_list_present_on_a_push_is_unaffected(self):
        with tempfile.TemporaryDirectory() as d:
            path = self.clean_file(d)
            push = {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "push"}
            r = gate(path, cwd=d, ci=push)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            # main's job still passes the flag until #10 lands; with the secret set it must still run in full
            r = gate("--allow-missing-denylist", path, cwd=d, ci=push)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("deny list: 1 entry from PRIVACY_DENYLIST", r.stdout)


class CleanSeed(unittest.TestCase):
    def test_repo_passes(self):
        r = gate()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
