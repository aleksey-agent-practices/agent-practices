"""scripts/gen-unicode-classes.py: its parsers refuse damaged input, and a run that fails writes nothing."""
import importlib.util
import os
import re
import shutil
import stat
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GEN = os.path.join(ROOT, "scripts", "gen-unicode-classes.py")
UCD = os.path.join(ROOT, "tests", "data", "ucd-16.0.0")
FILES = ("UnicodeData.txt", "PropList.txt", "DerivedCoreProperties.txt", "DerivedAge.txt")


def load():
    spec = importlib.util.spec_from_file_location("gen_unicode_classes", GEN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def row(cp, name, cat):
    return "%04X;%s;%s;0;L;;;;;N;;;;;" % (cp, name, cat)


GOOD = "\n".join([row(0x41, "LATIN CAPITAL LETTER A", "Lu"), row(0x3400, "<CJK Ideograph Extension A, First>", "Lo"),
                  row(0x4DBF, "<CJK Ideograph Extension A, Last>", "Lo"), row(0x4DC0, "HEXAGRAM FOR THE CREATIVE", "So")])
GATE_TEXT = "before\n# BEGIN CLASS_TABLE old\nCLASS_TABLE = ()\n# END CLASS_TABLE\nafter\n"


def read_all(folder):
    out = {}
    for n in FILES:
        with open(os.path.join(folder, n), "rb") as f:
            out[n] = f.read()
    return out


class Parser(unittest.TestCase):
    def test_a_first_last_pair_fills_the_whole_range(self):
        cats = load().categories(GOOD)
        self.assertEqual((cats[0x40], cats[0x41], cats[0x3400], cats[0x3FFF], cats[0x4DBF], cats[0x4DC0], cats[0x4DC1]),
                         ("Cn", "Lu", "Lo", "Lo", "Lo", "So", "Cn"))

    def test_damaged_unicode_data_stops_the_run(self):
        g = load()
        first, last = row(0x3400, "<X, First>", "Lo"), row(0x4DBF, "<X, Last>", "Lo")
        cases = {"malformed": "0041;A;Lu",
                 "unknown category": row(0x41, "A", "Xx"),
                 "above U+10FFFF": row(0x110000, "X", "Lo"),
                 "end without start": last,
                 "start without end": first,
                 "start then an ordinary row": first + "\n" + row(0x3500, "Y", "Lo") + "\n" + last,
                 "ends that do not pair": first + "\n" + row(0x4DBF, "<Z, Last>", "Lo"),
                 "ends of different categories": first + "\n" + row(0x4DBF, "<X, Last>", "Lu"),
                 "out of order": row(0x42, "B", "Lu") + "\n" + row(0x41, "A", "Lu"),
                 "repeated": row(0x41, "A", "Lu") + "\n" + row(0x41, "A", "Lu")}
        for name, text in cases.items():
            with self.subTest(name):
                with self.assertRaises(SystemExit):
                    g.categories(text)

    def test_property_rows_are_read_strictly(self):
        g = load()
        got = g.ranges("# comment\n\n0009..000D    ; White_Space # Cc   [5]\n094D          ; InCB; Linker # Mn\n"
                       "2010          ; Dash # Pd\n", ("White_Space", "Dash", "InCB"))
        self.assertEqual(got, {"White_Space": set(range(9, 14)), "Dash": {0x2010}, "InCB": {0x94D}})
        for text in ("0041..0040 ; Dash # backwards\n", "0041000 ; Dash\n", "0041 Dash\n", "0041 ; ; Dash\n",
                     "0041..110000 ; Dash\n"):
            with self.subTest(text=text):
                with self.assertRaises(SystemExit):
                    g.ranges(text, ("Dash",))

    def test_the_gate_needs_exactly_one_block(self):
        g = load()
        self.assertEqual(g.replace_block(GATE_TEXT, "# BEGIN CLASS_TABLE new\n# END CLASS_TABLE"),
                         "before\n# BEGIN CLASS_TABLE new\n# END CLASS_TABLE\nafter\n")
        for text in ("no block\n", "# BEGIN CLASS_TABLE\nno end\n", "no begin\n# END CLASS_TABLE\n",
                     "# END CLASS_TABLE\n# BEGIN CLASS_TABLE\n", GATE_TEXT + GATE_TEXT):
            with self.subTest(text=text):
                with self.assertRaises(SystemExit):
                    g.replace_block(text, "# BEGIN CLASS_TABLE new\n# END CLASS_TABLE")


class Run(unittest.TestCase):
    def tree(self, d, gate_text):
        """A copy of the repo layout: the real vendored files and a gate file with the given text."""
        os.makedirs(os.path.join(d, "scripts"))
        shutil.copytree(UCD, os.path.join(d, "tests", "data", "ucd-16.0.0"))
        gate = os.path.join(d, "scripts", "privacy-gate.py")
        with open(gate, "w", encoding="utf-8") as f:
            f.write(gate_text)
        os.chmod(gate, 0o755)
        return gate

    def leftovers(self, d):
        return [os.path.join(p, n) for p, _, names in os.walk(d) for n in names if n.endswith(".tmp")]

    def test_each_vendored_file_is_checked_against_its_hash(self):
        g = load()
        for name in FILES:
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                gate = self.tree(d, GATE_TEXT)
                with open(os.path.join(d, "tests", "data", "ucd-16.0.0", name), "ab") as f:
                    f.write(b"\n")
                with self.assertRaises(SystemExit) as cm:
                    g.main([], root=d)
                self.assertIn(name, str(cm.exception))
                self.assertIn("pinned SHA-256", str(cm.exception))
                with open(gate, encoding="utf-8") as f:
                    self.assertEqual(f.read(), GATE_TEXT)

    def test_a_gate_without_its_end_marker_is_left_as_it_was(self):
        g = load()
        with tempfile.TemporaryDirectory() as d:
            broken = GATE_TEXT.replace("# END CLASS_TABLE\n", "")
            gate = self.tree(d, broken)
            with self.assertRaises(SystemExit):
                g.main([], root=d)
            with open(gate, encoding="utf-8") as f:
                self.assertEqual(f.read(), broken)
            self.assertEqual(self.leftovers(d), [])

    def test_a_good_run_writes_the_real_table_and_keeps_the_gate_executable(self):
        g = load()
        with open(os.path.join(ROOT, "scripts", "privacy-gate.py"), encoding="utf-8") as f:
            real = re.search(r"# BEGIN CLASS_TABLE.*?# END CLASS_TABLE", f.read(), re.S).group(0)
        with tempfile.TemporaryDirectory() as d:
            gate = self.tree(d, GATE_TEXT)
            g.main([], root=d)
            with open(gate, encoding="utf-8") as f:
                self.assertEqual(f.read(), "before\n" + real + "\nafter\n")
            self.assertTrue(os.stat(gate).st_mode & stat.S_IXUSR)
            self.assertEqual(self.leftovers(d), [])

    def test_an_import_whose_download_fails_its_hash_writes_nothing(self):
        g = load()
        with tempfile.TemporaryDirectory() as d:
            gate = self.tree(d, GATE_TEXT)
            upstream = os.path.join(d, "upstream")
            shutil.copytree(UCD, upstream)  # the stripped copies are not the files as published
            vendored = os.path.join(d, "tests", "data", "ucd-16.0.0")
            before = read_all(vendored)
            with self.assertRaises(SystemExit) as cm:
                g.main(["--import", upstream], root=d)
            self.assertIn("pinned SHA-256", str(cm.exception))
            self.assertEqual(read_all(vendored), before)
            with open(gate, encoding="utf-8") as f:
                self.assertEqual(f.read(), GATE_TEXT)

    def test_a_failed_write_leaves_no_temporary_file(self):
        g = load()
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "target")
            os.makedirs(target)  # replacing a directory with a file fails
            with self.assertRaises(OSError):
                g.write(target, b"data")
            self.assertEqual(self.leftovers(d), [])

    def test_usage(self):
        with self.assertRaises(SystemExit):
            load().main(["extra"], root=ROOT)


if __name__ == "__main__":
    unittest.main()
