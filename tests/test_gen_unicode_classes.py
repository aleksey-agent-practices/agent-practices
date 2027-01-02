"""scripts/gen-unicode-classes.py: its parser refuses damaged input, and a run that fails writes nothing."""
import importlib.util
import os
import stat
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GEN = os.path.join(ROOT, "scripts", "gen-unicode-classes.py")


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
FAKE_SOURCES = {"UnicodeData.txt": GOOD,
                "PropList.txt": "0020          ; White_Space # Zs       SPACE\n002D          ; Dash # Pd       HYPHEN-MINUS\n",
                "DerivedCoreProperties.txt": "00AD          ; Default_Ignorable_Code_Point # Cf       SOFT HYPHEN\n"}


class Parser(unittest.TestCase):
    def test_a_first_last_pair_fills_the_whole_range(self):
        cats = load().categories(GOOD)
        self.assertEqual((cats[0x40], cats[0x41], cats[0x3400], cats[0x3FFF], cats[0x4DBF], cats[0x4DC0], cats[0x4DC1]),
                         ("Cn", "Lu", "Lo", "Lo", "Lo", "So", "Cn"))

    def test_damaged_input_stops_the_run(self):
        g = load()
        first, last = row(0x3400, "<X, First>", "Lo"), row(0x4DBF, "<X, Last>", "Lo")
        cases = {"malformed": "0041;A;Lu",
                 "end without start": last,
                 "start without end": first,
                 "start then an ordinary row": first + "\n" + row(0x3500, "Y", "Lo") + "\n" + last,
                 "ends that do not pair": first + "\n" + row(0x4DBF, "<Z, Last>", "Lo"),
                 "out of order": row(0x42, "B", "Lu") + "\n" + row(0x41, "A", "Lu"),
                 "repeated": row(0x41, "A", "Lu") + "\n" + row(0x41, "A", "Lu")}
        for name, text in cases.items():
            with self.subTest(name):
                with self.assertRaises(SystemExit):
                    g.categories(text)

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
        os.makedirs(os.path.join(d, "scripts"))
        os.makedirs(os.path.join(d, "tests", "data"))
        gate = os.path.join(d, "scripts", "privacy-gate.py")
        with open(gate, "w", encoding="utf-8") as f:
            f.write(gate_text)
        os.chmod(gate, 0o755)
        return gate, os.path.join(d, "tests", "data", "ucd-16.0.0-classes.txt")

    def test_a_source_that_fails_its_hash_writes_nothing(self):
        g = load()
        with tempfile.TemporaryDirectory() as d:
            gate, extract = self.tree(d, GATE_TEXT)
            src = os.path.join(d, "src")
            os.makedirs(src)
            for name, text in FAKE_SOURCES.items():
                with open(os.path.join(src, name), "w", encoding="utf-8") as f:
                    f.write(text)
            with self.assertRaises(SystemExit) as cm:
                g.main([src], root=d)
            self.assertIn("pinned SHA-256", str(cm.exception))
            with open(gate, encoding="utf-8") as f:
                self.assertEqual(f.read(), GATE_TEXT)
            self.assertFalse(os.path.exists(extract))

    def test_a_gate_without_its_end_marker_writes_nothing(self):
        g = load()
        g.read_sources = lambda src: FAKE_SOURCES
        with tempfile.TemporaryDirectory() as d:
            broken = GATE_TEXT.replace("# END CLASS_TABLE\n", "")
            gate, extract = self.tree(d, broken)
            with self.assertRaises(SystemExit):
                g.main(["unused"], root=d)
            with open(gate, encoding="utf-8") as f:
                self.assertEqual(f.read(), broken)
            self.assertFalse(os.path.exists(extract))

    def test_a_good_run_writes_both_and_keeps_the_gate_executable(self):
        g = load()
        g.read_sources = lambda src: FAKE_SOURCES
        with tempfile.TemporaryDirectory() as d:
            gate, extract = self.tree(d, GATE_TEXT)
            g.main(["unused"], root=d)
            with open(gate, encoding="utf-8") as f:
                text = f.read()
            self.assertTrue(text.startswith("before\n# BEGIN CLASS_TABLE (generated"))
            self.assertIn('    "0I 41K 42I 1C0V 1C4I E2FV E30I EAFV EB0I 3400K 4DC0V 4DC1I A78BV A78DI "\n)', text)
            self.assertTrue(os.stat(gate).st_mode & stat.S_IXUSR)
            with open(extract, encoding="utf-8") as f:
                rows = [l for l in f.read().splitlines() if not l.startswith("#")]
            self.assertIn("3400..4DBF ; gc ; Lo", rows)
            self.assertIn("00AD..00AD ; prop ; Default_Ignorable_Code_Point", rows)


if __name__ == "__main__":
    unittest.main()
