#!/usr/bin/env python3
"""Regenerate the privacy gate's character-class table from the Unicode Character Database.

  python3 -I scripts/gen-unicode-classes.py UCD_DIR

UCD_DIR holds UnicodeData.txt, PropList.txt and DerivedCoreProperties.txt of the version in UCD_VERSION. Their
SHA-256 must match SOURCES, or nothing is written. It rewrites:
  - the CLASS_TABLE block in scripts/privacy-gate.py (between the "# BEGIN CLASS_TABLE" and "# END CLASS_TABLE"
    lines), the one table the gate reads at run time;
  - tests/data/ucd-<version>-classes.txt, the tests' own copy of the inputs (general category runs, and the
    White_Space, Dash and Default_Ignorable_Code_Point ranges), which the tests check the table against.
"""
import hashlib
import os
import re
import sys

UCD_VERSION = "16.0.0"
SOURCES = {
    "UnicodeData.txt": "ff58e5823bd095166564a006e47d111130813dcf8bf234ef79fa51a870edb48f",
    "PropList.txt": "53d614508e2a0b2305a8aa21cd60d993de9326cdf65993660dfcce4503548583",
    "DerivedCoreProperties.txt": "39d35161f2954497f69e08bdb9e701493f476a3d30222de20028feda36c1dabd",
}
PROPS = {"PropList.txt": ("White_Space", "Dash"), "DerivedCoreProperties.txt": ("Default_Ignorable_Code_Point",)}
# Letters by category that are written as punctuation: the click letters (U+01C0 to U+01C3), the saltillo, the
# Thai paiyannoi and the Lao ellipsis. The gate and the tests each keep their own copy of this list.
PUNCTUATION_LETTERS = (0x1C0, 0x1C1, 0x1C2, 0x1C3, 0xA78B, 0xA78C, 0xE2F, 0xEAF)
INVISIBLE = ("Mn", "Mc", "Me", "Cc", "Cf", "Cn", "Co", "Cs")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def categories(text):
    """The general category of every code point. A malformed row, a range end without its start (or a start
    without its end), and rows out of order all stop the run."""
    cats = ["Cn"] * 0x110000
    first, last = None, -1
    for line in text.splitlines():
        f = line.split(";")
        if len(f) != 15 or not re.fullmatch(r"[0-9A-F]{4,6}", f[0]) or not re.fullmatch(r"[A-Z][a-z]", f[2]):
            raise SystemExit("gen-unicode-classes: malformed UnicodeData row: %r" % line[:60])
        cp, name, cat = int(f[0], 16), f[1], f[2]
        if cp <= last or cp > 0x10FFFF:
            raise SystemExit("gen-unicode-classes: UnicodeData rows out of order at %04X" % cp)
        last = cp
        if name.endswith(", Last>"):
            if first is None or first[1] != name[:-len(", Last>")] or first[2] != cat:
                raise SystemExit("gen-unicode-classes: range end %04X without its start" % cp)
            cats[first[0]:cp + 1] = [cat] * (cp + 1 - first[0])
            first = None
            continue
        if first is not None:
            raise SystemExit("gen-unicode-classes: range start %04X without its end" % first[0])
        if name.endswith(", First>"):
            first = (cp, name[:-len(", First>")], cat)
            continue
        cats[cp] = cat
    if first is not None:
        raise SystemExit("gen-unicode-classes: range start %04X without its end" % first[0])
    return cats


def ranges(text, props):
    out = {p: set() for p in props}
    for line in text.splitlines():
        m = re.match(r"^([0-9A-F]{4,6})(?:\.\.([0-9A-F]{4,6}))?\s*;\s*(\w+)", line)
        if m and m.group(3) in out:
            out[m.group(3)].update(range(int(m.group(1), 16), int(m.group(2) or m.group(1), 16) + 1))
    return out


def klass(cp, cat, di):
    """K keep (a letter or digit), M modifier letter (drops out and may sit before a literal end, but counts as a
    letter for the entry length), I invisible, V visible (drops out; never skipped before a literal end)."""
    if cp in di:
        return "I"
    if cp in PUNCTUATION_LETTERS:
        return "V"
    if cat == "Lm":
        return "M"
    if cat in INVISIBLE:
        return "I"
    return "K" if cat[0] in "LN" else "V"


def runs(values):
    out, prev = [], None
    for cp, v in enumerate(values):
        if v != prev:
            out.append((cp, v))
            prev = v
    return out


def replace_block(text, block):
    """The gate's text with its one CLASS_TABLE block replaced. Anything but exactly one BEGIN line followed by
    exactly one END line stops the run."""
    if text.count("# BEGIN CLASS_TABLE") != 1 or text.count("# END CLASS_TABLE") != 1 or \
            text.index("# BEGIN CLASS_TABLE") > text.index("# END CLASS_TABLE"):
        raise SystemExit("gen-unicode-classes: scripts/privacy-gate.py needs exactly one CLASS_TABLE block")
    return re.sub(r"# BEGIN CLASS_TABLE.*?# END CLASS_TABLE", lambda m: block, text, count=1, flags=re.S)


def read_sources(src):
    data = {}
    for name, digest in SOURCES.items():
        with open(os.path.join(src, name), "rb") as f:
            raw = f.read()
        if hashlib.sha256(raw).hexdigest() != digest:
            raise SystemExit("gen-unicode-classes: %s does not match its pinned SHA-256" % name)
        data[name] = raw.decode("utf-8")
    return data


def build(data):
    """(the CLASS_TABLE block, the extract's text, class runs, category runs) from the checked source files."""
    cats = categories(data["UnicodeData.txt"])
    props = {}
    for name, ps in PROPS.items():
        props.update(ranges(data[name], ps))
    di = props["Default_Ignorable_Code_Point"]
    table = runs([klass(cp, cats[cp], di) for cp in range(0x110000)])
    tokens = ["%X%s" % (cp, v) for cp, v in table]
    lines, cur = [], ""
    for t in tokens:
        if len(cur) + len(t) + 1 > 110:
            lines.append(cur)
            cur = ""
        cur += (" " if cur else "") + t
    lines.append(cur)
    block = "\n".join(["# BEGIN CLASS_TABLE (generated by scripts/gen-unicode-classes.py from the Unicode Character "
                       "Database " + UCD_VERSION + "; do not edit)",
                       'CLASS_TABLE_VERSION = "%s"' % UCD_VERSION,
                       "CLASS_TABLE = (", *['    "%s "' % l for l in lines], ")", "# END CLASS_TABLE"])
    out = ["# Extract of the Unicode Character Database %s, for the privacy-gate tests only." % UCD_VERSION,
           "# Written by scripts/gen-unicode-classes.py. Rows: RANGE ; gc ; CATEGORY (general category runs, from",
           "# UnicodeData.txt) and RANGE ; prop ; PROPERTY (White_Space and Dash from PropList.txt,",
           "# Default_Ignorable_Code_Point from DerivedCoreProperties.txt). Source files, SHA-256:"]
    out += ["#   %s %s" % (n, d) for n, d in SOURCES.items()]
    cat_runs = runs(cats)
    for i, (cp, cat) in enumerate(cat_runs):
        end = (cat_runs[i + 1][0] if i + 1 < len(cat_runs) else 0x110000) - 1
        out.append("%04X..%04X ; gc ; %s" % (cp, end, cat))
    for p in ("White_Space", "Dash", "Default_Ignorable_Code_Point"):
        r = runs([cp in props[p] for cp in range(0x110000)])
        for i, (cp, v) in enumerate(r):
            if v:
                end = (r[i + 1][0] if i + 1 < len(r) else 0x110000) - 1
                out.append("%04X..%04X ; prop ; %s" % (cp, end, p))
    return block, "\n".join(out) + "\n", len(table), len(cat_runs)


def write(path, text):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    if os.path.exists(path):
        os.chmod(tmp, os.stat(path).st_mode & 0o7777)  # the gate stays executable
    os.replace(tmp, path)


def main(argv=None, root=ROOT):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        raise SystemExit("usage: gen-unicode-classes.py UCD_DIR")
    block, extract, n_class, n_cat = build(read_sources(argv[0]))
    gate = os.path.join(root, "scripts", "privacy-gate.py")
    with open(gate, encoding="utf-8") as f:
        new = replace_block(f.read(), block)
    # Everything is built and checked before either file is written.
    write(os.path.join(root, "tests", "data", "ucd-%s-classes.txt" % UCD_VERSION), extract)
    write(gate, new)
    print("gen-unicode-classes: %d class runs, %d category runs" % (n_class, n_cat))


if __name__ == "__main__":
    main()
