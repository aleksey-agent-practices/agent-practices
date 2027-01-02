#!/usr/bin/env python3
"""Regenerate the privacy gate's character-class table from the vendored Unicode Character Database.

  python3 -I scripts/gen-unicode-classes.py                     # from tests/data/ucd-16.0.0 (what CI runs)
  python3 -I scripts/gen-unicode-classes.py --import UPSTREAM   # first vendor the files downloaded from Unicode

tests/data/ucd-16.0.0 holds UnicodeData.txt, PropList.txt, DerivedCoreProperties.txt and DerivedAge.txt of the
version in UCD_VERSION, as Unicode publishes them minus their full-line comments (the headers name Unicode's web
site, which the privacy gate flags as a host, and no gate rule is widened for them). Each vendored file's SHA-256
must match VENDORED, or nothing is written. --import checks each downloaded file against UPSTREAM first, strips
the comment lines, and checks the result against VENDORED, so anyone can rebuild the copies from Unicode's files.

It rewrites one thing: the CLASS_TABLE block in scripts/privacy-gate.py (between the "# BEGIN CLASS_TABLE" and
"# END CLASS_TABLE" lines), the one table the gate reads at run time. The tests parse the vendored files with their
own parser and check the table against them, and check the files against the running Python's unicodedata.
"""
import hashlib
import os
import re
import sys

UCD_VERSION = "16.0.0"
UPSTREAM = {
    "UnicodeData.txt": "ff58e5823bd095166564a006e47d111130813dcf8bf234ef79fa51a870edb48f",
    "PropList.txt": "53d614508e2a0b2305a8aa21cd60d993de9326cdf65993660dfcce4503548583",
    "DerivedCoreProperties.txt": "39d35161f2954497f69e08bdb9e701493f476a3d30222de20028feda36c1dabd",
    "DerivedAge.txt": "60caa81b99a4dfb0bc5d38440d323073e3f356f46f9ca7869da848cd0715408b",
}
VENDORED = {
    "UnicodeData.txt": "ff58e5823bd095166564a006e47d111130813dcf8bf234ef79fa51a870edb48f",
    "PropList.txt": "6eaeeb32406c38062c835bc07bf8515e317b651e653c150771f9e3f4cc359aea",
    "DerivedCoreProperties.txt": "77da01cea41bc7d36c12384a0419cf1df94ccd917de2ce5e50422a3fa58c2594",
    "DerivedAge.txt": "518e5bf2771f6e6386fc36d90d9ab3a25b782445861be88fd8fa9fce35d41618",
}
PROPS = {"PropList.txt": ("White_Space", "Dash"), "DerivedCoreProperties.txt": ("Default_Ignorable_Code_Point",)}
GENERAL_CATEGORIES = frozenset("Lu Ll Lt Lm Lo Mn Mc Me Nd Nl No Pc Pd Ps Pe Pi Pf Po Sm Sc Sk So Zs Zl Zp "
                               "Cc Cf Cs Co Cn".split())
# Letters by category that are written as punctuation: the click letters (U+01C0 to U+01C3), the saltillo, the
# Thai paiyannoi and the Lao ellipsis. The gate and the tests each keep their own copy of this list.
PUNCTUATION_LETTERS = (0x1C0, 0x1C1, 0x1C2, 0x1C3, 0xA78B, 0xA78C, 0xE2F, 0xEAF)
INVISIBLE = ("Mn", "Mc", "Me", "Cc", "Cf", "Cn", "Co", "Cs")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VENDOR_DIR = os.path.join("tests", "data", "ucd-" + UCD_VERSION)


def categories(text):
    """The general category of every code point. A malformed row, an unknown category, a code point above
    U+10FFFF, rows out of order, and a range end without its matching start (same name and category) or a start
    without its end all stop the run."""
    cats = ["Cn"] * 0x110000
    first, last = None, -1
    for line in text.splitlines():
        f = line.split(";")
        if len(f) != 15 or not re.fullmatch(r"[0-9A-F]{4,6}", f[0]) or f[2] not in GENERAL_CATEGORIES:
            raise SystemExit("gen-unicode-classes: malformed UnicodeData row: %r" % line[:60])
        cp, name, cat = int(f[0], 16), f[1], f[2]
        if cp > 0x10FFFF:
            raise SystemExit("gen-unicode-classes: code point %X above U+10FFFF" % cp)
        if cp <= last:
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
    """{property: set of code points} for the named properties. Every line that is not blank or a comment must be
    a well-formed row (a property with or without values, such as "InCB; Linker"), and a range must not run
    backwards."""
    out = {p: set() for p in props}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        m = re.fullmatch(r"([0-9A-F]{4,6})(?:\.\.([0-9A-F]{4,6}))?\s*;\s*(\w+)(?:\s*;\s*\w+)*\s*(?:#.*)?", line)
        if not m:
            raise SystemExit("gen-unicode-classes: malformed property row: %r" % line[:60])
        a, b = int(m.group(1), 16), int(m.group(2) or m.group(1), 16)
        if b < a or b > 0x10FFFF:
            raise SystemExit("gen-unicode-classes: bad range in property row: %r" % line[:60])
        if m.group(3) in out:
            out[m.group(3)].update(range(a, b + 1))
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


def read_checked(path, digest):
    with open(path, "rb") as f:
        raw = f.read()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise SystemExit("gen-unicode-classes: %s does not match its pinned SHA-256" % os.path.basename(path))
    return raw


def strip_comments(raw):
    return b"".join(l for l in raw.splitlines(keepends=True) if not l.startswith(b"#"))


def read_sources(src):
    """Every vendored file, each checked against VENDORED before any is used."""
    return {name: read_checked(os.path.join(src, name), digest).decode("utf-8") for name, digest in VENDORED.items()}


def build(data):
    """(the CLASS_TABLE block, class runs) from the checked vendored files."""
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
    return block, len(table)


def write(path, data):
    """Through a temporary file that is removed on any failure; an existing file keeps its mode."""
    tmp = path + ".tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        if os.path.exists(path):
            os.chmod(tmp, os.stat(path).st_mode & 0o7777)  # the gate stays executable
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)


def vendor(upstream, dest):
    """Check every downloaded file and its stripped copy before writing any of them."""
    out = {}
    for name, digest in UPSTREAM.items():
        stripped = strip_comments(read_checked(os.path.join(upstream, name), digest))
        if hashlib.sha256(stripped).hexdigest() != VENDORED[name]:
            raise SystemExit("gen-unicode-classes: %s without its comment lines does not match VENDORED" % name)
        out[name] = stripped
    os.makedirs(dest, exist_ok=True)
    for name, data in out.items():
        write(os.path.join(dest, name), data)


def main(argv=None, root=ROOT):
    argv = sys.argv[1:] if argv is None else argv
    src = os.path.join(root, VENDOR_DIR)
    if argv[:1] == ["--import"] and len(argv) == 2:
        vendor(argv[1], src)
    elif argv:
        raise SystemExit("usage: gen-unicode-classes.py [--import UPSTREAM_DIR]")
    block, n_class = build(read_sources(src))
    gate = os.path.join(root, "scripts", "privacy-gate.py")
    with open(gate, encoding="utf-8") as f:
        new = replace_block(f.read(), block)
    write(gate, new.encode("utf-8"))
    print("gen-unicode-classes: %d class runs" % n_class)


if __name__ == "__main__":
    main()
