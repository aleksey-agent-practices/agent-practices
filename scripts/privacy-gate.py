#!/usr/bin/env python3
"""privacy-gate: refuse to publish private data. Python standard library only.

    python3 scripts/privacy-gate.py                 scan every file git tracks (and staged files)
    python3 scripts/privacy-gate.py PATH...         scan these files or folders
    python3 scripts/privacy-gate.py --staged        scan the staged version of staged files (pre-commit)
    python3 scripts/privacy-gate.py --commits A..B  also scan the messages and every added line of the commits
                                                    in A..B (data added and removed again stays in history)

It fails (exit 1) on:
  secret       tokens, API keys, private key blocks, password assignments
  email        any email address
  ip           any IPv4 address
  host         any hostname other than example.com, github.com and their subdomains
  home-path    absolute home paths (/home/<user>, /Users/<user>, C:\\Users\\<user>)
  id           agent-tool object ids: a short type prefix (thread, project, host, section, environment,
               message), an underscore, and a random lower-case id with at least one digit
  denylist     every line of the deny list, case-insensitive, at word boundaries, in any spacing (and always
               at least what the plain case-insensitive match flags)
--web-merge-head SHA leaves one field out of the scan: the author email (%ae) of that one commit, and only when
it has exactly two parents and its committer name and email are exactly GitHub's web-flow identity. A web merge
copies the merging person's account email there. The workflow passes the SHA only after scripts/web-merge-head.sh
has confirmed through GitHub's API that the commit is verified and signed by GitHub (a string alone can be set by
anyone). The author name, the committer, the message with its trailers and every added line are still scanned,
and every other commit is scanned in full.
In commit messages, no-reply addresses (a noreply local part, or the users.noreply.github.com domain) are allowed: trailers such
as Co-Authored-By use them, and they exist to be public. The deny list still applies to them.

The deny list is read from the PRIVACY_DENYLIST environment variable (one entry per line) and from an
untracked .privacy-denylist file at the repository root (or --denylist FILE). Lines starting with '#' are
comments. An entry is literal text; an alphanumeric end of an entry must sit at a word boundary, so "abc"
does not match "abcd", while "id_" matches "id_123". A '*' at either end drops that boundary: "abc*" matches
"AbcClient" and "abc2", "*abc" matches "myabc". An entry is a name, so any spelling of it counts: the entry
and each line are both folded (NFKD, full casefold, one code point at a time) and reduced to their letters and
digits (everything else, such as spaces, dashes, punctuation, invisible characters and accents, is dropped), and
the entry is found in the line.
"Foo Bar", "FooBar", "foo-bar" and "foobar" each match "FooBar", "Foo Bar", "FOO-BAR", "foo_bar" and "f.oo bar";
"Straße" matches "STRASSE", and composed and decomposed accents are equal (separators at the ends of an entry
stay literal; so "foobar" also matches "foo/bar"). An entry whose folded form without separators is shorter than 3 characters or has no letter or
digit ("-", "ab", "1.0") is a setup error (exit 2), because it would match nearly every line.
With no deny list at all the gate fails (exit 2),
so a local run that skips the private words never looks like a full pass. --allow-missing-denylist runs
the built-in rules alone and prints a visible notice instead (for CI before the deny-list secret exists;
on GitHub Actions the notice is also an annotation). --no-denylist skips it silently (tests, and fork
pull requests in CI, where the deny list must never run).
On GitHub Actions, with no deny list loaded, both flags are refused (exit 2) unless the event is
pull_request or pull_request_target, and option abbreviations are off, so a push to main always checks it.

Deny-list hits never print the matched entry or the line, only file:line and the rule, so CI logs do not
publish the private words the list exists to hide. Other rules print the matched text with its middle masked.
Nothing is skipped silently. A symlink is never followed (its target text, which is what git stores, is
scanned). Binary data is decoded as UTF-8 and UTF-16 and scanned, with deny-list matches needing no word
boundary. Compressed content and archives (zip, gzip, bzip2, xz, 7z, zstd, rar, any PDF, PNGs with
compressed text) cannot be scanned and fail. So does a file that cannot be read or is over 20 MB.
--commits also scans each commit's author and committer name and email, and the full content of binary files.
--hide-denylist-locations prints only the number of deny-list hits, not where they are, for runs whose log
an untrusted author can read (a pull request from a fork): file:line would let them probe for the words.
Exit codes: 0 clean, 1 findings, 2 bad usage or no deny list.
"""
import argparse
import functools
import os
import re
import stat
import subprocess
import sys
import unicodedata

ALLOWED_HOSTS = ("example.com", "example.org", "example.net", "github.com")

SECRETS = [
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("api-key", re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{20,}")),
    ("google-key", re.compile(r"\bAIza[A-Za-z0-9_-]{35}\b")),
    ("private-key", re.compile(r"-{5}BEGIN (?:[A-Z]+ )*PRIVATE KEY-{5}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|passw(?:or)?d|client[_-]?secret)\b[\"']?\s*[:=]\s*[\"'][^\"'\s<>{}$]{12,}[\"']")),
]
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
IPV4 = re.compile(r"(?<![\w.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\w.])")
# Hostnames: labels ending in a common public or internal top-level domain. TLDs that are also common file
# extensions or code words (.md, .sh, .py, .rs, .so, .js, .at, .in, .it, .me, .no, .be) are left out on
# purpose, or every file name and method call would count as a host. IPv6 is not matched (a known gap).
TLDS = ("com|net|org|io|app|dev|ai|co|uk|de|fr|ua|ru|us|eu|info|biz|xyz|cloud|tech|site|online|tv|cc|"
        "pro|gov|edu|ca|au|nl|pl|ch|se|fi|cz|jp|cn|br|ly|gg|"
        "local|internal|lan|corp|intranet|localdomain|home\\.arpa")
HOST = re.compile(r"(?<![\w@.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:%s))(?![\w(-])" % TLDS,
                  re.IGNORECASE)
ID = re.compile(r"(?<![A-Za-z0-9])(?:thr|proj|host|sec|env|msg)_(?=[a-z]*[0-9])[a-z0-9]{8,16}(?![A-Za-z0-9_])")
HOME = re.compile(r"(?:/home/|/Users/|[A-Za-z]:\\\\?Users\\\\?)(?!<)[A-Za-z0-9._-]+")
MAX_FILE = 20_000_000
# In commit messages only: no-reply addresses (Co-Authored-By trailers) exist to be public.
WEB_COMMITTER = ("GitHub", "noreply" + "@" + "github.com")  # GitHub's web-flow identity on web merges
NOREPLY = re.compile(r"^(?:noreply@[A-Za-z0-9.-]+|[A-Za-z0-9._%+-]+@users\.noreply\.github\.com)$", re.IGNORECASE)


def mask(text):
    text = text.strip()
    if len(text) <= 6:
        return text[0] + "***"
    return text[:3] + "***" + text[-2:]


def load_denylist(args, root):
    entries, sources = [], []
    env = os.environ.get("PRIVACY_DENYLIST", "")
    if env.strip():
        entries += env.splitlines()
        sources.append("PRIVACY_DENYLIST")
    path = args.denylist or os.path.join(root, ".privacy-denylist")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            entries += f.read().splitlines()
        sources.append(os.path.basename(path))
    elif args.denylist:
        sys.exit(f"privacy-gate: deny list file not found: {args.denylist}")
    clean = sorted({e.strip() for e in entries if e.strip() and not e.strip().startswith("#")}, key=len, reverse=True)
    return clean, sources


MIN_ENTRY = 3  # characters in an entry's skeleton plus its literal end separators, at least one a letter or digit
ASCII_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def fold_char(c):
    """One code point, folded: NFKD, full casefold, NFKD. Decomposed on both sides, so a composed and a decomposed
    accent compare equal and a combining mark after a name stays its own character."""
    return unicodedata.normalize("NFKD", unicodedata.normalize("NFKD", c).casefold())


def fold(text):
    """(folded text, origin): the text folded one code point at a time, and for each folded character the index
    of the original character it came from."""
    chars, origin = [], []
    for i, c in enumerate(text):
        for f in fold_char(c):
            chars.append(f)
            origin.append(i)
    # Canonical ordering (Unicode 3.11): a run of combining marks is sorted by combining class, as whole-string
    # NFD would do, so "e" + dot below + circumflex and "e" + circumflex + dot below fold to the same text.
    i, n = 0, len(chars)
    while i < n:
        if unicodedata.combining(chars[i]):
            j = i
            while j < n and unicodedata.combining(chars[j]):
                j += 1
            run = sorted(zip(chars[i:j], origin[i:j]), key=lambda p: unicodedata.combining(p[0]))
            chars[i:j], origin[i:j] = [p[0] for p in run], [p[1] for p in run]
            i = j
        else:
            i += 1
    return "".join(chars), origin


# The one character-class table of the gate. Both rules below (the skeleton's is_sep and the literal end's
# invisible) are read from char_class, so they cannot drift apart. Its data: Python's unicodedata categories and
# DEFAULT_IGNORABLE, Default_Ignorable_Code_Point from the Unicode Character Database 15.0.0 (the version of
# Python 3.12's unicodedata; unchanged in 16.0.0; tests/data/ucd-15.0.0-separators.txt is the tests' own copy, and
# a test checks that the two agree and which unicodedata versions were compared).
UNICODE_VERSION = "15.0.0"
DEFAULT_IGNORABLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180D),
    (0x180E, 0x180E), (0x180F, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2065, 0x2065),
    (0x2066, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0000), (0xE0001, 0xE0001), (0xE0002, 0xE001F),
    (0xE0020, 0xE007F), (0xE0080, 0xE00FF), (0xE0100, 0xE01EF), (0xE01F0, 0xE0FFF))
# Letters by category that are written as punctuation: the click letters (U+01C0 to U+01C3), the saltillo, the
# Thai paiyannoi and the Lao ellipsis (abbreviation marks).
PUNCTUATION_LETTERS = frozenset("\u01c0\u01c1\u01c2\u01c3\ua78b\ua78c\u0e2f\u0eaf")
# Categories of characters that show nothing of their own, or are letters only in name: marks (Mn, Mc, Me),
# modifier letters (Lm), controls (Cc), format characters (Cf), unassigned (Cn), private use (Co), surrogates (Cs).
INVISIBLE_CATEGORIES = frozenset(("Mn", "Mc", "Me", "Lm", "Cc", "Cf", "Cn", "Co", "Cs"))


def default_ignorable(c):
    cp = ord(c)
    return cp >= 0xAD and any(a <= cp <= b for a, b in DEFAULT_IGNORABLE)


@functools.lru_cache(maxsize=None)
def char_class(c):
    """'keep' (a letter or digit that is part of a name), 'invisible' (drops out, and may also sit between an entry
    and its literal end separator) or 'visible' (drops out: punctuation, symbols, spaces, letters used as
    punctuation). Default_Ignorable comes first, so the Hangul fillers (letters by category) are invisible."""
    if default_ignorable(c):
        return "invisible"
    if c in PUNCTUATION_LETTERS:
        return "visible"
    cat = unicodedata.category(c)
    if cat in INVISIBLE_CATEGORIES:
        return "invisible"
    return "keep" if cat.startswith(("L", "N")) else "visible"


def is_sep(c):
    """Used on both sides, after the fold: everything but a letter or digit drops out of the skeleton. An
    allow-list of what is kept, so no class of dash, space, invisible, filler, control, punctuation ("/",
    "\u00b7") or mark can split a name. The cost is a few more hits on text such as "foo/bar" for the entry
    "foobar", which fail closed. Modifier letters (Lm) drop out too, real ones such as the Japanese prolonged sound
    mark included: an entry containing one also matches the text without it (fail closed), and an entry left
    with fewer than MIN_ENTRY characters is refused at setup (check_entries)."""
    return char_class(c) != "keep"


def invisible(c):
    """A character that may sit between an entry and its literal end separator without hiding the match: every
    separator except visible punctuation, symbols and spaces, so "zz-" never reads as "zz_"."""
    return char_class(c) == "invisible"


def skeleton(folded):
    """(the folded text without separators, the index in the folded text of each kept character)."""
    keep = [i for i, c in enumerate(folded) if not is_sep(c)]
    return "".join(folded[i] for i in keep), keep


class Entry:
    """One deny-list entry, reduced to its skeleton. Separators at either end stay literal ("id_" still needs
    its "_"); '*' at an end drops that end's word boundary. The boundary applies where main's did: at an end
    whose original character is a letter or digit."""

    def __init__(self, raw):
        self.open_left, self.open_right = raw.startswith("*"), raw.endswith("*")
        plain = raw.strip("*")
        self.edge_left = bool(plain) and plain[0].isalnum()
        self.edge_right = bool(plain) and plain[-1].isalnum()
        core = fold(plain)[0]
        n = len(core)
        lead = next((i for i, c in enumerate(core) if not is_sep(c)), n)
        tail = next((n - i for i, c in enumerate(reversed(core)) if not is_sep(c)), lead)
        self.lead, self.tail = core[:lead], core[tail:]
        self.skel = skeleton(core[lead:tail])[0]

    def too_short(self):
        # the literal end separators count ("zz_" is a 3-character prefix entry); inner ones do not ("1.0" is 2)
        return len(self.lead + self.skel + self.tail) < MIN_ENTRY or not any(c.isalnum() for c in self.skel)


def literal_regex(entries, loose=False):
    """The matcher main had before spellings were added, unchanged: each entry literally, case-insensitive (the
    regex engine's own case table), at ASCII word boundaries. DenyMatcher always runs it first, so the gate never
    flags less than this. loose=True drops the word boundaries: in binary data a word can sit next to any byte."""
    parts = []
    for entry in entries:
        open_left, open_right = entry.startswith("*"), entry.endswith("*")
        entry = entry.strip("*")
        if not entry:
            continue
        left = r"(?<![A-Za-z0-9])" if entry[0].isalnum() and not open_left and not loose else ""
        right = r"(?![A-Za-z0-9])" if entry[-1].isalnum() and not open_right and not loose else ""
        parts.append(left + re.escape(entry) + right)
    return re.compile("|".join(parts), re.IGNORECASE) if parts else None


class DenyMatcher:
    """Finds a deny-list entry in any spelling. Two matchers, and a hit in either one is a finding:
    1. literal_regex, main's matcher unchanged. So "never less than main" holds by construction, whatever corner
       of Unicode case folding the skeleton below handles differently (dotless i, dotted I, Kelvin sign, ...).
    2. The skeleton, which only ADDS detections: the line is folded one code point at a time (keeping where each
       folded character came from, combining marks in canonical order) and reduced to its skeleton the same way
       as each entry; the entry's skeleton is found by plain substring search (linear, no per-character regex).
       Word boundaries use main's rule: the ORIGINAL character next to the match must not be an ASCII letter or
       digit. loose=True drops the boundaries (binary data)."""

    def __init__(self, entries, loose=False):
        self.literal = literal_regex(entries, loose)
        self.entries = [e for e in (Entry(x) for x in entries) if e.skel]
        self.loose = loose

    def search(self, text):
        if self.literal is not None and self.literal.search(text):
            return True
        folded, origin = fold(text)
        skel, index = skeleton(folded)
        return any(self._found(e, text, folded, origin, skel, index) for e in self.entries)

    def _found(self, e, text, folded, origin, skel, index):
        at = skel.find(e.skel)
        while at != -1:
            start, end = index[at], index[at + len(e.skel) - 1] + 1
            if self._fits(e, text, folded, origin, start, end):
                return True
            at = skel.find(e.skel, at + 1)  # a candidate that fails its boundary never hides a later one
        return False

    def _fits(self, e, text, folded, origin, start, end):
        # The literal end separators ("_" in "zz_") must follow the skeleton, with only invisible characters
        # (U+034F, U+200B, ...) allowed in between.
        left = start
        for c in reversed(e.lead):
            while left > 0 and invisible(folded[left - 1]) and folded[left - 1] != c:
                left -= 1
            if left == 0 or folded[left - 1] != c:
                return False
            left -= 1
        right = end
        for c in e.tail:
            while right < len(folded) and invisible(folded[right]) and folded[right] != c:
                right += 1
            if right >= len(folded) or folded[right] != c:
                return False
            right += 1
        if self.loose:
            return True
        if not e.open_left and e.edge_left and not self._clear_before(text, origin, left):
            return False
        if not e.open_right and e.edge_right and not self._clear_after(text, folded, origin, right):
            return False
        return True

    @staticmethod
    def _clear_before(text, origin, left):
        """The original character before the match is not an ASCII letter or digit. A match that starts inside
        one character's expansion has that character itself as its neighbour."""
        if left == 0:
            return True
        o = origin[left]
        neighbour = text[o] if origin[left - 1] == o else (text[o - 1] if o > 0 else "")
        return neighbour not in ASCII_ALNUM

    @staticmethod
    def _clear_after(text, folded, origin, right):
        if right >= len(folded):
            return True
        last = origin[right - 1]
        neighbour = text[last] if origin[right] == last else (text[last + 1] if last + 1 < len(text) else "")
        return neighbour not in ASCII_ALNUM


def check_entries(entries):
    """A deny-list entry whose skeleton (folded, inner separators and '*' dropped) is shorter than MIN_ENTRY or has no
    letter or digit is a setup error (exit 2), never a scan. The entry itself is never printed."""
    short = [e for e in entries if Entry(e).too_short()]
    if short:
        print(f"privacy-gate: {len(short)} deny-list entr{'y is' if len(short) == 1 else 'ies are'} too short "
              f"(fewer than {MIN_ENTRY} letters, digits or other non-separator characters, or no letter or digit); "
              "fix the deny list value (one name per line)", file=sys.stderr)
        sys.exit(2)


def denylist_regex(entries, loose=False):
    """The deny-list matcher (kept under its old name for callers): an object with .search(text)."""
    return DenyMatcher(entries, loose) if entries else None


def allowed_host(host):
    host = host.lower().rstrip(".")
    return any(host == a or host.endswith("." + a) for a in ALLOWED_HOSTS)


def scan_text(name, text, deny, commit=False):
    """Yield (name, line number, rule, shown) for every finding in text."""
    if deny is not None and deny.search(name):
        yield name, 0, "denylist (in the path)", None
    for number, line in enumerate(text.splitlines(), 1):
        if deny is not None and deny.search(line):
            yield name, number, "denylist", None
        for rule, pattern in SECRETS:
            for m in pattern.finditer(line):
                yield name, number, f"secret:{rule}", mask(m.group(0))
        for m in EMAIL.finditer(line):
            if commit and NOREPLY.match(m.group(0)):
                continue
            yield name, number, "email", mask(m.group(0))
        for m in IPV4.finditer(line):
            if all(int(g) <= 255 for g in m.groups()):
                yield name, number, "ip", mask(m.group(0))
        for m in HOST.finditer(line):
            if not allowed_host(m.group(1)):
                yield name, number, "host", mask(m.group(1))
        for m in ID.finditer(line):
            yield name, number, "id", mask(m.group(0))
        for m in HOME.finditer(line):
            yield name, number, "home-path", mask(m.group(0))


def git(root, *argv):
    return subprocess.run(["git", "-C", root, *argv], capture_output=True, text=True, check=True).stdout


def repo_root():
    try:
        return git(os.getcwd(), "rev-parse", "--show-toplevel").strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return os.getcwd()


CONTAINER_MAGIC = [(b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"), (b"\x1f\x8b", "gzip"), (b"BZh", "bzip2"),
                   (b"\xfd7zXZ\x00", "xz"), (b"7z\xbc\xaf\x27\x1c", "7z"), (b"\x28\xb5\x2f\xfd", "zstd"),
                   (b"Rar!\x1a\x07", "rar")]


def container(data):
    """The kind of compressed content or archive in data, or None. Text scanning cannot see inside these, so
    the gate fails on them instead of passing them unread."""
    for magic, kind in CONTAINER_MAGIC:
        if data.startswith(magic):
            return kind
    if b"\0" in data and b"PK\x03\x04" in data:
        return "embedded zip"
    if data.lstrip(b"\xef\xbb\xbf \t\r\n").startswith(b"%PDF-"):
        return "PDF (its streams may be compressed)"
    if data.startswith(b"\x89PNG") and (b"zTXt" in data or b"iTXt" in data):
        return "PNG with compressed text"
    return None


def examine(data):
    """(text, binary, problem). Text is decoded as UTF-8. Binary data (any NUL byte) is never skipped: it is
    decoded as UTF-8 (NULs as line breaks) and as UTF-16 in both byte orders, and all three are scanned, so
    non-ASCII and short matches are found; deny-list matches in binary data need no word boundary.
    Compressed content and archives are a problem (see container)."""
    kind = container(data)
    if kind:
        return None, True, f"{kind}: compressed content cannot be scanned"
    if b"\0" not in data:
        return data.decode("utf-8", errors="replace"), False, None
    parts = [data.replace(b"\0", b"\n").decode("utf-8", errors="replace")]
    for codec in ("utf-16-le", "utf-16-be"):
        for offset in (0, 1):
            chunk = data[offset:]
            parts.append(chunk[:len(chunk) // 2 * 2].decode(codec, errors="replace").replace("\0", "\n"))
    return "\n".join(parts), True, None


def read(path):
    """(text, binary, problem). A symlink is never followed: its target text is what git stores and what is
    scanned. A path that is gone is skipped; special files (FIFOs, devices) are ignored and never opened; a
    file that cannot be reached or read, or is too large, is a problem (the gate fails closed)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None, False, None
    except OSError as e:
        return None, False, f"unreadable ({e.strerror or e})"
    try:
        if stat.S_ISLNK(st.st_mode):
            return os.readlink(path), False, None
        if not stat.S_ISREG(st.st_mode):
            return None, False, None
        if st.st_size > MAX_FILE:
            return None, False, f"larger than {MAX_FILE} bytes, not scanned"
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return None, False, None
            data = f.read(MAX_FILE + 1)
    except OSError as e:
        return None, False, f"unreadable ({e.strerror or e})"
    if len(data) > MAX_FILE:
        return None, False, f"larger than {MAX_FILE} bytes, not scanned"
    return examine(data)


def blob(root, spec):
    """(data, problem) for a git object such as ":path" or "sha:path", capped at MAX_FILE. A failed git call
    raises: an empty read must never look like clean content."""
    size = int(subprocess.run(["git", "-C", root, "cat-file", "-s", spec], capture_output=True, text=True,
                              check=True).stdout.strip())
    if size > MAX_FILE:
        return None, f"larger than {MAX_FILE} bytes, not scanned"
    return subprocess.run(["git", "-C", root, "cat-file", "blob", spec], capture_output=True, check=True).stdout, None


def files_under(paths):
    for p in paths:
        if os.path.isdir(p):
            for base, dirs, names in os.walk(p):
                dirs[:] = [d for d in dirs if d != ".git"]
                for n in sorted(names):
                    yield os.path.join(base, n)
        else:
            yield p


def main(argv):
    ap = argparse.ArgumentParser(prog="privacy-gate", description="Fail on private data before it is published.",
                                 allow_abbrev=False)  # "--allow" or "--no-d" must not reach an optional deny list
    ap.add_argument("paths", nargs="*", help="files or folders (default: every file git tracks)")
    ap.add_argument("--staged", action="store_true", help="scan staged content (for a pre-commit hook)")
    ap.add_argument("--commits", metavar="RANGE", help="also scan the commit messages in this git range")
    ap.add_argument("--denylist", metavar="FILE", help="deny list file (default: <repo>/.privacy-denylist)")
    ap.add_argument("--web-merge-head", metavar="SHA",
                    help="a GitHub-verified web merge (see scripts/web-merge-head.sh): only its author email is not "
                         "scanned, and only with 2 parents and GitHub's web-flow committer")
    ap.add_argument("--allow-missing-denylist", action="store_true",
                    help="with no deny list, run the built-in rules and print a notice instead of failing")
    ap.add_argument("--no-denylist", action="store_true",
                    help="run without a deny list (tests, and fork pull requests in CI)")
    ap.add_argument("--hide-denylist-locations", action="store_true",
                    help="print only the count of deny-list hits, not their file:line (logs untrusted authors read)")
    args = ap.parse_args(argv)
    root = repo_root()
    entries, sources = load_denylist(args, root)
    optional = [f for f, on in (("--allow-missing-denylist", args.allow_missing_denylist),
                                ("--no-denylist", args.no_denylist)) if on]
    if optional and not entries and os.environ.get("GITHUB_ACTIONS") == "true" and \
            os.environ.get("GITHUB_EVENT_NAME") not in ("pull_request", "pull_request_target"):
        print(f"privacy-gate: FAIL {optional[0]} is allowed on GitHub Actions only on pull requests "
              f"(event: {os.environ.get('GITHUB_EVENT_NAME') or 'unknown'}). A push, schedule or manual run "
              "must check the deny list, so it refuses to make it optional.", file=sys.stderr)
        return 2
    skipped_note = ""
    if not entries and args.allow_missing_denylist:
        skipped_note = ("deny list SKIPPED: no PRIVACY_DENYLIST and no .privacy-denylist; only the built-in rules "
                        "(secrets, emails, IPs, hosts, home paths, ids) ran, private words were not checked")
        if os.environ.get("GITHUB_ACTIONS") == "true":
            print(f"::warning title=privacy-gate::{skipped_note}")
        print(f"privacy-gate: NOTICE {skipped_note}", file=sys.stderr)
    elif not entries and not args.no_denylist:
        print("privacy-gate: FAIL no deny list. Set the PRIVACY_DENYLIST secret (CI) or create an untracked\n"
              "  .privacy-denylist file (local), one private word per line. Without one the gate would check\n"
              "  nothing that matters, so it refuses to pass.", file=sys.stderr)
        return 2
    check_entries(entries)
    deny, deny_loose = denylist_regex(entries), denylist_regex(entries, loose=True)
    findings, scanned, binaries = [], 0, 0

    def scan_data(name, text, binary, problem):
        nonlocal scanned, binaries
        if problem:
            findings.append((name, 0, f"unscanned: {problem}", None))
            if deny is not None and deny.search(name):
                findings.append((name, 0, "denylist (in the path)", None))
            return
        if text is None:
            return
        scanned += 1
        binaries += binary
        findings.extend(scan_text(name, text, deny_loose if binary else deny))

    if args.staged:
        names = [n for n in git(root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").split("\0") if n]
        for n in names:
            data, problem = blob(root, f":{n}")
            scan_data(n, *(examine(data) if data is not None else (None, False, problem)))
    else:
        if args.paths:
            targets = list(files_under(args.paths))
        else:
            tracked = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")
            targets = [os.path.join(root, n) for n in tracked if n]
        for path in targets:
            rel = os.path.relpath(path, root)
            if rel == ".privacy-denylist":
                continue
            scan_data(rel, *read(path))
    if args.commits:
        # Every commit: its message, its author and committer (name and email), every added line of a text
        # file, and the whole new content of every binary file it adds or changes.
        log = git(root, "log", "--format=%H%x00%P%x00%an%x00%ae%x00%cn%x00%ce%x00%B%x00", args.commits).split("\0")
        for rec in zip(*(log[i::7] for i in range(7))):
            sha, parents, an, ae, cn, ce, body = rec
            sha = sha.strip()
            scanned += 1
            web_merge = (bool(args.web_merge_head) and sha == args.web_merge_head.strip()
                         and len(parents.split()) == 2 and (cn, ce) == WEB_COMMITTER)
            author = f"{an} <{'web-merge author email, not scanned' if web_merge else ae}>"
            committer = f"{cn} <{ce}>"
            findings += scan_text(f"commit {sha[:12]}", f"author: {author}\ncommitter: {committer}\n{body}",
                                  deny, commit=True)
            # Combined diffs omit changes inherited from the topic. Scan what landed on the base branch.
            show = ["git", "-C", root, "show", "--diff-merges=first-parent", "--format=", "--no-renames"]
            numstat = subprocess.run([*show, "--numstat", "-z",
                                      "--diff-filter=d", sha], capture_output=True, check=True).stdout
            binary_paths = []
            for rec in numstat.split(b"\0"):
                fields = rec.lstrip(b"\n").split(b"\t", 2)
                if len(fields) == 3 and fields[0] == b"-" and fields[1] == b"-":
                    binary_paths.append(fields[2].decode("utf-8", "replace"))
            for bpath in binary_paths:
                data, problem = blob(root, f"{sha}:{bpath}")
                scan_data(f"commit {sha[:12]} {bpath}", *(examine(data) if data is not None else (None, True, problem)))
            diff = subprocess.run([*show, "--unified=0", "--no-color",
                                   "--diff-filter=d", sha], capture_output=True, check=True).stdout
            # A file starts at "diff --git"; its "+++" header comes before the first "@@" hunk. Inside a hunk
            # every line starting with "+" is added content, even one that itself starts with "++ ".
            path, added, in_hunk = "?", [], False

            def flush():
                if added:
                    text, binary, problem = examine(b"\n".join(added))
                    scan_data(f"commit {sha[:12]} {path} (added lines)", text, binary, problem)
            for line in diff.split(b"\n"):
                if line.startswith(b"diff --git "):
                    flush()
                    path, added, in_hunk = line.rsplit(b" b/", 1)[-1].decode("utf-8", "replace"), [], False
                elif not in_hunk and line.startswith(b"+++ "):
                    target = line[4:].decode("utf-8", "replace")
                    path = target.removeprefix("b/") if target != "/dev/null" else path
                elif line.startswith(b"@@"):
                    in_hunk = True
                elif in_hunk and line.startswith(b"+"):
                    added.append(line[1:])
            flush()

    hidden = 0
    for name, number, rule, shown in findings:
        if args.hide_denylist_locations and rule.startswith("denylist"):
            hidden += 1
            continue
        where = f"{name}:{number}" if number else name
        print(f"privacy-gate: {where}: {rule}" + (f" ({shown})" if shown else ""))
    summary = (f"{scanned} item(s) scanned, {binaries} binary scanned, "
               f"deny list: {len(entries)} entr{'y' if len(entries) == 1 else 'ies'} from "
               f"{' + '.join(sources) or 'nowhere'}" + (" (SKIPPED)" if skipped_note else ""))
    if hidden:
        print(f"privacy-gate: {hidden} deny-list hit(s); locations hidden. Run the gate locally with the deny list.")
    if findings:
        print(f"privacy-gate: FAIL {len(findings)} finding(s); {summary}")
        return 1
    print(f"privacy-gate: OK; {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
