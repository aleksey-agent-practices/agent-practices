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
import bisect
import functools
import os
import re
import stat
import subprocess
import sys
import unicodedata

# Public hosts the repo may name. unicode.org: CI downloads the pinned Unicode data from it (ci.yml, tests job).
ALLOWED_HOSTS = ("example.com", "example.org", "example.net", "github.com", "unicode.org")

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


# Characters in an entry's skeleton, its modifier letters and its literal end separators; one a letter or digit. A
# modifier letter counts but is not matched (a katakana long-vowel mark drops out of the skeleton), so the
# shortest skeleton is 2 letters: an entry of 2 letters and a modifier letter matches the plain pair too. More
# hits, never fewer.
MIN_ENTRY = 3
ASCII_ALNUM = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def fold_char(c):
    """One code point, folded: NFKD, full casefold, NFKD. Decomposed on both sides, so a composed and a decomposed
    accent compare equal and a combining mark after a name stays its own character. This uses the running Python's
    unicodedata (only the class table is pinned). Unicode's stability policies keep the decomposition, the case
    folding and the combining class of every assigned character fixed across versions, so two Pythons differ here
    only on characters one of them does not know yet."""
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
# invisible) are read from char_class, so they cannot drift apart. The table is data, not the running Python's
# unicodedata: every code point's class is fixed by the Unicode Character Database version in CLASS_TABLE_VERSION,
# whatever Python runs the gate. scripts/gen-unicode-classes.py writes it from the pinned source files (SHA-256
# checked), and tests/data/ucd-<version>-classes.txt is the tests' own copy of its inputs. The classes:
#   K  a letter or digit: kept in the skeleton;
#   M  a modifier letter (Lm): drops out and may sit before a literal end, but counts as a letter for the length
#      of an entry (check_entries), so a name such as a katakana word with U+30FC is never refused as too short;
#   I  invisible (marks, controls, format, unassigned, private use, surrogates, every Default_Ignorable_Code_Point
#      including the Hangul fillers): drops out and may sit before a literal end;
#   V  visible (punctuation, symbols, spaces, letters used as punctuation): drops out, never skipped before a
#      literal end, so "zz-" never reads as "zz_".
# BEGIN CLASS_TABLE (generated by scripts/gen-unicode-classes.py from the Unicode Character Database 16.0.0; do not edit)
CLASS_TABLE_VERSION = "16.0.0"
CLASS_TABLE = (
    "0I 20V 30K 3AV 41K 5BV 61K 7BV 7FI A0V AAK ABV ADI AEV B2K B4V B5K B6V B9K BBV BCK BFV C0K D7V D8K F7V F8K "
    "1C0V 1C4K 2B0M 2C2V 2C6M 2D2V 2E0M 2E5V 2ECM 2EDV 2EEM 2EFV 300I 370K 374M 375V 376K 378I 37AM 37BK 37EV 37FK "
    "380I 384V 386K 387V 388K 38BI 38CK 38DI 38EK 3A2I 3A3K 3F6V 3F7K 482V 483I 48AK 530I 531K 557I 559M 55AV 560K "
    "589V 58BI 58DV 590I 5BEV 5BFI 5C0V 5C1I 5C3V 5C4I 5C6V 5C7I 5D0K 5EBI 5EFK 5F3V 5F5I 606V 610I 61BV 61CI 61DV "
    "620K 640M 641K 64BI 660K 66AV 66EK 670I 671K 6D4V 6D5K 6D6I 6DEV 6DFI 6E5M 6E7I 6E9V 6EAI 6EEK 6FDV 6FFK 700V "
    "70EI 710K 711I 712K 730I 74DK 7A6I 7B1K 7B2I 7C0K 7EBI 7F4M 7F6V 7FAM 7FBI 7FEV 800K 816I 81AM 81BI 824M 825I "
    "828M 829I 830V 83FI 840K 859I 85EV 85FI 860K 86BI 870K 888V 889K 88FI 8A0K 8C9M 8CAI 904K 93AI 93DK 93EI 950K "
    "951I 958K 962I 964V 966K 970V 971M 972K 981I 985K 98DI 98FK 991I 993K 9A9I 9AAK 9B1I 9B2K 9B3I 9B6K 9BAI 9BDK "
    "9BEI 9CEK 9CFI 9DCK 9DEI 9DFK 9E2I 9E6K 9F2V 9F4K 9FAV 9FCK 9FDV 9FEI A05K A0BI A0FK A11I A13K A29I A2AK A31I "
    "A32K A34I A35K A37I A38K A3AI A59K A5DI A5EK A5FI A66K A70I A72K A75I A76V A77I A85K A8EI A8FK A92I A93K AA9I "
    "AAAK AB1I AB2K AB4I AB5K ABAI ABDK ABEI AD0K AD1I AE0K AE2I AE6K AF0V AF2I AF9K AFAI B05K B0DI B0FK B11I B13K "
    "B29I B2AK B31I B32K B34I B35K B3AI B3DK B3EI B5CK B5EI B5FK B62I B66K B70V B71K B78I B83K B84I B85K B8BI B8EK "
    "B91I B92K B96I B99K B9BI B9CK B9DI B9EK BA0I BA3K BA5I BA8K BABI BAEK BBAI BD0K BD1I BE6K BF3V BFBI C05K C0DI "
    "C0EK C11I C12K C29I C2AK C3AI C3DK C3EI C58K C5BI C5DK C5EI C60K C62I C66K C70I C77V C78K C7FV C80K C81I C84V "
    "C85K C8DI C8EK C91I C92K CA9I CAAK CB4I CB5K CBAI CBDK CBEI CDDK CDFI CE0K CE2I CE6K CF0I CF1K CF3I D04K D0DI "
    "D0EK D11I D12K D3BI D3DK D3EI D4EK D4FV D50I D54K D57I D58K D62I D66K D79V D7AK D80I D85K D97I D9AK DB2I DB3K "
    "DBCI DBDK DBEI DC0K DC7I DE6K DF0I DF4V DF5I E01K E2FV E30K E31I E32K E34I E3FV E40K E46M E47I E4FV E50K E5AV "
    "E5CI E81K E83I E84K E85I E86K E8BI E8CK EA4I EA5K EA6I EA7K EAFV EB0K EB1I EB2K EB4I EBDK EBEI EC0K EC5I EC6M "
    "EC7I ED0K EDAI EDCK EE0I F00K F01V F18I F1AV F20K F34V F35I F36V F37I F38V F39I F3AV F3EI F40K F48I F49K F6DI "
    "F85V F86I F88K F8DI FBEV FC6I FC7V FCDI FCEV FDBI 1000K 102BI 103FK 104AV 1050K 1056I 105AK 105EI 1061K 1062I "
    "1065K 1067I 106EK 1071I 1075K 1082I 108EK 108FI 1090K 109AI 109EV 10A0K 10C6I 10C7K 10C8I 10CDK 10CEI 10D0K "
    "10FBV 10FCM 10FDK 115FI 1161K 1249I 124AK 124EI 1250K 1257I 1258K 1259I 125AK 125EI 1260K 1289I 128AK 128EI "
    "1290K 12B1I 12B2K 12B6I 12B8K 12BFI 12C0K 12C1I 12C2K 12C6I 12C8K 12D7I 12D8K 1311I 1312K 1316I 1318K 135BI "
    "1360V 1369K 137DI 1380K 1390V 139AI 13A0K 13F6I 13F8K 13FEI 1400V 1401K 166DV 166FK 1680V 1681K 169BV 169DI "
    "16A0K 16EBV 16EEK 16F9I 1700K 1712I 171FK 1732I 1735V 1737I 1740K 1752I 1760K 176DI 176EK 1771I 1780K 17B4I "
    "17D4V 17D7M 17D8V 17DCK 17DDI 17E0K 17EAI 17F0K 17FAI 1800V 180BI 1810K 181AI 1820K 1843M 1844K 1879I 1880K "
    "1885I 1887K 18A9I 18AAK 18ABI 18B0K 18F6I 1900K 191FI 1940V 1941I 1944V 1946K 196EI 1970K 1975I 1980K 19ACI "
    "19B0K 19CAI 19D0K 19DBI 19DEV 1A00K 1A17I 1A1EV 1A20K 1A55I 1A80K 1A8AI 1A90K 1A9AI 1AA0V 1AA7M 1AA8V 1AAEI "
    "1B05K 1B34I 1B45K 1B4DI 1B4EV 1B50K 1B5AV 1B6BI 1B74V 1B80I 1B83K 1BA1I 1BAEK 1BE6I 1BFCV 1C00K 1C24I 1C3BV "
    "1C40K 1C4AI 1C4DK 1C78M 1C7EV 1C80K 1C8BI 1C90K 1CBBI 1CBDK 1CC0V 1CC8I 1CD3V 1CD4I 1CE9K 1CEDI 1CEEK 1CF4I "
    "1CF5K 1CF7I 1CFAK 1CFBI 1D00K 1D2CM 1D6BK 1D78M 1D79K 1D9BM 1DC0I 1E00K 1F16I 1F18K 1F1EI 1F20K 1F46I 1F48K "
    "1F4EI 1F50K 1F58I 1F59K 1F5AI 1F5BK 1F5CI 1F5DK 1F5EI 1F5FK 1F7EI 1F80K 1FB5I 1FB6K 1FBDV 1FBEK 1FBFV 1FC2K "
    "1FC5I 1FC6K 1FCDV 1FD0K 1FD4I 1FD6K 1FDCI 1FDDV 1FE0K 1FEDV 1FF0I 1FF2K 1FF5I 1FF6K 1FFDV 1FFFI 2000V 200BI "
    "2010V 202AI 202FV 2060I 2070K 2071M 2072I 2074K 207AV 207FM 2080K 208AV 208FI 2090M 209DI 20A0V 20C1I 2100V "
    "2102K 2103V 2107K 2108V 210AK 2114V 2115K 2116V 2119K 211EV 2124K 2125V 2126K 2127V 2128K 2129V 212AK 212EV "
    "212FK 213AV 213CK 2140V 2145K 214AV 214EK 214FV 2150K 218AV 218CI 2190V 242AI 2440V 244BI 2460K 249CV 24EAK "
    "2500V 2776K 2794V 2B74I 2B76V 2B96I 2B97V 2C00K 2C7CM 2C7EK 2CE5V 2CEBK 2CEFI 2CF2K 2CF4I 2CF9V 2CFDK 2CFEV "
    "2D00K 2D26I 2D27K 2D28I 2D2DK 2D2EI 2D30K 2D68I 2D6FM 2D70V 2D71I 2D80K 2D97I 2DA0K 2DA7I 2DA8K 2DAFI 2DB0K "
    "2DB7I 2DB8K 2DBFI 2DC0K 2DC7I 2DC8K 2DCFI 2DD0K 2DD7I 2DD8K 2DDFI 2E00V 2E2FM 2E30V 2E5EI 2E80V 2E9AI 2E9BV "
    "2EF4I 2F00V 2FD6I 2FF0V 3005M 3006K 3008V 3021K 302AI 3030V 3031M 3036V 3038K 303BM 303CK 303DV 3040I 3041K "
    "3097I 309BV 309DM 309FK 30A0V 30A1K 30FBV 30FCM 30FFK 3100I 3105K 3130I 3131K 3164I 3165K 318FI 3190V 3192K "
    "3196V 31A0K 31C0V 31E6I 31EFV 31F0K 3200V 321FI 3220K 322AV 3248K 3250V 3251K 3260V 3280K 328AV 32B1K 32C0V "
    "3400K 4DC0V 4E00K A015M A016K A48DI A490V A4C7I A4D0K A4F8M A4FEV A500K A60CM A60DV A610K A62CI A640K A66FI "
    "A673V A674I A67EV A67FM A680K A69CM A69EI A6A0K A6F0I A6F2V A6F8I A700V A717M A720V A722K A770M A771K A788M "
    "A789V A78DK A7CEI A7D0K A7D2I A7D3K A7D4I A7D5K A7DDI A7F2M A7F5K A7F8M A7FAK A802I A803K A806I A807K A80BI "
    "A80CK A823I A828V A82CI A830K A836V A83AI A840K A874V A878I A882K A8B4I A8CEV A8D0K A8DAI A8F2K A8F8V A8FBK "
    "A8FCV A8FDK A8FFI A900K A926I A92EV A930K A947I A95FV A960K A97DI A984K A9B3I A9C1V A9CEI A9CFM A9D0K A9DAI "
    "A9DEV A9E0K A9E5I A9E6M A9E7K A9FFI AA00K AA29I AA40K AA43I AA44K AA4CI AA50K AA5AI AA5CV AA60K AA70M AA71K "
    "AA77V AA7AK AA7BI AA7EK AAB0I AAB1K AAB2I AAB5K AAB7I AAB9K AABEI AAC0K AAC1I AAC2K AAC3I AADBK AADDM AADEV "
    "AAE0K AAEBI AAF0V AAF2K AAF3M AAF5I AB01K AB07I AB09K AB0FI AB11K AB17I AB20K AB27I AB28K AB2FI AB30K AB5BV "
    "AB5CM AB60K AB69M AB6AV AB6CI AB70K ABE3I ABEBV ABECI ABF0K ABFAI AC00K D7A4I D7B0K D7C7I D7CBK D7FCI F900K "
    "FA6EI FA70K FADAI FB00K FB07I FB13K FB18I FB1DK FB1EI FB1FK FB29V FB2AK FB37I FB38K FB3DI FB3EK FB3FI FB40K "
    "FB42I FB43K FB45I FB46K FBB2V FBC3I FBD3K FD3EV FD50K FD90I FD92K FDC8I FDCFV FDD0I FDF0K FDFCV FE00I FE10V "
    "FE1AI FE30V FE53I FE54V FE67I FE68V FE6CI FE70K FE75I FE76K FEFDI FF01V FF10K FF1AV FF21K FF3BV FF41K FF5BV "
    "FF66K FF70M FF71K FF9EM FFA0I FFA1K FFBFI FFC2K FFC8I FFCAK FFD0I FFD2K FFD8I FFDAK FFDDI FFE0V FFE7I FFE8V "
    "FFEFI FFFCV FFFEI 10000K 1000CI 1000DK 10027I 10028K 1003BI 1003CK 1003EI 1003FK 1004EI 10050K 1005EI 10080K "
    "100FBI 10100V 10103I 10107K 10134I 10137V 10140K 10179V 1018AK 1018CV 1018FI 10190V 1019DI 101A0V 101A1I "
    "101D0V 101FDI 10280K 1029DI 102A0K 102D1I 102E1K 102FCI 10300K 10324I 1032DK 1034BI 10350K 10376I 10380K "
    "1039EI 1039FV 103A0K 103C4I 103C8K 103D0V 103D1K 103D6I 10400K 1049EI 104A0K 104AAI 104B0K 104D4I 104D8K "
    "104FCI 10500K 10528I 10530K 10564I 1056FV 10570K 1057BI 1057CK 1058BI 1058CK 10593I 10594K 10596I 10597K "
    "105A2I 105A3K 105B2I 105B3K 105BAI 105BBK 105BDI 105C0K 105F4I 10600K 10737I 10740K 10756I 10760K 10768I "
    "10780M 10786I 10787M 107B1I 107B2M 107BBI 10800K 10806I 10808K 10809I 1080AK 10836I 10837K 10839I 1083CK "
    "1083DI 1083FK 10856I 10857V 10858K 10877V 10879K 1089FI 108A7K 108B0I 108E0K 108F3I 108F4K 108F6I 108FBK "
    "1091CI 1091FV 10920K 1093AI 1093FV 10940I 10980K 109B8I 109BCK 109D0I 109D2K 10A01I 10A10K 10A14I 10A15K "
    "10A18I 10A19K 10A36I 10A40K 10A49I 10A50V 10A59I 10A60K 10A7FV 10A80K 10AA0I 10AC0K 10AC8V 10AC9K 10AE5I "
    "10AEBK 10AF0V 10AF7I 10B00K 10B36I 10B39V 10B40K 10B56I 10B58K 10B73I 10B78K 10B92I 10B99V 10B9DI 10BA9K "
    "10BB0I 10C00K 10C49I 10C80K 10CB3I 10CC0K 10CF3I 10CFAK 10D24I 10D30K 10D3AI 10D40K 10D4EM 10D4FK 10D66I "
    "10D6EV 10D6FM 10D70K 10D86I 10D8EV 10D90I 10E60K 10E7FI 10E80K 10EAAI 10EADV 10EAEI 10EB0K 10EB2I 10EC2K "
    "10EC5I 10F00K 10F28I 10F30K 10F46I 10F51K 10F55V 10F5AI 10F70K 10F82I 10F86V 10F8AI 10FB0K 10FCCI 10FE0K "
    "10FF7I 11003K 11038I 11047V 1104EI 11052K 11070I 11071K 11073I 11075K 11076I 11083K 110B0I 110BBV 110BDI "
    "110BEV 110C2I 110D0K 110E9I 110F0K 110FAI 11103K 11127I 11136K 11140V 11144K 11145I 11147K 11148I 11150K "
    "11173I 11174V 11176K 11177I 11183K 111B3I 111C1K 111C5V 111C9I 111CDV 111CEI 111D0K 111DBV 111DCK 111DDV "
    "111E0I 111E1K 111F5I 11200K 11212I 11213K 1122CI 11238V 1123EI 1123FK 11241I 11280K 11287I 11288K 11289I "
    "1128AK 1128EI 1128FK 1129EI 1129FK 112A9V 112AAI 112B0K 112DFI 112F0K 112FAI 11305K 1130DI 1130FK 11311I "
    "11313K 11329I 1132AK 11331I 11332K 11334I 11335K 1133AI 1133DK 1133EI 11350K 11351I 1135DK 11362I 11380K "
    "1138AI 1138BK 1138CI 1138EK 1138FI 11390K 113B6I 113B7K 113B8I 113D1K 113D2I 113D3K 113D4V 113D6I 113D7V "
    "113D9I 11400K 11435I 11447K 1144BV 11450K 1145AV 1145CI 1145DV 1145EI 1145FK 11462I 11480K 114B0I 114C4K "
    "114C6V 114C7K 114C8I 114D0K 114DAI 11580K 115AFI 115C1V 115D8K 115DCI 11600K 11630I 11641V 11644K 11645I "
    "11650K 1165AI 11660V 1166DI 11680K 116ABI 116B8K 116B9V 116BAI 116C0K 116CAI 116D0K 116E4I 11700K 1171BI "
    "11730K 1173CV 11740K 11747I 11800K 1182CI 1183BV 1183CI 118A0K 118F3I 118FFK 11907I 11909K 1190AI 1190CK "
    "11914I 11915K 11917I 11918K 11930I 1193FK 11940I 11941K 11942I 11944V 11947I 11950K 1195AI 119A0K 119A8I "
    "119AAK 119D1I 119E1K 119E2V 119E3K 119E4I 11A00K 11A01I 11A0BK 11A33I 11A3AK 11A3BI 11A3FV 11A47I 11A50K "
    "11A51I 11A5CK 11A8AI 11A9AV 11A9DK 11A9EV 11AA3I 11AB0K 11AF9I 11B00V 11B0AI 11BC0K 11BE1V 11BE2I 11BF0K "
    "11BFAI 11C00K 11C09I 11C0AK 11C2FI 11C40K 11C41V 11C46I 11C50K 11C6DI 11C70V 11C72K 11C90I 11D00K 11D07I "
    "11D08K 11D0AI 11D0BK 11D31I 11D46K 11D47I 11D50K 11D5AI 11D60K 11D66I 11D67K 11D69I 11D6AK 11D8AI 11D98K "
    "11D99I 11DA0K 11DAAI 11EE0K 11EF3I 11EF7V 11EF9I 11F02K 11F03I 11F04K 11F11I 11F12K 11F34I 11F43V 11F50K "
    "11F5AI 11FB0K 11FB1I 11FC0K 11FD5V 11FF2I 11FFFV 12000K 1239AI 12400K 1246FI 12470V 12475I 12480K 12544I "
    "12F90K 12FF1V 12FF3I 13000K 13430I 13441K 13447I 13460K 143FBI 14400K 14647I 16100K 1611EI 16130K 1613AI "
    "16800K 16A39I 16A40K 16A5FI 16A60K 16A6AI 16A6EV 16A70K 16ABFI 16AC0K 16ACAI 16AD0K 16AEEI 16AF5V 16AF6I "
    "16B00K 16B30I 16B37V 16B40M 16B44V 16B46I 16B50K 16B5AI 16B5BK 16B62I 16B63K 16B78I 16B7DK 16B90I 16D40M "
    "16D43K 16D6BM 16D6DV 16D70K 16D7AI 16E40K 16E97V 16E9BI 16F00K 16F4BI 16F50K 16F51I 16F93M 16FA0I 16FE0M "
    "16FE2V 16FE3M 16FE4I 17000K 187F8I 18800K 18CD6I 18CFFK 18D09I 1AFF0M 1AFF4I 1AFF5M 1AFFCI 1AFFDM 1AFFFI "
    "1B000K 1B123I 1B132K 1B133I 1B150K 1B153I 1B155K 1B156I 1B164K 1B168I 1B170K 1B2FCI 1BC00K 1BC6BI 1BC70K "
    "1BC7DI 1BC80K 1BC89I 1BC90K 1BC9AI 1BC9CV 1BC9DI 1BC9FV 1BCA0I 1CC00V 1CCF0K 1CCFAI 1CD00V 1CEB4I 1CF50V "
    "1CFC4I 1D000V 1D0F6I 1D100V 1D127I 1D129V 1D165I 1D16AV 1D16DI 1D183V 1D185I 1D18CV 1D1AAI 1D1AEV 1D1EBI "
    "1D200V 1D242I 1D245V 1D246I 1D2C0K 1D2D4I 1D2E0K 1D2F4I 1D300V 1D357I 1D360K 1D379I 1D400K 1D455I 1D456K "
    "1D49DI 1D49EK 1D4A0I 1D4A2K 1D4A3I 1D4A5K 1D4A7I 1D4A9K 1D4ADI 1D4AEK 1D4BAI 1D4BBK 1D4BCI 1D4BDK 1D4C4I "
    "1D4C5K 1D506I 1D507K 1D50BI 1D50DK 1D515I 1D516K 1D51DI 1D51EK 1D53AI 1D53BK 1D53FI 1D540K 1D545I 1D546K "
    "1D547I 1D54AK 1D551I 1D552K 1D6A6I 1D6A8K 1D6C1V 1D6C2K 1D6DBV 1D6DCK 1D6FBV 1D6FCK 1D715V 1D716K 1D735V "
    "1D736K 1D74FV 1D750K 1D76FV 1D770K 1D789V 1D78AK 1D7A9V 1D7AAK 1D7C3V 1D7C4K 1D7CCI 1D7CEK 1D800V 1DA00I "
    "1DA37V 1DA3BI 1DA6DV 1DA75I 1DA76V 1DA84I 1DA85V 1DA8CI 1DF00K 1DF1FI 1DF25K 1DF2BI 1E030M 1E06EI 1E100K "
    "1E12DI 1E137M 1E13EI 1E140K 1E14AI 1E14EK 1E14FV 1E150I 1E290K 1E2AEI 1E2C0K 1E2ECI 1E2F0K 1E2FAI 1E2FFV "
    "1E300I 1E4D0K 1E4EBM 1E4ECI 1E4F0K 1E4FAI 1E5D0K 1E5EEI 1E5F0K 1E5FBI 1E5FFV 1E600I 1E7E0K 1E7E7I 1E7E8K "
    "1E7ECI 1E7EDK 1E7EFI 1E7F0K 1E7FFI 1E800K 1E8C5I 1E8C7K 1E8D0I 1E900K 1E944I 1E94BM 1E94CI 1E950K 1E95AI "
    "1E95EV 1E960I 1EC71K 1ECACV 1ECADK 1ECB0V 1ECB1K 1ECB5I 1ED01K 1ED2EV 1ED2FK 1ED3EI 1EE00K 1EE04I 1EE05K "
    "1EE20I 1EE21K 1EE23I 1EE24K 1EE25I 1EE27K 1EE28I 1EE29K 1EE33I 1EE34K 1EE38I 1EE39K 1EE3AI 1EE3BK 1EE3CI "
    "1EE42K 1EE43I 1EE47K 1EE48I 1EE49K 1EE4AI 1EE4BK 1EE4CI 1EE4DK 1EE50I 1EE51K 1EE53I 1EE54K 1EE55I 1EE57K "
    "1EE58I 1EE59K 1EE5AI 1EE5BK 1EE5CI 1EE5DK 1EE5EI 1EE5FK 1EE60I 1EE61K 1EE63I 1EE64K 1EE65I 1EE67K 1EE6BI "
    "1EE6CK 1EE73I 1EE74K 1EE78I 1EE79K 1EE7DI 1EE7EK 1EE7FI 1EE80K 1EE8AI 1EE8BK 1EE9CI 1EEA1K 1EEA4I 1EEA5K "
    "1EEAAI 1EEABK 1EEBCI 1EEF0V 1EEF2I 1F000V 1F02CI 1F030V 1F094I 1F0A0V 1F0AFI 1F0B1V 1F0C0I 1F0C1V 1F0D0I "
    "1F0D1V 1F0F6I 1F100K 1F10DV 1F1AEI 1F1E6V 1F203I 1F210V 1F23CI 1F240V 1F249I 1F250V 1F252I 1F260V 1F266I "
    "1F300V 1F6D8I 1F6DCV 1F6EDI 1F6F0V 1F6FDI 1F700V 1F777I 1F77BV 1F7DAI 1F7E0V 1F7ECI 1F7F0V 1F7F1I 1F800V "
    "1F80CI 1F810V 1F848I 1F850V 1F85AI 1F860V 1F888I 1F890V 1F8AEI 1F8B0V 1F8BCI 1F8C0V 1F8C2I 1F900V 1FA54I "
    "1FA60V 1FA6EI 1FA70V 1FA7DI 1FA80V 1FA8AI 1FA8FV 1FAC7I 1FACEV 1FADDI 1FADFV 1FAEAI 1FAF0V 1FAF9I 1FB00V "
    "1FB93I 1FB94V 1FBF0K 1FBFAI 20000K 2A6E0I 2A700K 2B73AI 2B740K 2B81EI 2B820K 2CEA2I 2CEB0K 2EBE1I 2EBF0K "
    "2EE5EI 2F800K 2FA1EI 30000K 3134BI 31350K 323B0I "
)
# END CLASS_TABLE
_CLASS_NAMES = {"K": "keep", "M": "modifier", "I": "invisible", "V": "visible"}


def _class_runs():
    starts, classes = [], []
    for token in "".join(CLASS_TABLE).split():
        starts.append(int(token[:-1], 16))
        classes.append(_CLASS_NAMES[token[-1]])
    if not starts or starts[0] != 0 or starts != sorted(set(starts)):
        raise SystemExit("privacy-gate: the character-class table is damaged")
    return starts, classes


_CLASS_STARTS, _CLASS_VALUES = _class_runs()


@functools.lru_cache(maxsize=None)
def char_class(c):
    """'keep', 'modifier', 'invisible' or 'visible' for one character, from CLASS_TABLE."""
    return _CLASS_VALUES[bisect.bisect_right(_CLASS_STARTS, ord(c)) - 1]


def is_sep(c):
    """Used on both sides, after the fold: everything but a letter or digit drops out of the skeleton. An
    allow-list of what is kept, so no class of dash, space, invisible, filler, control, punctuation ("/",
    "\u00b7") or mark can split a name. The cost is a few more hits on text such as "foo/bar" for the entry
    "foobar", which fail closed. Modifier letters (Lm) drop out too, real ones such as the Japanese prolonged sound
    mark included: an entry containing one also matches the text without it (fail closed)."""
    return char_class(c) != "keep"


def invisible(c):
    """A character that may sit between an entry and its literal end separator without hiding the match: every
    separator except visible punctuation, symbols and spaces, so "zz-" never reads as "zz_"."""
    return char_class(c) in ("invisible", "modifier")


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
        # modifier letters drop out of the skeleton but are letters to a reader (U+30FC, U+3005), so they count
        self.modifiers = sum(1 for c in core[lead:tail] if char_class(c) == "modifier")

    def too_short(self):
        # the literal end separators count ("zz_" is a 3-character prefix entry); inner ones do not ("1.0" is 2),
        # except modifier letters
        return (len(self.lead + self.skel + self.tail) + self.modifiers < MIN_ENTRY
                or not any(c.isalnum() for c in self.skel))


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
