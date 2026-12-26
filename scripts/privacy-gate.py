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
  denylist     every line of the deny list, case-insensitive, at word boundaries
In commit messages, no-reply addresses (a noreply local part, or the users.noreply.github.com domain) are allowed: trailers such
as Co-Authored-By use them, and they exist to be public. The deny list still applies to them.

The deny list is read from the PRIVACY_DENYLIST environment variable (one entry per line) and from an
untracked .privacy-denylist file at the repository root (or --denylist FILE). Lines starting with '#' are
comments. An entry is literal text; an alphanumeric end of an entry must sit at a word boundary, so "abc"
does not match "abcd", while "id_" matches "id_123". A '*' at either end drops that boundary: "abc*" matches
"AbcClient" and "abc2", "*abc" matches "myabc". With no deny list at all the gate fails (exit 2),
so a local run that skips the private words never looks like a full pass. --allow-missing-denylist runs
the built-in rules alone and prints a visible notice instead (for CI before the deny-list secret exists;
on GitHub Actions the notice is also an annotation). --no-denylist skips it silently (tests only).

Deny-list hits never print the matched entry or the line, only file:line and the rule, so CI logs do not
publish the private words the list exists to hide. Other rules print the matched text with its middle masked.
Nothing is skipped silently. A symlink is never followed (its target text, which is what git stores, is
scanned). Binary data is scanned too: UTF-16 text is decoded, otherwise every run of printable text is checked;
--commits diffs binary files as text. A file that cannot be read, or is larger than 20 MB, is a finding.
--hide-denylist-locations prints only the number of deny-list hits, not where they are, for runs whose log
an untrusted author can read (a pull request from a fork): file:line would let them probe for the words.
Exit codes: 0 clean, 1 findings, 2 bad usage or no deny list.
"""
import argparse
import os
import re
import stat
import subprocess
import sys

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
TEXT_RUN = re.compile(rb"[\t\x20-\x7e]{4,}")
UTF16_RUN = re.compile(rb"(?:[\t\x20-\x7e]\x00){4,}|(?:\x00[\t\x20-\x7e]){4,}")
# In commit messages only: no-reply addresses (Co-Authored-By trailers) exist to be public.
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


def denylist_regex(entries):
    parts = []
    for entry in entries:
        open_left, open_right = entry.startswith("*"), entry.endswith("*")
        entry = entry.strip("*")
        if not entry:
            continue
        left = r"(?<![A-Za-z0-9])" if entry[0].isalnum() and not open_left else ""
        right = r"(?![A-Za-z0-9])" if entry[-1].isalnum() and not open_right else ""
        parts.append(left + re.escape(entry) + right)
    return re.compile("|".join(parts), re.IGNORECASE) if parts else None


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


def to_text(data):
    """Text to scan, and whether it was binary. Binary data is never skipped: UTF-16 text is decoded, and
    otherwise every run of printable ASCII (single-byte or UTF-16) is scanned, one run per line."""
    if b"\0" not in data:
        return data.decode("utf-8", errors="replace"), False
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace"), True
    runs = [m.group(0).decode("ascii") for m in TEXT_RUN.finditer(data)]
    runs += [m.group(0).replace(b"\0", b"").decode("ascii") for m in UTF16_RUN.finditer(data)]
    return "\n".join(runs), True


def read(path):
    """(text, binary, problem). A symlink is never followed: its target text is what git stores and what is
    scanned. Special files are ignored; a file that cannot be read or is too large is a problem (the gate fails
    closed rather than skip it)."""
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            return os.readlink(path), False, None
        if not stat.S_ISREG(st.st_mode):
            return None, False, None
        if st.st_size > MAX_FILE:
            return None, False, f"larger than {MAX_FILE} bytes, not scanned"
        with open(path, "rb") as f:
            data = f.read(MAX_FILE + 1)
    except OSError as e:
        return None, False, f"unreadable ({e.strerror or e})"
    text, binary = to_text(data)
    return text, binary, None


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
    ap = argparse.ArgumentParser(prog="privacy-gate", description="Fail on private data before it is published.")
    ap.add_argument("paths", nargs="*", help="files or folders (default: every file git tracks)")
    ap.add_argument("--staged", action="store_true", help="scan staged content (for a pre-commit hook)")
    ap.add_argument("--commits", metavar="RANGE", help="also scan the commit messages in this git range")
    ap.add_argument("--denylist", metavar="FILE", help="deny list file (default: <repo>/.privacy-denylist)")
    ap.add_argument("--allow-missing-denylist", action="store_true",
                    help="with no deny list, run the built-in rules and print a notice instead of failing")
    ap.add_argument("--no-denylist", action="store_true", help="run without a deny list (tests only)")
    ap.add_argument("--hide-denylist-locations", action="store_true",
                    help="print only the count of deny-list hits, not their file:line (logs untrusted authors read)")
    args = ap.parse_args(argv)

    root = repo_root()
    entries, sources = load_denylist(args, root)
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
    deny = denylist_regex(entries)

    findings, scanned, binaries = [], 0, 0
    if args.staged:
        names = [n for n in git(root, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z").split("\0") if n]
        for n in names:
            blob = subprocess.run(["git", "-C", root, "show", f":{n}"], capture_output=True).stdout
            text, binary = to_text(blob)
            scanned += 1
            binaries += binary
            findings += scan_text(n, text, deny)
    else:
        if args.paths:
            targets = list(files_under(args.paths))
        else:
            tracked = git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").split("\0")
            targets = [os.path.join(root, n) for n in tracked if n]
        for path in targets:
            rel = os.path.relpath(path, root)
            if rel == ".privacy-denylist" or not os.path.lexists(path):
                continue
            text, binary, problem = read(path)
            if problem:
                findings.append((rel, 0, f"unscanned: {problem}", None))
                continue
            if text is None:
                continue
            scanned += 1
            binaries += binary
            findings += scan_text(rel, text, deny)
    if args.commits:
        log = git(root, "log", "--format=%H%x00%B%x00", args.commits).split("\0")
        for sha, body in zip(log[0::2], log[1::2]):
            sha = sha.strip()
            scanned += 1
            findings += scan_text(f"commit {sha[:12]}", body, deny, commit=True)
            # --text: binary files are diffed as text too, so their added bytes are scanned, not "Binary files differ".
            diff = subprocess.run(["git", "-C", root, "show", "--format=", "--unified=0", "--no-color", "--text",
                                   "--diff-filter=d", sha], capture_output=True).stdout
            # A file starts at "diff --git"; its "+++" header comes before the first "@@" hunk. Inside a hunk
            # every line starting with "+" is added content, even one that itself starts with "++ ".
            path, added, in_hunk = "?", [], False

            def flush():
                if added:
                    text, _ = to_text(b"\n".join(added))
                    findings.extend(scan_text(f"commit {sha[:12]} {path} (added lines)", text, deny))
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
    summary = (f"{scanned} item(s) scanned, {binaries} binary scanned as text runs, "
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
