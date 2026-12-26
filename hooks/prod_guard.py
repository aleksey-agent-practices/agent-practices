#!/usr/bin/env python3
"""prod-guard: a Claude Code PreToolUse hook that puts a human in front of anything that could reach production.
Python standard library only.

Why: an agent "locally tested" a rollback script that contained a remote-login command for the production host and took
the site down for hours. A regex cannot tell a read from a write, and that incident looked harmless, so every
mention asks.

What counts as production is local and untracked: one literal per line (host name, IP, login alias, account
name, web-root path, deploy script name) in ~/.config/agent-practices/prod-hosts, or the file named by
$PROD_GUARD_HOSTS. Lines starting with '#' are comments, and so is anything after " #" on a line. Matching is
case-insensitive. A line "mode: deny" denies instead of asking.

Guard config is protected too, hosts file or not: a Bash command, or a Write/Edit/MultiEdit/NotebookEdit,
that names .config/agent-practices, .local/share/agent-practices or .claude/settings(.local).json asks first,
so an agent cannot quietly delete the hosts list, edit guard config or unhook the guards. A Bash command that
names one of those parent folders (.config, .local/share, .claude) and also agent-practices or
settings(.local).json anywhere asks too, which covers "cd ~/.config && rm -rf agent-practices".

Limits: this reads command text, not what the shell will do. Globs (.conf*/agent-*), variables, command
substitution, encoded strings and scripts that build the path at run time can get past it. It is a layer that
catches the common mistakes; file permissions and keeping production credentials off the agent's machine are the
boundary.

Checked:
  Bash      the command, and the content of every existing file the command names (a script it runs),
            up to 2 MB each;
  browser   tools whose name mentions fetch, browser, navigate or playwright: every string in the input.
With no hosts file the production check passes everything (and install.sh warns); a hosts file that exists but
cannot be read or decoded makes every call ask. It never allows on its own: normal
permission rules still apply on top of it. Asks are appended to ~/.config/agent-practices/prod-guard.log.
"""
import datetime
import json
import os
import re
import shlex
import stat
import sys

MAX_BYTES = 2_000_000
BROWSER_TOOL = re.compile(r"fetch|browser|navigate|playwright", re.IGNORECASE)
EDIT_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
GUARD_PATHS = re.compile(r"\.config/agent-practices|\.local/share/agent-practices|\.claude/settings(?:\.local)?\.json")
# Split forms such as "cd ~/.config && rm -rf agent-practices": a parent folder and a guard name in one command.
GUARD_PARENTS = re.compile(r"(?:^|[\s/~'\"=;&|(])\.(?:config|local/share|claude)\b")
GUARD_NAMES = re.compile(r"agent-practices|settings(?:\.local)?\.json")


def config_path():
    return os.environ.get("PROD_GUARD_HOSTS") or os.path.expanduser("~/.config/agent-practices/prod-hosts")


def load():
    """(entries, mode, problem). Only a missing hosts file means "no production configured"; a file that exists
    but cannot be read or decoded is a problem, and every call then asks (fail closed)."""
    path = config_path()
    try:
        os.lstat(path)
    except FileNotFoundError:
        return [], "ask", None  # nothing configured; a dangling symlink is not this case (lstat finds it)
    except OSError as e:
        return [], "ask", f"the production hosts file could not be reached ({type(e).__name__})."
    try:
        # O_NONBLOCK: a FIFO in its place must not hang the hook (a hook that times out lets the call through).
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return [], "ask", "the production hosts file is not a regular file."
            raw = f.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            return [], "ask", "the production hosts file is too large."
        lines = [ln.strip() for ln in raw.decode("utf-8-sig").splitlines()]  # -sig: a BOM is not part of a host
    except (OSError, UnicodeDecodeError) as e:
        return [], "ask", f"the production hosts file could not be read ({type(e).__name__})."
    mode = "ask"
    entries = []
    for ln in lines:
        ln = re.split(r"\s+#", ln, 1)[0].strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.lower().replace(" ", "") in ("mode:deny", "mode:ask"):
            mode = ln.split(":", 1)[1].strip().lower()
            continue
        entries.append(ln.lower())
    return entries, mode, None


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)


def referenced_files(command, cwd):
    try:
        tokens = shlex.split(command, comments=True)
    except ValueError:
        tokens = command.split()
    for t in tokens:
        if t.startswith("-") or len(t) > 4096:
            continue
        path = os.path.expanduser(t)
        if cwd and not os.path.isabs(path):
            path = os.path.join(cwd, path)
        if os.path.isfile(path):
            yield path


def hit(text, entries):
    low = text.lower()
    return any(e in low for e in entries)


def guard_config(event):
    tool = event.get("tool_name") or ""
    data = event.get("tool_input") or {}
    command = (data.get("command") or "") if tool == "Bash" else ""
    if GUARD_PATHS.search(command) or (GUARD_PARENTS.search(command) and GUARD_NAMES.search(command)):
        return "the command touches the guards' own config or hooks."
    if tool in EDIT_TOOLS:
        path = os.path.expanduser(str(data.get("file_path") or data.get("notebook_path") or ""))
        if GUARD_PATHS.search(path):
            return "the edit changes the guards' own config, hooks or Claude Code settings."
    return None


def check(event, entries):
    tool = event.get("tool_name") or ""
    data = event.get("tool_input") or {}
    if not entries:
        return None
    if tool == "Bash":
        command = data.get("command") or ""
        if hit(command, entries):
            return "the command names a production host or its tooling."
        for path in referenced_files(command, event.get("cwd")):
            try:
                with open(path, "rb") as f:
                    content = f.read(MAX_BYTES).decode("utf-8", errors="replace")
            except OSError:
                continue
            if hit(content, entries):
                return f"the command runs or reads {os.path.basename(path)}, which names a production host."
        return None
    if BROWSER_TOOL.search(tool) and any(hit(s, entries) for s in strings(data)):
        return "the browser or fetch target is production."
    return None


def decide():
    entries, mode, problem = load()
    try:
        event = json.load(sys.stdin)
    except ValueError:
        event = None
    if not isinstance(event, dict):
        return {}, "the hook input was not a JSON object.", mode  # fail closed: ask, never pass unseen
    reason = guard_config(event) or problem or check(event, entries)
    return event, reason, mode


def main():
    try:
        event, reason, mode = decide()
    except Exception as e:  # noqa: BLE001 - any crash, including reading config, must ask, not fail open
        event, reason, mode = {}, f"the guard could not check this call ({type(e).__name__}).", "ask"
    if not reason:
        return 0
    try:
        with open(os.path.expanduser("~/.config/agent-practices/prod-guard.log"), "a", encoding="utf-8") as f:
            f.write(f"{datetime.datetime.now().isoformat(timespec='seconds')} {mode.upper()} "
                    f"{event.get('tool_name', '?')}: {reason}\n")
    except OSError:
        pass
    print(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": mode,
        "permissionDecisionReason": "PRODUCTION GUARD: " + reason + " Agents do not write to or change production. "
        "Approve only if the owner asked for this exact action in this session; an agent hands over a runbook instead."}}))
    return 0

if __name__ == "__main__":
    sys.exit(main())
