#!/usr/bin/env python3
"""git-guard: a Claude Code PreToolUse hook for Bash that keeps agents off protected branches.
Python standard library only.

Denied:
  - pushing to a protected branch (explicit refspec, HEAD, or an implicit push from a protected branch);
  - force-push and remote deletion (-f, --force*, --mirror, --delete, -d, a '+' or ':' refspec);
  - skipping hooks (git commit/push --no-verify, git commit -n), which would skip the privacy gate;
  - merging a pull request (gh pr merge) and any gh command with --admin (bypasses branch rules).
Asked (a human approves): a push whose target cannot be worked out.
Everything else passes silently. A denial means: stop and ask the human. Never route around it.

Protected branches: the "protected_branches" list in ~/.config/agent-practices/git-guard.json (or the file
named by $GIT_GUARD_CONFIG), as shell globs. Default: main, master, release/*.
Commands inside `bash -c '...'`, `sh -c`, `eval` and `$( )` are checked too.
"""
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys

DEFAULT_PROTECTED = ["main", "master", "release/*"]
SEPARATORS = {";", "&&", "||", "|", "&", "\n", "(", ")", "|&"}
SHELLS = {"bash", "sh", "zsh", "dash"}
GIT_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"}


def decision(kind, reason):
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": kind,
                                             "permissionDecisionReason": "git-guard: " + reason +
                                             " Stop and ask the human; do not route around this guard."}}))
    return 0


def load_protected():
    path = os.environ.get("GIT_GUARD_CONFIG") or os.path.expanduser("~/.config/agent-practices/git-guard.json")
    try:
        with open(path, encoding="utf-8") as f:
            branches = json.load(f).get("protected_branches")
        if isinstance(branches, list) and all(isinstance(b, str) for b in branches) and branches:
            return branches
    except (OSError, ValueError, AttributeError):
        pass
    return DEFAULT_PROTECTED


def protected(branch, patterns):
    branch = branch.removeprefix("refs/heads/")
    return any(fnmatch.fnmatchcase(branch, p) for p in patterns)


def split_commands(command, depth=0):
    """Token lists of every simple command in a shell string, including nested -c / eval / $( ) bodies."""
    if depth > 4:
        raise ValueError("nesting too deep")
    lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()\n")
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    commands, current = [], []
    for token in lexer:
        if token in SEPARATORS or set(token) <= set(";&|()\n"):
            if current:
                commands.append(current)
            current = []
        else:
            current.append(token)
    if current:
        commands.append(current)
    out = []
    for tokens in commands:
        while tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):  # FOO=bar git push
            tokens = tokens[1:]
        while tokens and tokens[0] in ("env", "command", "exec", "nohup", "time", "sudo", "xargs"):
            tokens = tokens[1:]
        if not tokens:
            continue
        out.append(tokens)
        name = os.path.basename(tokens[0])
        if name in SHELLS and "-c" in tokens[1:]:
            i = tokens.index("-c")
            if i + 1 < len(tokens):
                out += split_commands(tokens[i + 1], depth + 1)
        if name == "eval":
            out += split_commands(" ".join(tokens[1:]), depth + 1)
    for body in re.findall(r"\$\(([^()]*)\)|`([^`]*)`", command):
        text = body[0] or body[1]
        if text:
            out += split_commands(text, depth + 1)
    return out


def git_subcommand(tokens):
    if os.path.basename(tokens[0]) != "git":
        return None, [], None
    i, cwd = 1, None
    while i < len(tokens) and tokens[i].startswith("-"):
        if tokens[i] in GIT_VALUE_OPTS:
            if tokens[i] == "-C" and i + 1 < len(tokens):
                cwd = tokens[i + 1]
            i += 2
        else:
            i += 1
    if i >= len(tokens):
        return None, [], cwd
    return tokens[i], tokens[i + 1:], cwd


def current_branch(cwd):
    try:
        out = subprocess.run(["git", "-C", cwd or ".", "symbolic-ref", "--short", "-q", "HEAD"],
                             capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None


def check_push(args, cwd, patterns):
    opts = [a for a in args if a.startswith("-")]
    positional = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in ("-o", "--push-option", "--repo", "--receive-pack", "--exec"):
            skip = True
            continue
        if not a.startswith("-"):
            positional.append(a)
    for o in opts:
        if o == "--no-verify":
            return "deny", "push --no-verify skips the pre-push hooks."
        if o.startswith("--force") or o in ("--mirror", "--delete", "--prune", "--all"):
            return "deny", f"'{o}' can overwrite or delete remote branches."
        if not o.startswith("--") and ("f" in o[1:] or "d" in o[1:]):
            return "deny", f"'{o}' is a force-push or a remote deletion."
    refspecs = positional[1:]
    if not refspecs:
        branch = current_branch(cwd)
        if branch is None:
            return "ask", "the push target is implicit and the current branch is unknown."
        if protected(branch, patterns):
            return "deny", f"an implicit push from protected branch '{branch}'."
        return None
    for spec in refspecs:
        if spec.startswith("+"):
            return "deny", "a '+' refspec is a force-push."
        if spec.startswith(":"):
            return "deny", "a ':' refspec deletes a remote branch."
        src, _, dst = spec.partition(":")
        target = dst or src
        if target == "HEAD":
            target = current_branch(cwd)
            if target is None:
                return "ask", "the push target is HEAD and the current branch is unknown."
        if target.startswith("refs/") and not target.startswith("refs/heads/"):
            continue  # tags and other refs are not branches
        if protected(target, patterns):
            return "deny", f"pushing to protected branch '{target.removeprefix('refs/heads/')}'."
    return None


def check_tokens(tokens, hook_cwd, patterns):
    name = os.path.basename(tokens[0])
    if name == "gh":
        words = [t for t in tokens[1:] if not t.startswith("-")]
        if "--admin" in tokens:
            return "deny", "--admin bypasses branch rules."
        if words[:2] == ["pr", "merge"]:
            return "deny", "agents never merge pull requests; the owner merges."
        return None
    sub, args, cwd = git_subcommand(tokens)
    if sub is None:
        return None
    if cwd and hook_cwd and not os.path.isabs(cwd):
        cwd = os.path.join(hook_cwd, cwd)
    cwd = cwd or hook_cwd
    if sub == "commit" and ("--no-verify" in args or any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a) for a in args)):
        return "deny", "commit --no-verify skips the pre-commit hooks (the privacy gate among them)."
    if sub == "push":
        return check_push(args, cwd, patterns)
    return None


def check(event):
    if event.get("tool_name") != "Bash":
        return None
    command = (event.get("tool_input") or {}).get("command") or ""
    if not command.strip():
        return None
    try:
        commands = split_commands(command)
    except ValueError as e:
        return "ask", f"the command could not be parsed ({e})."
    patterns = load_protected()
    worst = None
    for tokens in commands:
        result = check_tokens(tokens, event.get("cwd"), patterns)
        if result and result[0] == "deny":
            return result
        worst = worst or result
    return worst


def main():
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return decision("ask", "the hook input was not valid JSON.")
    result = check(event)
    if result:
        return decision(*result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
