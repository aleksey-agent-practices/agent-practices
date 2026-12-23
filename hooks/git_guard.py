#!/usr/bin/env python3
"""git-guard: a Claude Code PreToolUse hook for Bash that keeps agents off protected branches.
Python standard library only.

Denied:
  - pushing to a protected branch (explicit refspec, HEAD, a glob refspec, or an implicit push from a
    protected branch);
  - force-push and remote deletion (-f, --force*, --mirror, --delete, --prune, --all, -d, a '+' or ':'
    refspec), including abbreviated long options such as --forc;
  - skipping hooks (git commit/push --no-verify, git commit -n, git -c core.hooksPath=...);
  - merging a pull request (gh pr merge, the REST merge endpoint, the GraphQL merge and auto-merge
    mutations) and any gh command with --admin (it bypasses branch rules).
Asked (a human approves): a push whose target cannot be worked out, and git -c alias.* (an alias can
stand for any command).
Asked as well: refspecs with shell expansion ($VAR, $(...), {..}, ~), GIT_CONFIG_* variables, a shell that
reads commands from a pipe or a here-string, and GraphQL calls that change refs or read their query from a file.
Everything else passes silently. A denial means: stop and ask the human. Never route around it.

Boundary: this hook reads shell text, and no parser of shell text sees every form a command can take (find
-exec, a script file, an alias defined earlier). It is an early warning that catches the usual mistakes, not
the security boundary. The boundary is on the server: branch rules that require a pull request on protected
branches, and agent tokens that cannot bypass them. Configure both.

Protected branches: the "protected_branches" list in ~/.config/agent-practices/git-guard.json (or the file
named by $GIT_GUARD_CONFIG), as shell globs. Default: main, master, release/*.
Commands inside `bash -c` (also -lc, -ec, ...), `sh -c`, `eval`, `$( )` and backticks are checked too,
wrappers such as env, sudo, timeout, nice, nohup and xargs are unwrapped with their options, and a `cd`
earlier in the same command changes the folder an implicit push is checked in.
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
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
GIT_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}
# wrapper -> options that take a value
WRAPPERS = {
    "env": {"-u", "--unset", "-C", "--chdir", "-S", "--split-string"},
    "sudo": {"-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-C", "-D", "--chdir", "-T"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "ionice": {"-c", "-n", "-p"},
    "stdbuf": {"-i", "-o", "-e"},
    "xargs": {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--max-args",
              "--max-procs", "--max-chars", "--replace"},
    "nohup": set(), "command": set(), "exec": set(), "time": set(), "doas": {"-u"}, "chronic": set(),
}
WRAPPER_POSITIONAL = {"timeout": 1}  # timeout DURATION cmd
DANGEROUS_LONG = ("--force", "--force-with-lease", "--force-if-includes", "--mirror", "--delete", "--prune",
                  "--all", "--no-verify")
GH_VALUE_OPTS = {"-R", "--repo", "--hostname", "-X", "--method", "-f", "--raw-field", "-F", "--field", "-H",
                 "--header", "-q", "--jq", "-t", "--template", "--input", "-p", "--preview", "--cache"}
GRAPHQL_REFS = re.compile(r"updateRefs?\b|createRef\b|deleteRef\b|createCommitOnBranch|updateBranchProtectionRule|"
                          r"deleteBranchProtectionRule", re.IGNORECASE)
GRAPHQL_MERGE = re.compile(r"mergePullRequest|enablePullRequestAutoMerge|mergeBranch", re.IGNORECASE)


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


def unwrap(tokens):
    """Strip leading VAR=value assignments and wrapper commands (with their options) from a command."""
    changed = True
    while tokens and changed:
        changed = False
        while tokens and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[0]):
            tokens, changed = tokens[1:], True
        name = os.path.basename(tokens[0]) if tokens else ""
        if name in WRAPPERS:
            value_opts, i = WRAPPERS[name], 1
            while i < len(tokens):
                t = tokens[i]
                if t == "--":
                    i += 1
                    break
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t) and name == "env":
                    i += 1
                elif name == "env" and (t in ("-S", "--split-string") or t.startswith(("-S", "--split-string="))):
                    # env -S 'cmd args': the value is itself the command line
                    value = t.split("=", 1)[1] if t.startswith("--split-string=") else (
                        t[2:] if len(t) > 2 and t.startswith("-S") else (tokens[i + 1] if i + 1 < len(tokens) else ""))
                    rest = tokens[i + (1 if t not in ("-S", "--split-string") else 2):]
                    try:
                        return unwrap(shlex.split(value) + rest)
                    except ValueError:
                        return ["env-split-unparsed"]
                elif t.startswith("-"):
                    i += 2 if (t in value_opts and "=" not in t) else 1
                else:
                    break
            i += WRAPPER_POSITIONAL.get(name, 0)
            tokens, changed = tokens[i:], True
    return tokens


def shell_body(tokens):
    """The -c string of a shell call (bash -c, -lc, -ec, -o pipefail -c, --login -c ...); "" when the shell
    reads its commands from stdin (a pipe or a here-string), which this hook cannot see; None for a script."""
    i = 1
    while i < len(tokens):
        t = tokens[i]
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", t):
            return tokens[i + 1] if i + 1 < len(tokens) else ""
        if t in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
            i += 2
            continue
        if t in ("-s", "-") or re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", t) or t.startswith("<"):
            return ""  # -s, a here-string (<<<), a here-doc (<<) or a redirect (<) all feed stdin
        if not t.startswith(("-", "+")):
            return None
        i += 1
    return ""


def split_commands(command, depth=0):
    """Token lists of every simple command in a shell string, in order, with nested bodies after their parent."""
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
        tokens = unwrap(tokens)
        if not tokens:
            continue
        out.append(tokens)
        name = os.path.basename(tokens[0])
        if name in SHELLS:
            body = shell_body(tokens)
            if body:
                out += split_commands(body, depth + 1)
            elif body == "":
                out.append(["<shell-reading-stdin>"])
        if name == "eval":
            out += split_commands(" ".join(tokens[1:]), depth + 1)
    for body in re.findall(r"\$\(([^()]*)\)|`([^`]*)`", command):
        text = body[0] or body[1]
        if text:
            out += split_commands(text, depth + 1)
    return out


def git_subcommand(tokens):
    """(subcommand, its args, -C folder, list of -c config values) of a git call."""
    if os.path.basename(tokens[0]) != "git":
        return None, [], None, []
    i, cwd, configs = 1, None, []
    while i < len(tokens) and tokens[i].startswith("-"):
        t = tokens[i]
        if t in GIT_VALUE_OPTS:
            value = tokens[i + 1] if i + 1 < len(tokens) else ""
            if t == "-C":
                cwd = value
            elif t in ("-c", "--config-env"):
                configs.append(value)
            i += 2
        else:
            if t.startswith("--config-env="):
                configs.append(t.split("=", 1)[1])
            i += 1
    if i >= len(tokens):
        return None, [], cwd, configs
    return tokens[i], tokens[i + 1:], cwd, configs


def current_branch(cwd):
    try:
        out = subprocess.run(["git", "-C", cwd or ".", "symbolic-ref", "--short", "-q", "HEAD"],
                             capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None


def dangerous_long(option):
    name = option.split("=", 1)[0]
    if len(name) < 4:
        return None
    return next((d for d in DANGEROUS_LONG if d.startswith(name)), None)


def check_push(args, cwd, patterns):
    positional, skip = [], False
    for a in args:
        if skip:
            skip = False
            continue
        if a in ("-o", "--push-option", "--repo", "--receive-pack", "--exec"):
            skip = True
            continue
        if not a.startswith("-"):
            positional.append(a)
    for o in (a for a in args if a.startswith("-")):
        if o.startswith("--"):
            hit = dangerous_long(o)
            if hit == "--no-verify":
                return "deny", "push --no-verify skips the pre-push hooks."
            if hit:
                return "deny", f"'{o}' ({hit}) can overwrite or delete remote branches."
        elif "f" in o[1:] or "d" in o[1:]:
            return "deny", f"'{o}' is a force-push or a remote deletion."
    refspecs = positional[1:]
    if not refspecs:
        if cwd is False:
            return "ask", "the push runs after a cd to a folder that cannot be worked out."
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
        if any(c in spec for c in "$`{~"):
            return "ask", f"the refspec '{spec}' uses shell expansion this hook cannot resolve."
        src, _, dst = spec.partition(":")
        target = dst or src
        if target.startswith("heads/"):
            target = "refs/" + target  # git resolves an unqualified heads/<name> as a branch
        if any(c in target for c in "*?["):
            return "deny", f"the glob refspec '{spec}' can push protected branches."
        if target in ("HEAD", "@"):
            target = None if cwd is False else current_branch(cwd)
            if target is None:
                return "ask", "the push target is HEAD and the current branch is unknown."
        if target.startswith("refs/") and not target.startswith("refs/heads/"):
            continue  # tags and other refs are not branches
        if protected(target, patterns):
            return "deny", f"pushing to protected branch '{target.removeprefix('refs/heads/')}'."
    return None


def check_gh(tokens):
    if any(t == "--admin" or t.startswith("--admin=") for t in tokens):
        return "deny", "--admin bypasses branch rules."
    words, i, method, fields, has_input = [], 1, None, [], False
    while i < len(tokens):
        t = tokens[i]
        if t == "--input" or t.startswith("--input="):
            has_input = True
        if t in GH_VALUE_OPTS:
            value = tokens[i + 1] if i + 1 < len(tokens) else ""
            if t in ("-X", "--method"):
                method = value.upper()
            if t in ("-f", "-F", "--field", "--raw-field"):
                fields.append(value)
            i += 2
            continue
        if t.startswith("-"):
            name, _, value = t.partition("=")
            if name in ("--method",) or re.fullmatch(r"-X\w+", t):
                method = (value or t[2:]).upper()
            if name in ("--field", "--raw-field") or re.fullmatch(r"-[fF].+", t):
                fields.append(value or t[2:])
            i += 1
            continue
        words.append(t)
        i += 1
    if words[:2] == ["pr", "merge"]:
        return "deny", "agents never merge pull requests; the owner merges."
    if words[:1] == ["api"] and len(words) > 1:
        path = re.sub(r"^https?://[^/]+", "", words[1]).lstrip("/")
        if re.search(r"/pulls/[^/]+/merge\b|/merges\b", path) and method in ("PUT", "POST"):
            return "deny", "the REST merge endpoint merges a pull request; the owner merges."
        if path.startswith("graphql") and GRAPHQL_MERGE.search(" ".join(fields)):
            return "deny", "the GraphQL merge and auto-merge mutations merge a pull request; the owner merges."
        writes = method in ("POST", "PUT", "PATCH", "DELETE") or (method is None and (fields or has_input))
        if writes and re.search(r"(?:^|/)git/refs\b|/contents/|/branches/[^/]+/(?:protection|rename)", path):
            return "deny", "gh api writes to refs, file contents or branch settings bypass pull requests."
        if path.startswith("graphql") and (has_input or any("@" in f for f in fields) or
                                           GRAPHQL_REFS.search(" ".join(fields))):
            return "ask", "a GraphQL call that changes refs or commits, or whose query comes from a file, is not checked."
    return None


def check_tokens(tokens, cwd, patterns):
    name = os.path.basename(tokens[0])
    if name in ("<shell-reading-stdin>", "env-split-unparsed"):
        return "ask", "a shell that reads its commands from a pipe, a here-string or an unparsable env -S is not checked."
    if name == "gh":
        return check_gh(tokens)
    sub, args, git_c, configs = git_subcommand(tokens)
    for value in configs:
        key = value.split("=", 1)[0].lower()
        if key == "core.hookspath":
            return "deny", "git -c core.hooksPath=... skips the configured hooks (the privacy gate among them)."
        if key.startswith("alias."):
            return "ask", "git -c alias.* can stand for any git command; it is not checked."
    if sub is None:
        return None
    if git_c:
        if cwd is False and not os.path.isabs(git_c):
            cwd = False
        else:
            cwd = git_c if os.path.isabs(git_c) else os.path.join(cwd or ".", git_c)
    if sub == "commit":
        if any(dangerous_long(a) == "--no-verify" for a in args if a.startswith("--")) or \
                any(re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a) for a in args):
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
    if re.search(r"hookspath", command, re.IGNORECASE):
        return "deny", "changing core.hooksPath (in any form) skips the configured hooks, the privacy gate among them."
    if re.search(r"\bGIT_CONFIG_(?:COUNT|KEY_\w+|VALUE_\w+|PARAMETERS|GLOBAL|SYSTEM)\b", command):
        return "ask", "GIT_CONFIG_* variables can change any git setting for this command; it is not checked."
    try:
        commands = split_commands(command)
    except ValueError as e:
        return "ask", f"the command could not be parsed ({e})."
    patterns = load_protected()
    cwd = event.get("cwd")  # False once a cd goes somewhere this hook cannot follow
    worst = None
    for tokens in commands:
        if os.path.basename(tokens[0]) in ("cd", "pushd"):
            target = tokens[1] if len(tokens) > 1 else os.path.expanduser("~")
            if cwd is False or "$" in target or target == "-":
                cwd = False
            else:
                target = os.path.expanduser(target)
                cwd = target if os.path.isabs(target) else os.path.join(cwd or ".", target)
            continue
        result = check_tokens(tokens, cwd, patterns)
        if result and result[0] == "deny":
            return result
        worst = worst or result
    return worst


def main():
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return decision("ask", "the hook input was not valid JSON.")
    if not isinstance(event, dict):
        return decision("ask", "the hook input was not a JSON object.")
    try:
        result = check(event)
    except Exception as e:  # noqa: BLE001 - any crash must ask, not fail open
        result = ("ask", f"the guard could not check this command ({type(e).__name__}).")
    if result:
        return decision(*result)
    return 0

if __name__ == "__main__":
    sys.exit(main())
