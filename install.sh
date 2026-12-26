#!/bin/sh
# Install agent-practices into Claude Code or bb.
#
#   ./install.sh --target claude-code [--dry-run]
#   ./install.sh --target bb --data-dir DIR [--dry-run]        (DIR is required, never discovered)
#   options: --no-hooks, --pre-commit yes|no|ask
#
# Writes a marked block into ~/.claude/CLAUDE.md or <dataDir>/AGENTS.md, copies the skills, and merges the
# hooks into ~/.claude/settings.json after a backup. Running it twice changes nothing. It never touches
# overlays/. Details: scripts/install.py.
set -eu
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
command -v python3 >/dev/null 2>&1 || { echo "install.sh: python3 is required" >&2; exit 2; }
exec python3 "$here/scripts/install.py" "$@"
