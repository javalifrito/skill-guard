#!/bin/bash
# Weekly drift check, 0 LLM tokens, no popups. Writes ~/.javali/skill-guard-sweep.txt (first line: OK or DRIFT).
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"; OUT="$HOME/.javali"; mkdir -p "$OUT"
SKILLS="${1:-$HOME/.claude/skills}"
R="$(python3 -I "$HERE/gate.py" sweep "$SKILLS" 2>&1)"; rc=$?
{ [ $rc -eq 0 ] && echo "OK $(date +%F)" || echo "DRIFT $(date +%F)"; echo "$R"; } > "$OUT/skill-guard-sweep.txt"
exit 0
