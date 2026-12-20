#!/bin/bash
# skill-guard installer (one entry of the Mac kit). No sudo. Safe to re-run. Usage: bash install.sh [--weekly] [--dry-run]
set -euo pipefail
H="$(cd "$(dirname "$0")" && pwd)"; I="$HOME/.claude/skills/skill-security-audit"; B="$HOME/.claude/skills-backup"
DRY=0; WEEKLY=0; for a in "$@"; do [ "$a" = --dry-run ] && DRY=1; [ "$a" = --weekly ] && WEEKLY=1; done
run() { if [ $DRY = 1 ]; then echo "[dry-run] $*"; else eval "$@"; fi; }
command -v python3 >/dev/null || { echo "python3 missing: install Xcode Command Line Tools first"; exit 1; }
python3 -I "$H/tests/test_gate.py" | tail -1
[ -d "$I" ] && run "mkdir -p '$B' && cp -Rp '$I' '$B/skill-security-audit-$(date +%Y-%m-%d-%H%M)'"
run "mkdir -p '$I'"
run "rsync -a --exclude .git --exclude tests/fixtures --exclude __pycache__ --exclude audit-log.md --exclude audit-cache.json '$H/' '$I/'"
echo "Install blocker hook (edits ~/.claude/settings.json) is NOT applied here: merge hooks/settings-snippet.json yourself or ask Claude, one yes."
if [ $WEEKLY = 1 ]; then
  P="$HOME/Library/LaunchAgents/com.javali.skillguard-sweep.plist"
  run "mkdir -p '$HOME/Library/LaunchAgents' && cat > '$P' <<PL
<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\"><dict><key>Label</key><string>com.javali.skillguard-sweep</string>
<key>ProgramArguments</key><array><string>/bin/bash</string><string>$I/scripts/weekly_sweep.sh</string></array>
<key>StartCalendarInterval</key><dict><key>Weekday</key><integer>0</integer><key>Hour</key><integer>10</integer></dict>
<key>RunAtLoad</key><false/></dict></plist>
PL
launchctl bootstrap gui/\$(id -u) '$P' 2>/dev/null || true"
  echo "Weekly sweep on (Sundays 10:00, one short script, no popups). Stop: launchctl bootout gui/\$(id -u) $P && rm $P"
fi
echo "Done. Check: python3 -I $I/scripts/gate.py sweep ~/.claude/skills"
