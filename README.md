# skill-guard

*(v2 of `skill-security-audit`; the skill keeps that name inside Claude.)*

A Claude skill that audits a shared skill, plugin, MCP server, hook, agent or command **before** you install it, and returns a verdict: **APPROVE**, **APPROVE WITH CONDITIONS** or **REJECT**.

It never runs the code it audits. It only reads it.

## What it checks

- **Source reputation** (`scripts/source_check.py`): allow/block lists, stars, forks, repo and owner age, contributors, license, last push, signed commits, and issues that mention security problems. Uses the public GitHub API only and sends nothing about you.
- **Static scan** (`scripts/scan.py`): lists every file and external domain, and flags remote code execution, credential and private-data access, persistence/backdoors, obfuscation, prompt injection (including hidden unicode), ads and tracking, supply-chain risks and destructive operations, by severity. It also estimates the token cost of the audit and of fixing the findings (Very Small to Very Large, with a green-to-red bar), gives a plain "what to do" line for each severity, and suggests the cheapest rewrite that keeps the skill's purpose. See `examples/sample-report.md`.
- **Manual review**: a 15-point checklist Claude works through for every file (see `SKILL.md`).

## Files

| File | Purpose |
|---|---|
| `SKILL.md` | The skill: when it triggers, hard rules, steps, verdict rules |
| `scripts/scan.py` | Static scanner. `python3 -I scan.py <dir> [--json] [--full] [--color] [--mark-clean] [--exclude=<path>]` |
| `scripts/gate.py` | Zero-token gate: scripted verdict (AUTO-REJECT / AUTO-CLEAN / REVIEW + review packet), hash pins, drift sweep, optional OSV dependency check |
| `scripts/card.py` | Plain-language problems card from `scan.py --json` |
| `scripts/fix.py` | Fix mode: `plan`, `apply`, `record`, `verify` (writes a `<name>-safe` copy, never edits the original) |
| `scripts/guard_hook.py` | Optional PreToolUse hook that blocks unaudited installs (`hooks/settings-snippet.json`) |
| `explanations.json` | Plain explanation per rule id |
| `scripts/source_check.py` | Source/reputation check. `python3 -I source_check.py <github-url \| owner/repo \| domain>` |
| `sources.json` | Allowlist and blocklist of sources. Edit only with the user's approval. |
| `audit-log.md` | One line per audit: date, skill, source@SHA, verdict, top reason |

## Install

**Phone / claude.ai:** download `skill-guard-phone.zip` from the latest release and upload it at claude.ai → Settings → Capabilities → Skills.

**Claude Code:**

Copy this folder to `~/.claude/skills/skill-security-audit/`. The scripts need Python 3 only (standard library, no dependencies). Set `GITHUB_TOKEN` to raise the GitHub API rate limit (optional).

## Use

Ask Claude "is this skill safe?" with a link, zip, folder or marketplace name, or just ask it to install a shared skill: the skill triggers first and reports before anything is installed.

## Note

Scanning this skill with itself reports many CRITICAL/HIGH hits. They are false positives: the scanner's own detection patterns and the checklist in `SKILL.md` name the very things they look for.

## New computer / weekly sweep
`bash install.sh [--weekly] [--dry-run]` installs the skill, never uses sudo, and does not touch `~/.claude/settings.json` (the hook needs one yes). `--weekly` adds a Sunday 10:00 drift check (`scripts/weekly_sweep.sh`, 0 tokens, no popups; result in `~/.javali/skill-guard-sweep.txt`). Pins live per machine in `~/.javali/skill-guard-approvals.json`. `kit-entry.json` is this tool's entry for the Mac kit manifest. Repair path: `gate.py salvage <src> --keep=a,b --out=<dir>` copies only the wanted files and re-checks them.
