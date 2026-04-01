---
name: report
description: "Generate submission-ready reports for all confirmed findings. Runs dedup, PoC builder, quality check, and report writer. Usage: /report bounty or /report pentest"
---
Generate reports for confirmed findings. Format: $ARGUMENTS (default: bounty)

This runs the full reporting pipeline. Run this AFTER /pipeline and /validate.

## Step 1: Dedup and Inventory
Run `python3 tools/dedup_findings.py --scan-dir scans/ --db findings.json --stats`
Read findings.md and brain effective techniques.
Show the user a numbered list of confirmed findings.

## Step 2: For EACH confirmed finding (one at a time):

### 2a: Check if PoC exists
Look in poc/ directory. If no PoC for this finding, launch `poc-builder` agent:
"Create PoC for: [finding details]. Save to poc/<finding-slug>/"

### 2b: Check if evidence exists
Look in evidence/ directory. If no screenshots/recordings, remind the user:
"No evidence captured for this finding. Run /evidence screenshot before continuing."

### 2c: Draft the report
Launch `report-writer` agent:
"Write a bug bounty report for: [finding details]. Format: $ARGUMENTS. Include PoC at [path] and evidence at [path]. Use CVSS 4.0. Title formula: [Vuln] in [Component] Enables [Impact]. Save to reports/drafts/<finding-slug>.md"

### 2d: Quality check
Launch `quality-check` agent on the draft. If score < 7, show issues and ask user if they want to fix and re-check.

## Step 3: Summary
After all findings are processed, show:
```
Reports generated:
  1. [title] — score: X/10 — reports/drafts/finding-1.md
  2. [title] — score: X/10 — reports/drafts/finding-2.md
  ...

Ready for submission:
  /dupcheck <finding> — check for duplicates
  /submit <finding>   — submit to platform
```

## Step 4: Sync
Run `python3 tools/global_brain.py sync-from-local`
Run `python3 tools/statusline.py`
