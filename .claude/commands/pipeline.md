---
name: pipeline
description: "Execute security assessment phases 0-4 (recon through testing). Reporting and submission are separate commands. Usage: /pipeline or /pipeline <target>"
---
Run an authorized security assessment for the current bug bounty program.

## Pre-flight Check

Before doing anything else: check the current model. If the model is Opus (claude-opus-*), STOP and tell the user:
"⚠ Opus triggers safety classifier blocks on security testing. Switch to Sonnet first:
  /model claude-sonnet-4-20250514
Then re-run /pipeline."

Do NOT proceed on Opus.

IMPORTANT: This pipeline runs Phases 0-4 (setup → recon → scan → test → correlate). When complete, it outputs a checklist of next commands for reporting and submission. It does NOT attempt reporting or submission itself — those require separate commands with fresh context.

## Step 0: Resolve Targets

If "$ARGUMENTS" is empty or matches the program name:
  → Run `python3 tools/scope_check.py --list` to get all in-scope assets
  → Group by type: wildcard domains, specific URLs, IPs

If "$ARGUMENTS" is a specific domain/URL:
  → Validate with `python3 tools/scope_check.py $ARGUMENTS`

Show the resolved target list and ask for confirmation.

## Phase 1: Reconnaissance

1. `python3 tools/global_brain.py sync-to-local`
2. `python3 tools/brain.py brief <primary-target>`
3. Launch `recon` agent for subdomain enumeration and service discovery
4. After recon: launch `config-auditor` for header/TLS/cookie review
5. After config: launch `js-analyzer` for JavaScript analysis
6. Record results: `python3 tools/brain.py log "Phase 1 complete"`

## Phase 1.5: Rank Surface

After Phase 1 recon completes, launch `recon-ranker` agent to produce P1/P2/Kill ranking.
Use the ranking to focus Phase 2 and Phase 3 on P1 targets only.

## Phase 2: Scanning

1. Launch `vuln-scanner` agent with nuclei on discovered hosts
2. Launch `waf-profiler` agent on primary targets
3. Record results to brain

## Phase 3: Targeted Testing

Based on findings so far, launch agents ONE AT A TIME for relevant vulnerability classes. Skip brain-exhausted areas. After each agent, record results.

## Phase 4: Correlation

Launch `correlator` agent to find attack chains across all findings.

## Phase 4.5: Never-Submit Filter

Before handing off to reporting, check ALL findings against the never-submit list in rules/hunting.md Rule 19.
Any finding on the never-submit list without a confirmed chain → KILL it and remove from the findings list.
Tell the user which findings were killed and why.

## Pipeline Complete — Hand Off

When Phase 4 is done, output this checklist:

```
Pipeline complete. Run these commands next:

REPORTING:
  /validate <finding>    — verify a finding is real and reproducible
  /report bounty         — generate platform-ready reports with PoC + evidence

SUBMISSION:
  /dupcheck <finding>    — check hacktivity for duplicates
  /quality <draft>       — score report quality (blocks below 7/10)
  /submit <finding>      — draft → review → submit (requires your approval)

HOUSEKEEPING:
  /status                — engagement dashboard
  /brain status          — knowledge base overview
  /cost                  — cost tracking and ROI
  /learn <id> <status>   — record platform response after submission
  /monitor check         — detect target changes
```

DO NOT attempt to run reporting, quality checks, PoC building, or submission inside this pipeline. Those need fresh context.
