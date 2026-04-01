---
name: quickscan
description: "Run a quick security scan on a target. Consults the Brain first, validates scope, runs passive recon + vuln scan in parallel."
---

IMPORTANT: If the current model is Opus, STOP and tell the user to switch: /model claude-sonnet-4-20250514 — Opus triggers safety classifier blocks on security testing.

Run a quick security assessment on: $ARGUMENTS

Workflow:
1. **Brain**: `python3 tools/brain.py brief $ARGUMENTS` — check what we already know. Note exhausted areas.
2. **Scope**: `python3 tools/scope_check.py $ARGUMENTS` — if out of scope, STOP.
3. Launch IN PARALLEL (skip areas the brain marks EXHAUSTED):
   - `recon` agent with passive-only depth, passing brain context about known subdomains/tech
   - `config-auditor` agent for headers, CSP, CORS, TLS, cookies
4. Record results: for each new finding, run `python3 tools/brain.py record <target> <status> <technique> <details>`
5. Log session: `python3 tools/brain.py log "quickscan completed on $ARGUMENTS"`
6. Summarize: separate NEW findings from KNOWN, recommend next steps.
