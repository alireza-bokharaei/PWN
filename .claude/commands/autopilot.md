---
name: autopilot
description: "Autonomous hunt loop — scope → recon → rank surface → hunt → validate → report. Keeps hunting until surface exhausted. Usage: /autopilot target.com [--paranoid|--normal|--yolo]"
---
Autonomous hunt on: $ARGUMENTS

IMPORTANT: If the current model is Opus, STOP and tell the user to switch: /model claude-sonnet-4-20250514

Read rules/hunting.md first. Parse mode from arguments (default: --normal).

## Modes

| Mode | Stops when | Best for |
|---|---|---|
| --paranoid | Every finding + partial signal | New targets |
| --normal | After validation batch | Standard hunting |
| --yolo | Surface exhausted | Familiar targets |

## The Loop

```
1. SCOPE     → Load scope, confirm with user
2. RECON     → Run /recon (or use cached if < 7 days old)
3. RANK      → Launch recon-ranker agent → P1/P2/Kill list
4. HUNT      → For each P1 endpoint:
                a. Check brain — tested before?
                b. Select vuln class based on tech stack
                c. Test with concrete payloads from /hunt methodology
                d. If signal → go deeper (A→B chain check via /chain)
                e. If 5 min no progress → rotate to next endpoint
5. VALIDATE  → Launch validator agent (7-Question Gate) on each finding
6. CHECKPOINT → Present findings based on mode
7. CONTINUE  → If untested P1/P2 endpoints remain → loop back to step 4
```

## Safety Rails
- Every URL checked against scope before any request
- Reports NEVER auto-submitted — always requires user approval
- Circuit breaker: 5 consecutive 403/429 on same host → back off or skip
- Rate limit: 1 req/sec for testing, 10 req/sec for recon

## Checkpoint — --normal mode (default)
```
CYCLE COMPLETE — N findings validated, M killed:
1. [HIGH] IDOR on /api/v2/users/{id}/orders — confirmed
2. [KILL Q7] GraphQL introspection alone — never-submit list

Untested: N endpoints remaining
Actions: [c]ontinue | [r]eport validated | [s]top | [d]etails
```

## Checkpoint — --yolo mode
Keeps hunting until ALL P1+P2 endpoints tested. Only stops for:
- Report submission (always needs approval)
- Destructive requests (PUT/DELETE need approval)
- Surface fully exhausted

## Session Summary (on stop or interrupt)
```
AUTOPILOT SESSION
═════════════════
Target:     target.com
Duration:   47 minutes
Mode:       --normal
Endpoints:  23 tested, 14 remaining
Findings:   2 validated, 1 killed
Next:       /resume target.com
```

After session: automatically run `python3 tools/brain.py log` and record all tested endpoints.
