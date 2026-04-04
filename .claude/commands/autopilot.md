---
name: autopilot
description: "Autonomous hunt orchestrator — dispatches Sonnet subagents for recon, ranking, hunting, validation, chaining, and reporting. Opus 4.6 [1M] recommended. Usage: /autopilot target.com [--interactive|--autonomous] [--20m-off] [--resume]"
---
Autonomous hunt on: $ARGUMENTS

Parse flags from arguments:
- `--interactive` (default): Pause after each validated finding for user review
- `--autonomous`: Fully autonomous — no pauses, never auto-submits, produces ready-to-submit reports
- `--20m-off`: Disable 20-minute rotation timer on hunters
- `--resume`: Continue from previous session (read brain state for progress)

ALL agents dispatched by this command MUST use `model: "sonnet"` in the Agent tool call.

## SETUP

1. Read `rules/hunting.md` — these rules are active throughout the session
2. Read `scope.yaml` — verify all targets are in scope
3. Read `policy.md` — extract ALL actionable constraints into a policy preamble:
   - Required HTTP headers (X-Bug-Bounty, User-Agent, custom tracking headers)
   - Account creation rules (email domain, naming conventions, company format)
   - Test environment setup (own instances, test properties, sandboxes)
   - Prohibited actions (DoS, social engineering, accessing customer data)
   - Rate limiting expectations
   - N-day waiting periods, shared responsibility exclusions
   - Credential usage restrictions
   - ANY other program-specific requirements
4. Format the **policy preamble** — this block is injected into EVERY agent dispatch:
   ```
   POLICY CONSTRAINTS (VIOLATION = DISQUALIFICATION/BAN):
   SCOPE AND POLICY MUST BE OBEYED AT ALL TIMES.
   [dynamically extracted constraints from policy.md]
   ALL HTTP requests MUST include required headers.
   ALL accounts MUST follow naming conventions.
   ALL testing MUST stay within scope boundaries.
   ```
5. `python3 tools/brain.py brief <target>` — load existing knowledge
6. If `--resume`: read brain for tested/exhausted/remaining targets, skip to HUNT LOOP

## RECON (skip if `recon/` data < 7 days old)

7. Dispatch `recon` agent (model: sonnet) with policy preamble
8. Brain update: `python3 tools/brain.py record <target> recon "<new endpoints, subdomains, tech stack>"`
9. Increment subagent counter

## RANK

10. Dispatch `recon-ranker` agent (model: sonnet) with recon data + brain knowledge
11. Parse P1/P2/Kill list from agent output
12. Brain update with ranking results
13. Increment subagent counter

## HUNT LOOP (for each P1 target)

14. `python3 tools/brain.py brief <target>` — what's tested on this target?
15. Tech stack detection:
    ```bash
    curl -sI https://<target> | grep -iE "server|x-powered-by|x-aspnet|x-runtime|x-generator"
    ```
16. Map tech stack → candidate vuln classes:
    - Rails/Django/Laravel → IDOR, mass assignment
    - Express/Node → prototype pollution, path traversal
    - Next.js → SSRF via Server Actions, open redirect
    - GraphQL → introspection, mutation auth bypass
    - File upload found → extension bypass
    - OAuth/SSO → redirect_uri manipulation
    - Financial/billing → race conditions
    - Default → IDOR (highest ROI)

17. For each candidate vuln class (dispatch max 3 hunters in parallel):
    a. **Writeup intelligence (ENFORCED — do this before EVERY hunter dispatch):**
       - Call `search_techniques` MCP tool for the vuln class
       - Call `search_payloads` MCP tool for the vuln class
       - If MCP unavailable, read `docs/payloads.md` as fallback
       - Include results in the hunter prompt
    b. Dispatch specialized hunter agent (model: sonnet) with:
       - Policy preamble
       - Writeup intelligence (techniques + payloads)
       - Brain context (tested vectors, tech stack, known endpoints)
       - Scope boundaries
       - If `--20m-off` NOT set: "Time-box: 20 minutes. If no progress after 20 min, stop and report what you tested."
    c. After hunter returns:
       - Parse output for findings, tested endpoints, exhausted techniques
       - If hunter signals a DIFFERENT vuln class → adaptive re-search:
         Call `search_techniques` + `search_payloads` for the new class →
         dispatch appropriate specialized hunter with new intelligence
       - Brain update: `python3 tools/brain.py record <target> <status> "<technique>" "<details>"`
       - Increment subagent counter

18. **FLUSH CYCLE (every 3 subagent completions):**
    a. Full brain update — ensure all findings, endpoints, tech stack saved
    b. `python3 tools/global_brain.py sync-from-local`
    c. Re-dispatch `recon-ranker` agent (model: sonnet) to re-rank surface
       (priorities shift as brain learns what's exhausted and what's confirmed)
    d. Context checkpoint — check context usage:
       - If > 60%: save full state to brain, print progress summary,
         tell user: "Context at X%. Run `/autopilot --resume` to continue in fresh context."
         Then STOP.

19. **If finding discovered:**
    a. Dispatch `validator` agent (model: sonnet) with finding details — 7-Question Gate
    b. If **PASS**:
       - Dispatch `chain-builder` agent (model: sonnet) with:
         - Confirmed finding details
         - `rules/chain-table.md` content
         - Policy preamble
         - Brain context
       - Run `/dupcheck` logic: search hacktivity via bounty-platforms MCP
       - Dispatch `poc-builder` agent (model: sonnet) — MUST capture evidence
         (include in prompt: "You MUST run `python3 tools/capture.py screenshot` and
         `python3 tools/capture.py record` as part of every PoC. Evidence is not optional.")
       - Dispatch `report-writer` agent (model: sonnet)
       - Dispatch `quality-check` agent (model: sonnet) — must score >= 7
       - Brain update: confirmed finding with report path
       - `python3 tools/brain.py record <target> confirmed "<finding>" "<report path>"`
    c. If **KILL**:
       - Brain update: `python3 tools/brain.py record <target> exhausted "<finding>" "<kill reason>"`
       - Move on
    d. If **CHAIN REQUIRED**:
       - Dispatch `chain-builder` agent first
       - If chain found → re-validate with chain
       - If no chain → brain update as exhausted, move on
    e. If **DOWNGRADE**:
       - Brain update with adjusted severity
       - Continue to report at lower severity
    f. If `--interactive` mode: pause here, show finding to user, wait for input

20. After all vuln classes tested on target → `python3 tools/brain.py record <target> exhausted "all classes tested"`
21. Next P1 target → back to step 14

## COMPLETION

22. Final brain sync: `python3 tools/brain.py log` + `python3 tools/global_brain.py sync-from-local`
23. Final surface re-rank: dispatch `recon-ranker` agent to show remaining surface
24. Print summary:
    ```
    AUTOPILOT SESSION COMPLETE
    ══════════════════════════
    Mode:           [interactive/autonomous]
    Targets tested: N exhausted, M remaining
    Findings:       X confirmed, Y killed, Z chain-required
    Reports:        R ready at reports/drafts/
    Chains:         C discovered

    Next steps:
      /submit <finding>    — submit a report (requires your approval)
      /autopilot --resume  — continue with remaining targets
      /status              — full dashboard
    ```

## Safety Rails (NON-NEGOTIABLE)

- Scope check EVERY URL with `python3 tools/scope_check.py <url>` before any request
- NEVER submit a report without explicit human approval
- NEVER auto-submit in `--autonomous` mode — only produce reports
- Circuit breaker: 5 consecutive 403/429 on same host → back off 60s or skip
- Rate limit: 1 req/sec for testing, 10 req/sec for recon
- All agents dispatched with `model: "sonnet"` — never inherit Opus
