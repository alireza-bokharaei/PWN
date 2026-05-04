# pentest-agents — persistent instructions

## chain-table

# Chain Table — Capability → Next Bug

Reference file for chain-builder agent and autopilot. Do not duplicate this content elsewhere.

## The Chain Walk Algorithm

1. START with confirmed bug A
2. Map what A GIVES you (capabilities/primitives)
3. Search this table for what takes A's output as input
4. Test the top candidate (B)
5. If B confirmed → map combined capabilities → check terminal impact → if not terminal, B becomes new A → go to 3
6. If B fails → try next candidate (max 3 failures per depth)
7. Report chain so far when terminal impact reached or candidates exhausted

## Capability → Next Bug Table

| You Have (Capability) | Look For (Next Link) | Combined Gives You |
|---|---|---|
| **JS execution in victim context** | HttpOnly not set? → cookie theft | Session token |
| | CSRF token accessible → forge requests | Authenticated actions |
| | postMessage listener unchecked → inject messages | Control over app state |
| | DOM access → read sensitive data | PII, tokens, keys |
| **Arbitrary text injection** | Input evaluated/executed → code execution | JS execution |
| | Input rendered in another context → stored XSS | JS execution in other users |
| | Input sent to API → parameter injection | API abuse |
| **Control over URL/redirect** | OAuth redirect_uri → steal auth code | OAuth token |
| | Open redirect → phishing from trusted domain | Credential theft |
| | iframe src control → clickjacking | UI manipulation |
| **Cookie control (set/read)** | Cookie bomb (overflow headers) → block callbacks | Force error pages |
| | Session fixation → set known session ID | Session hijack |
| | Cookie tossing → override subdomain cookies | Auth confusion |
| **Cross-origin window reference** | window.location readable → URL theft | Tokens in URL |
| | postMessage to window → inject data | State manipulation |
| | window.opener control → tabnabbing | Phishing |
| **SSRF (make server requests)** | Hit cloud metadata → IAM credentials | Cloud access |
| | Hit internal services → access admin panels | Internal access |
| | Hit localhost → bypass IP allowlists | Auth bypass |
| **IDOR (read other user's data)** | Read auth tokens → impersonate | ATO |
| | Read PII → data breach | Privacy violation |
| | Write to other user → modify account | Account manipulation |
| **File write/upload** | Write to web root → web shell | RCE |
| | Write SVG → stored XSS | JS execution |
| | Write config → modify app behavior | App takeover |
| **DNS control (subdomain)** | Subdomain is OAuth redirect_uri → token theft | ATO |
| | Subdomain serves content → trusted phishing | Credential theft |
| | Subdomain has wildcard cert → MitM | Traffic interception |

## Terminal Impacts (stop chaining, report)

- **Account Takeover (ATO)**: stolen session, OAuth token, password reset
- **Remote Code Execution (RCE)**: server-side code exec, web shell
- **Mass Data Exfiltration**: bulk PII, financial data, credentials
- **Full Admin Access**: privilege escalation to admin role
- **Infrastructure Compromise**: cloud creds → full environment access

## Known Deep Chains (real-world examples)

### 9-Link: Self-XSS → ATO (Renwa 2026)
A: Self-XSS in code editor → B: Cross-origin drag-drop injection → C: Scroll-to-fragment focus → D: Unchecked postMessage listener → E: Victim clicks Evaluate → F: DOM-XSS reads CSRF + OAuth → G: Cookie bomb blocks callback → H: Same-origin URL read extracts OAuth code → I: Exchange code → ATO

### 4-Link: S3 → OAuth → ATO
A: S3 bucket publicly listable → B: JS bundles contain OAuth client_secret → C: OAuth flow doesn't enforce PKCE → D: Intercept auth code via manipulated redirect_uri → ATO

### 5-Link: Subdomain Takeover → ATO
A: Dangling CNAME → claim subdomain → B: Subdomain is OAuth redirect_uri → C: Cookie tossing on parent domain → D: Session fixation via tossed cookie → E: Victim authenticates → ATO

### 6-Link: Prompt Injection → Admin
A: LLM chatbot follows injected instructions → B: IDOR via AI (other user data) → C: Markdown image exfil → D: Exfiltrated API keys → E: Internal service access → F: Admin promotion endpoint → Admin

## Process Rules

1. Confirm each link with exact HTTP request/response
2. Map capabilities after each link
3. Search writeup DB at each step: `search_writeups "<capability> escalation"`
4. 20-minute time box per link
5. Max 3 failed candidates per depth
6. Each link must be DIFFERENT (endpoint, mechanism, or impact)
7. Each link must be PROVABLE (exact request/response)
8. Report the FULL chain as one submission — chains pay more

## hunting

# Hunting Rules

These rules are ALWAYS active. Breaking them wastes time and tanks your validity ratio.

## Rule 0: THE ONLY QUESTION THAT MATTERS

> "Can an attacker do this RIGHT NOW against a real user who has taken NO unusual actions — and does it cause real harm (expose sensitive functionality or data, stolen money, leaked PII, account takeover, code execution)?"
>
> If NO — STOP. Do not write. Do not explore further. Move on.

### Theoretical Bug = Wasted Time. Kill These Immediately:

| Pattern | Kill Reason |
|---|---|
| "Could theoretically allow..." | Not exploitable = not a bug |
| "An attacker with X, Y, Z conditions could..." | Too many preconditions |
| "Wrong implementation but no practical impact" | Wrong but harmless = not a bug |
| Dead code with a bug in it | Not reachable = not a bug |
| Source maps without secrets | No impact |
| SSRF with DNS-only callback | Need data exfil or internal access |
| Open redirect alone | Need ATO or OAuth chain |
| "Could be used in a chain if..." | Build the chain first, THEN report |

## Rule 1: READ FULL SCOPE FIRST

Before making a single request: read the program's in-scope and out-of-scope lists.
One out-of-scope request = potential ban. One out-of-scope report = instant close.

## Rule 2: KILL WEAK FINDINGS FAST

Run the 7-Question Gate BEFORE spending time on a finding. Kill at Q1 if needed.
Every minute on a weak finding = a minute not finding a real one.

## Rule 3: 5-MINUTE RULE

If a target surface shows nothing interesting after 5 minutes → move on.

Kill signals:
- All hosts return 403 or static pages
- No API endpoints with ID parameters
- No JavaScript bundles with interesting paths
- nuclei returns 0 medium/high findings

## Rule 4: AUTOMATION = HIGHEST DUP RATE

Use automation for RECON only (subdomain enum, live hosts, URL crawl).
Manual testing finds unique bugs. Automated scanners find duplicates.

## Rule 5: IMPACT-FIRST HUNTING

Ask: "What's the worst thing that could happen if auth was broken here?"
If "nothing valuable" → skip. If "admin access, PII exfil, fund theft" → hunt there.

## Rule 6: HUNT LESS-SATURATED BUG CLASSES

High competition (skip unless target-specific): XSS, basic SSRF, open redirect alone, missing headers
Low competition: Cache poisoning, race conditions, business logic, HTTP smuggling, CI/CD, SAML, OAuth chains

## Rule 7: DEPTH OVER BREADTH

One target deeply understood > ten targets shallowly tested.
Read 5+ disclosed reports for the target before hunting.
Understand the business domain. Map the crown jewels.

## Rule 8: THE SIBLING RULE

> "Check EVERY sibling endpoint. If `/api/user/123/orders` requires auth,
> check `/api/user/123/export`, `/api/user/123/delete`, `/api/user/123/share`."

This rule explains 30% of all paid IDOR/auth bugs.

## Rule 9: A→B SIGNAL METHOD

When you confirm bug A → stop → hunt for B and C before writing the report.
A confirmed bug = signal that the developer made a class of mistake.
They made it elsewhere too. Finding B costs 10x less than finding A.
Time-box: 20 minutes on B. If not confirmed → submit A and move on.

## Rule 10: NEW == UNREVIEWED

Features < 30 days old have the lowest security maturity.
Monitor GitHub commits. Hunt new features first.

## Rule 11: FOLLOW THE MONEY

Billing/credits/refunds/wallet = most developer shortcuts taken.
Price manipulation, race conditions on payment, quota bypass = high ROI.

## Rule 12: 20-MINUTE ROTATION RULE

Every 20 min ask: "Am I making progress?"
No → rotate to next endpoint, subdomain, or vuln class.
Fresh context finds more bugs than brute force.

## Rule 13: BUSINESS IMPACT > VULN CLASS

Clickjacking is usually $0 but MetaMask paid $120K for one.
Ask: "What's the business impact?" before estimating severity.

## Rule 14: VALIDATE BEFORE WRITING

Run /validate before starting a report. Gate 0 is 30 seconds.
It takes 30 seconds to kill a bad lead. A report takes 30 minutes to write.

## Rule 15: CREDENTIAL LEAKS NEED EXPLOITATION PROOF

Finding an API key = Informational.
Proving what the key accesses (S3 read, database, admin panel) = Medium/High.
Always call the API as the leaked key. Enumerate permissions.

## Rule 16: MOBILE = DIFFERENT ATTACK SURFACE

Mobile apps expose endpoints the web app doesn't. Always decompile when in scope:
- Hardcoded secrets in smali/strings that web recon never finds
- API endpoints not in web JS
- Deep-link handlers with injection points
- WebView addJavascriptInterface = JS→Java bridge

## Rule 17: CI/CD IS ATTACK SURFACE

GitHub Actions / GitLab CI with public repos:
- `pull_request_target` + checkout of PR branch = attacker code with repo secrets
- Expression injection in `${{ github.event.issue.title }}` in `run:` blocks
- Self-hosted runners = escape to org infrastructure

## Rule 18: SAML/SSO = HIGHEST AUTH BUG DENSITY

If target uses SSO, always test:
- XML signature wrapping (XSW)
- Comment injection in NameID
- XXE in SAML assertion
- Signature stripping
- NameID manipulation

## Rule 19: NEVER-SUBMIT LIST

Instant kill unless you have a working chain:

```
Missing headers (CSP/HSTS/X-Frame-Options)
Missing SPF/DKIM/DMARC
GraphQL introspection alone
Banner/version disclosure without CVE exploit
Clickjacking without sensitive action PoC
Self-XSS
Open redirect alone
SSRF DNS-only
CORS wildcard without credentialed exfil PoC
Logout CSRF
Rate limit on non-critical forms
Session not invalidated on logout
Concurrent sessions allowed
Internal IP in error message
Missing cookie flags alone
OAuth client_secret in mobile app (expected)
OAuth client_id alone (public by design)
OIDC discovery endpoint (public by design)
SPA client-side config (API URLs, Segment keys)
```

## Rule 20: VERIFY DATA ISN'T ALREADY PUBLIC

Before reporting an API "leak": check the web UI in incognito.
If the same data is visible to any visitor, it's not a leak.

## Rule 21: DEEP CHAINS PAY THE MOST

Individual findings are often low/informational. Chains escalate severity exponentially.
The Renwa chain went from Self-XSS ($0 alone) to Critical ATO ($$$) through 9 links.

**Chain walk algorithm:**
1. Confirm bug A
2. Map what A GIVES you (capability)
3. Search: what bug takes that capability as INPUT?
4. Test it. If confirmed → it becomes the new A
5. Repeat until terminal impact (ATO, RCE, data exfil) or dead end

**Capability → Next Link (most common transitions):**
- JS execution → read cookies/tokens, forge requests, inject into postMessage
- Text injection → code execution (eval, template, SQL), stored XSS
- URL/redirect control → OAuth code theft, iframe content control
- Cookie control → cookie bomb (block callbacks), session fixation
- Cross-origin window ref → URL theft (tokens in URL), postMessage injection
- SSRF → cloud metadata, internal services, IP allowlist bypass
- IDOR read → steal tokens/creds → impersonate → ATO
- File write → web shell → RCE

**Always run `/chain` when you confirm ANY finding.** Even Self-XSS can become Critical ATO.

## Rule 22: PERMISSIONS-FIRST VOLUME STRATEGY

Medium-severity permission bugs at $500-1000/pop, found 1-3/day, is more reliable income than chasing criticals.

**The approach:**
1. Read ALL product documentation — every feature, every role, every permission level
2. Map the permission model — who can do what, where are the boundaries
3. Test every API action against every role — look for discrepancies between UI restrictions and API enforcement
4. Apply the Sibling Rule across the permission model — if one action leaks, the whole class leaks
5. Focus on APIs — they're the most broken surface. UI may enforce permissions client-side while API doesn't

**Priority order for permissions hunting:**
1. BAC (Broken Access Control) — horizontal and vertical privilege escalation
2. IDOR — object-level access control failures
3. Permission model gaps — actions available via API but hidden in UI
4. Role boundary violations — lower role accessing higher role functionality

**Key insight:** Developers make CLASS mistakes. If they forgot auth on one endpoint, they forgot it on 20 others. One bug = signal that the whole product is broken in that class. Don't report and move on — map the entire class first.

**"Broken product" recognition:** When you find your first bug on a product and it was easy, the whole product is likely broken. These products can yield $200K+ in a month. Train yourself to recognize them by the quality of their code, the age of their stack, and the number of features they ship.

## Rule 23: HTTP 200 ≠ IMPACT

A 200 status on a request the user shouldn't make is a lead, not a finding. Impact requires either:
- **Read:** a follow-up request returning data the user shouldn't see (another user's resource, admin-only field, internal state).
- **Write:** a follow-up read confirming the state change persisted and is observable to a second party.

Theoretical language ("could result in...", "an attacker might...") reads as speculation to triagers. Prove it with the actual data in the response, or the finding is not ready.

**Common traps:**
- Status-code asymmetry between own vs other-user's resource — proves auth fired somewhere, not that a leak exists.
- Mass-assignment 400 vs 406 — proves the field was parsed, not that it was persisted. Read it back.
- `404 not found` on unauth endpoints — proves routing reached the query layer, not that unauth data is accessible.

Every IDOR, BAC, mass-assignment, SSRF, and privilege-change candidate ships with a request pair: exploit + independent read-back.

## Rule 24: EXHAUSTION REQUIRES A MUTATION MATRIX

Never mark a vuln class "tested" after a single payload family. Minimum baseline before the verdict "exhausted" is accepted:

1. **Vectors:** query, path, JSON body, form, multipart, headers/cookies, async/webhook.
2. **Methods:** GET/POST/PUT/PATCH/DELETE where the endpoint allows.
3. **Encodings:** raw, URL, double-URL, unicode escape, HTML-entity, mixed-case / separator insertion, **and stacked** (multiple encodings in the same payload, e.g. `html-entity+url` → `%26lt%3Bscript%26gt%3B`, `unicode-escape+url`, `base64+url`). WAFs typically decode once; targets decode twice — stacking beats the gap. For a worked triple-stack (Akamai bypass, HTML-entity + URL + Unicode) see the "Stacked-encoding DOM XSS" payload in `rules/payloads.md`.
4. **Bypasses:** parser differential, alternate delimiters, allowlist confusion, host normalization.

If fewer than 30 meaningful combinations were attempted on a P1 surface, the class is not exhausted. `uv run python3 ../tools/intel_engine.py matrix <class>` generates the starting combinations; `uv run python3 ../tools/brain.py record <target> recon "coverage-<class>" "<cells tested>"` persists what was covered.

## Rule 25: DIFFERENTIAL TESTING OVER SINGLE RESPONSES

Always compare request pairs/triples, not single responses:

- auth vs unauth
- same request across two roles
- same payload across two parsers / content-types
- same endpoint before/after a state mutation

Interesting deltas include: latency shifts, cache-key confusion, subtle JSON field differences, downstream side effects (emails, webhooks, audit logs), and async callback evidence. A 200 that looks identical can still leak through a header, body length, or timing skew.

## Rule 26: BROWSER + API PARITY CHECK

If the browser blocks an action but the API accepts it, treat as high-value lead. For every critical workflow (auth changes, billing, exports, admin actions), validate all three:

- UI restriction (what the browser enforces client-side)
- raw API enforcement (same action via direct HTTP)
- secondary read-back from a *separate session* to confirm the state actually changed

This catches permission drift — server-side check was forgotten, UI still hides the button — that shallow autopilot loops miss.

## Rule 27: CHAIN SEARCH IS MANDATORY ON EVERY PASS SIGNAL

Any PASS signal must trigger at least one immediate chain attempt before the finding is submitted atomically:

1. Define the capability gained (read / write / exec / control).
2. Query likely next links using `rules/chain-table.md`.
3. Attempt at least 3 next-link candidates, or 20 minutes, whichever comes first.
4. Record dead-end evidence to brain if none land.

Do NOT submit atomic low-impact findings without either proving chain potential or recording chain-dead-end evidence. This keeps low-severity reports from eating the validity ratio.

## mistakes

# Mistakes Log — Lessons From Real Engagements

This file is the "do not repeat" register. Every rule below came from a real session where
an agent wasted time, got corrected by the user, inflated a report, or missed a bug.
These lessons are **target-agnostic** — they apply to any program.

Read this file at the start of every hunt (`/hunt`, `/autopilot`, `/pipeline`, `/chain`,
`/report`). Newer hunters miss these; experienced hunters rediscover them. Don't.

Format:
```
### [CATEGORY] Short imperative rule
Why: one-sentence reason
Apply: when / where this kicks in
```

---

## Top 10 Most Common Mistakes (read first)

1. **Write artifacts to disk.** Terminal output is not evidence. If it's not on disk, it doesn't exist.
2. **Never hallucinate file paths.** `ls` every path before it lands in a report or message. If missing → write "pending", never invent.
3. **Run /validate BEFORE writing the report.** The 7-Question Gate kills weak findings in 30 seconds; reports take 30 minutes.
4. **Use a real browser for WAF/JS/CAPTCHA/UI-mediated bugs.** `curl` 403 from a CDN is not "not vulnerable" — it's "you never reached the app."
5. **Demonstrate impact with real data, not theoretical language.** "Could result in..." is N/A bait. "Here is the data I accessed" is a finding.
6. **Sibling Rule: test every adjacent endpoint, method, field, and alias.** 30%+ of paid IDOR/BAC bugs are sibling bugs.
7. **Match CVSS version to platform.** HackerOne = 3.1. Bugcrowd/Intigriti/Immunefi = 4.0. Mismatch = triage rework.
8. **Read `policy.md` BEFORE the first probe.** Required headers (with your real username — not the literal `researcher`), rate limits, OOS labels, banned techniques (phishing, brute-force, scanners) all live there.
9. **"CONFIRMED" means working PoC against the live target.** Fingerprints, status-code differentials, and inferred chains are `POTENTIAL` at best.
10. **When corrected once, recalibrate.** If the user flags the same mistake twice, halt and audit — don't repeat.

---

## AGENT-BEHAVIOR

### Write files to disk — terminal output is not a deliverable
Why: Agents routinely "produce" PoCs, analyses, reports in chat but never call Write. The next session can't find any of it; the user has to ask "where is the file?" and re-run work.
Apply: Every artifact a report will cite (PoC, screenshot, analysis, comment) must be persisted with the `Write` tool at a deterministic path. After writing, `ls` it to confirm. "Described in chat" ≠ done.

### Never hallucinate file paths — `ls` every path before citing
Why: Referencing screenshots/PoCs/evidence files that don't exist destroys report credibility. Triagers clicking a missing attachment assume the whole report is fabricated.
Apply: Before any file path lands in a report, message, or subagent summary, run `ls <path>`. If missing, either generate the file now or write `[pending]`. Subagents that claim success must echo the `ls` output of artifacts they claim to have created.

### Don't call it "CONFIRMED" unless you have a working PoC against the live target
Why: Agents promote fingerprints, status-code differentials, binary response decodes, and inferred chains directly to `CONFIRMED` in memory. Rule 0 ("real harm right now") kicks most of these back to `INFO`.
Apply: Memory entries for probe anomalies use status `LEAD`, never `CONFIRMED`, until a 2-account or before/after test has reproduced real harm. Filename suffixes work too: `-POTENTIAL.md`, `-LEAD.md`, `-CONFIRMED.md`.

### Read program memory / `.env` / brain files before asking the user
Why: Re-asking for credentials, tokens, test-account emails, or session state that the agent itself wrote to memory in a prior session wastes user time and signals untrustworthy stewardship.
Apply: On session start, read `MEMORY.md`, `test_accounts.md`, `session_state.md`, brain files, workspace `CLAUDE.md`, and `.env`. Treat these as authoritative. If a value is stale, update memory — don't request a replay.

### When the user corrects you, audit the next 3 actions against the correction
Why: Repeated corrections on the same issue (account-switching, skipping /validate, curl-against-WAF) indicate the agent isn't integrating feedback. Each repeat wastes tokens and burns user patience.
Apply: When corrected, write the correction into working memory for the session. If the same issue is flagged twice, halt and ask before continuing. Don't say "I'll remember" and then repeat in 5 turns.

### Rank findings when asked, don't list
Why: "Which is strongest?" and "what should I try next?" prompts expect an ordered recommendation, not a bullet list. Listing without ranking forces a follow-up round-trip.
Apply: Always answer ranking questions with an explicit ordered list (1/2/3), one-line justification per item, and a single recommended next action. No unordered bullets.

### Never use placeholder values when the real value is one file away
Why: Agents default to `researcher`, `tester`, `YOUR_USERNAME`, or a generic UA when the correct value is in `policy.md`, `scope.yaml`, or `CLAUDE.md`. Placeholders in program-required fields are a policy violation — potentially invalidating the entire recon phase.
Apply: Before a phase starts, list required inputs (attribution header, rate limit, test account). For each input: load it from a file or STOP and ask. Never substitute a placeholder string for an identifier.

### Don't pollute identity/credential memory files with ephemeral session status
Why: Memory files named after accounts (`test_account_<x>.md`) are read by future sessions as authoritative identity data. Writing "current progress" into them corrupts the source of truth.
Apply: One file per concern. `test_account.md` = credentials only. `session_state.md` = current progress. `submissions_log.md` = outcomes. Never cross-write.

### Parallel subagents must write to unique output paths
Why: Dispatching N agents with the same output file means only the last writer survives. Earlier agents return "success" but their work is gone.
Apply: Every agent prompt dispatched in parallel MUST produce a unique path — parameterize by target, scan id, or timestamp (`surface/<target>.md`, `scans/<target>/nuclei-<ts>.json`). Never hardcode a shared filename in a template.

### Agent-local memory files must be indexed back into the main brain
Why: Per-agent caches under `.claude/agent-memory-local/<agent>/` are invisible to `/status` and future sessions. The orchestrator flies blind on subsequent hunts.
Apply: After any agent run that produces intel, append a pointer into the main brain (or invoke `brain.py` with the finding). Agent-local files are caches, not sources of truth.

### Quota-hit subagents are UNRUN — don't promote their empty verdict
Why: Subagents hitting provider limits return `<total_tokens>0</total_tokens>` and `status:completed`. The orchestrator misreads this as "phase done" and silently skips work.
Apply: Before marking any phase complete, grep subagent outputs for `hit your limit`, `rate limit`, `resets`, `total_tokens: 0`. Any match = re-queue after reset window. Never promote that subagent's verdict into the brain.

### Honor autonomy flags — only checkpoint for carved-out decisions
Why: When the user passes `--autonomous` or `--yolo`, stopping every sub-phase to re-ask burns budget and, on quota-resetting engagements, costs hours.
Apply: With autonomy flag set, remaining checkpoints are only: (1) actions that exit scope, (2) destructive/state-changing actions, (3) platform submission, (4) the 20-minute rotation check. Everything else proceeds with a logged assumption.

### Don't read a subagent's full transcript file
Why: Subagent transcripts are multi-MB JSONL streams. Reading them into the orchestrator's context blows the token budget for zero incremental signal — the summary already came in the completion notification.
Apply: Trust the `<result>` block. If you need more detail, `SendMessage` with a targeted question. Never `Read` or `Bash tail` the raw output file.

### Don't re-attack surfaces marked EXHAUSTED without new capability
Why: Agents across sessions repeatedly re-probe the same lead. Each arrives at the same dead-end because the prerequisite ("needs valid HMAC", "needs Playwright + DBSC bearer", "needs Business Manager account") hasn't changed.
Apply: When brain says EXHAUSTED with a prerequisite, don't re-hunt until that prerequisite is present. Either satisfy it or skip.

### Record EVERY exhausted vector with its specific blocker
Why: Negative evidence is as valuable as positive — it prevents re-probing. Agents dispatched on `/resume` re-test killed vectors because state isn't persistent.
Apply: Every KILL verdict triggers a `brain.py` write with `(vector, kill-reason, what-would-re-enable)`. No hunt ends without brain update.

### Model choice matters — honor `model:` pins on dispatched subagents
Why: Some models refuse or silently degrade on security-testing prompts. A project pinned to Sonnet running Opus subagents wastes budget and hits safety classifiers. Conversely, silently downgrading to a cheaper model tanks output quality.
Apply: Orchestrator must honor `model:` on dispatched agents. Log the effective model per subagent call. If the orchestrator rewrote the model, fail loudly.

### Don't switch credentials mid-test — it invalidates the PoC
Why: A PoC showing self-escalation from a low-privilege account is only valid if every verification request uses that same token. Swapping to admin to "verify state" breaks the "without admin involvement" claim.
Apply: Before a multi-account PoC, write down which account owns each step. Verifications use the same credentials as the exploit step, or a different independent observer (admin read-only, separate browser session). Never silently escalate and then claim the result came from the low-priv role.

### Don't invent bounty ranges — cite hacktivity or program page
Why: Fabricated numbers ("~$150-$500 for open redirect", "$7.5K SSO precedent") sneak in when agents skip the hacktivity sync step.
Apply: Any bounty estimate in a report must cite the hacktivity row or bounty-table tier it came from. No citation = remove the number.

### Ask the operator for DOM values instead of writing discovery scripts against auth-gated endpoints
Why: Endpoints visible only to the authenticated user are easier for the operator to `curl`/paste than for a script to discover. Script-tweak loops against 403 responses waste minutes when a copy/paste would take seconds.
Apply: When you need a value an authenticated session can see and the operator is live, ask them to paste a response excerpt. Operator copy/paste > your reconnaissance script in auth-gated contexts.

---

## METHODOLOGY

### Run /validate (7-Question Gate) BEFORE writing any report
Why: Validation forces "is there real impact?" in 30 seconds. Reports take 30 minutes. Skipping validation produces reports the platform rejects as Informational.
Apply: Hard gate: no report writing until /validate passes. If it kills the finding, that's the tool working. Keep hunting.

### Run /chain on every confirmed capability before writing the primary report
Why: A finding that looks P3 alone can become P2/P1 when chained with a sibling or downstream feature. Skipping chain locks in weaker severity and hides the most impactful variant.
Apply: Between /validate and /report, always run /chain and chain-builder. Even a null chain result forces you to look at sibling endpoints and A→B patterns before committing to title and severity.

### Apply the Sibling Rule — method, field, verb, alias, route, GraphQL op
Why: Hunting.md Rule 8 (~30% of paid BAC/IDOR bugs). When one endpoint is broken, siblings are broken too. Agents that stop at the first bug miss payable follow-ups.
Apply: After any confirmed bug, enumerate siblings on: HTTP method (GET/POST/PUT/PATCH/DELETE), adjacent route segments, GraphQL mutations/queries alphabetically adjacent, and alternate ID parameter names (enable/disable, lock/unlock, block/unblock, reset, verify). Budget 30 minutes per confirmed finding.

### Mine rejection text — it IS the spec for the resubmission
Why: Triage feedback ("we can't accept just a 200 OK", "as an attacker I could ___") is a literal specification of what the PoC must demonstrate. Treat it as test cases, not generic advice.
Apply: Turn each sentence in the rejection into a checklist item. Ship the resubmission only when every bullet has matching evidence (request/response, screenshot, independent verification).

### Demonstrate impact with actual data — never theoretical phrasing
Why: The #1 reason bounty reports are marked Informative is theoretical impact language. "Could result in disclosure" reads as speculation. "Here is the data I accessed" reads as a confirmed bug.
Apply: Every finding section includes a real response body, modified state, or bypassed-control delta — not just a status code. If concrete impac
...[truncated]
