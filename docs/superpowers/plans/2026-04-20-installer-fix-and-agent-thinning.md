# Installer Fix + Agent Thinning Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Unblock `uv build` / `uvx pentest-agents install` (currently 100% broken), add CI so it stays unblocked, and consolidate duplicative agents so maintenance stops drifting.

**Architecture:** Four phases: (1) fix the ghost `.claude/commands` path in `pyproject.toml` that breaks every wheel build; (2) add minimum CI so a missing path can't silently break the install path again; (3) stop tracking `cost-tracking.json` (runtime state leaking into git); (4) merge three near-duplicate XSS agents into one, delete the unused escalator agent, and reconcile README↔CLAUDE.md count drift.

**Tech Stack:** Python 3.10+, hatchling, uv, pytest, GitHub Actions

**Priority:** Task 1 is the unlock — 15 minutes to make `uv build` work. Everything else is hygiene, batchable.

---

## File Structure

- `pyproject.toml` — remove ghost path, replace with correct `.claude/skills` path
- `.github/workflows/ci.yml` — new; runs `uv build` + existing installer tests on push
- `.gitignore` — add `cost-tracking.json`
- `.claude/agents/xss-hunter.md` — new; merged reflected/stored/DOM prompt with subtype routing
- `.claude/agents/xss-reflected.md`, `xss-stored.md`, `xss-dom.md`, `escalator.md` — delete
- `tools/scaffold.py` — update web-app template agent list (three XSS → one)
- `README.md` — update agent count (50 → 47), command count (27 → 26), H1 Weakness Specialists list, Meta/Validation list, badge
- `CLAUDE.md` — update any count references if found

---

## Task 1: Fix the broken wheel build

**Files:**
- Modify: `pyproject.toml:46-55`

Root cause: `[tool.hatch.build.targets.wheel.force-include]` references `.claude/commands`, which was removed in commit `3c3dc0c` ("migrate commands to skills, move MCP to .mcp.json"). Hatchling fails with `FileNotFoundError: Forced include not found: .claude/commands` on every wheel build. `.claude/skills/` exists and holds the 26 slash-command skills that replaced the commands folder — include that instead.

- [ ] **Step 1: Reproduce the failure**

Run: `uv build --wheel`

Expected: FAIL with:
```
FileNotFoundError: Forced include not found: /root/Tools/pentest-agents-suite/pentest-agents/.claude/commands
```

- [ ] **Step 2: Update pyproject.toml**

In `pyproject.toml` replace the `[tool.hatch.build.targets.wheel.force-include]` block (lines 46-55) with:

```toml
[tool.hatch.build.targets.wheel.force-include]
# Ship data alongside the installer so `pipx install pentest-agents` works
# standalone without a git clone.
".claude/agents" = "pentest_agents_data/agents"
".claude/skills" = "pentest_agents_data/claude_skills"
"skills" = "pentest_agents_data/skills"
"rules" = "pentest_agents_data/rules"
"docs/payloads.md" = "pentest_agents_data/payloads.md"
"mcp-bounty-server" = "pentest_agents_data/mcp-bounty-server"
"mcp-writeup-server" = "pentest_agents_data/mcp-writeup-server"
```

Notes:
- `.claude/commands` is gone; `.claude/skills/` replaces it (26 slash-command skills).
- The destination key `claude_skills` is distinct from the existing top-level `skills` key so they don't collide inside the wheel.

- [ ] **Step 3: Run build to confirm fix**

Run: `uv build --wheel`

Expected: PASS — wheel written to `dist/pentest_agents-0.1.0-py3-none-any.whl`, no errors.

- [ ] **Step 4: Verify wheel contents**

Run: `unzip -l dist/pentest_agents-0.1.0-py3-none-any.whl | grep pentest_agents_data | head -20`

Expected: output shows `pentest_agents_data/agents/`, `pentest_agents_data/claude_skills/`, `pentest_agents_data/skills/`, `pentest_agents_data/rules/`, `pentest_agents_data/mcp-bounty-server/`, `pentest_agents_data/mcp-writeup-server/` entries.

- [ ] **Step 5: End-to-end install test**

Run:
```bash
uv tool install dist/pentest_agents-0.1.0-py3-none-any.whl --force
pentest-agents --help
```

Expected: help text prints with subcommands (install, list, uninstall, verify); no import errors; no `FileNotFoundError`.

- [ ] **Step 6: Commit**

```bash
git add pyproject.toml
git commit -m "fix(build): remove ghost .claude/commands force-include

Commands were migrated to skills in 3c3dc0c but pyproject.toml still
pointed at the deleted directory, causing every wheel build to fail
with FileNotFoundError. Replace with .claude/skills (the actual
location) so uv build and pipx install both work."
```

---

## Task 2: Add CI so this can't regress silently

**Files:**
- Create: `.github/workflows/ci.yml`

No CI exists. A missing force-include went undetected until someone tried to install the package. Add a minimum workflow that builds the wheel and runs the existing `tools/installer/tests/test_roundtrip.py` on every push.

- [ ] **Step 1: Look up current action SHAs**

Run:
```bash
gh api repos/actions/checkout/git/refs/tags/v4.2.2 --jq .object.sha
gh api repos/astral-sh/setup-uv/git/refs/tags/v5.4.1 --jq .object.sha
```

Record both SHAs. If `v5.4.1` of setup-uv doesn't exist, use the latest v5 tag (check `gh release list --repo astral-sh/setup-uv`). Pin to SHA with the version as a comment per global standards.

- [ ] **Step 2: Write the workflow**

Write `.github/workflows/ci.yml`:

```yaml
name: ci
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  build-and-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<CHECKOUT_SHA>  # v4.2.2
        with:
          persist-credentials: false
      - uses: astral-sh/setup-uv@<SETUP_UV_SHA>  # v5.4.1
        with:
          python-version: "3.13"
      - name: Build wheel
        run: uv build --wheel
      - name: Run installer roundtrip tests
        run: uv run --with pytest pytest tools/installer/tests -v
      - name: Smoke-test installed CLI
        run: |
          uv tool install dist/pentest_agents-*.whl --force
          pentest-agents --help
          pentest-agents list
```

Replace `<CHECKOUT_SHA>` and `<SETUP_UV_SHA>` with values from Step 1.

- [ ] **Step 3: Lint the workflow locally**

Run: `actionlint .github/workflows/ci.yml` (if `actionlint` unavailable, skip this step).

Expected: no output (no errors).

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/ci.yml
git commit -m "ci: run uv build + installer tests on push

Catches regressions like the ghost .claude/commands force-include
that broke the wheel build undetected for weeks."
```

---

## Task 3: Stop tracking cost-tracking.json

**Files:**
- Modify: `.gitignore`
- Delete from index: `cost-tracking.json`

`cost-tracking.json` is session-scoped runtime state written by the SubagentStop hook. It's 28KB and growing, checked in and pushed to main on every session. Historical entries have no value after the session ends.

- [ ] **Step 1: Check the current state of the file**

Run:
```bash
ls -la cost-tracking.json
git log --oneline -- cost-tracking.json | head -5
```

Expected: file exists, has multiple historical commits. Confirms it's being tracked when it shouldn't be.

- [ ] **Step 2: Untrack and ignore**

Run:
```bash
git rm --cached cost-tracking.json
echo "cost-tracking.json" >> .gitignore
```

- [ ] **Step 3: Confirm ignore is active**

Run: `git check-ignore -v cost-tracking.json`

Expected: `.gitignore:<N>:cost-tracking.json  cost-tracking.json`

- [ ] **Step 4: Commit**

```bash
git add .gitignore cost-tracking.json
git commit -m "chore: stop tracking cost-tracking.json

Runtime session state from the SubagentStop hook. Grows every session,
zero value in git history."
```

---

## Task 4: Merge XSS agents (reflected + stored + DOM → xss-hunter)

**Files:**
- Create: `.claude/agents/xss-hunter.md`
- Delete: `.claude/agents/xss-reflected.md`
- Delete: `.claude/agents/xss-stored.md`
- Delete: `.claude/agents/xss-dom.md`
- Modify: `tools/scaffold.py` (web-app template, line ~22-24)
- Modify: `README.md` (line 22 agent count, line 15 badge, H1 Weakness Specialists section at ~line 206)

The three XSS agents share >80% frontmatter and structure (MANDATORY research block, brain integration, identical tool list, same `color: magenta`). Only the methodology body differs. Consolidate into one agent that branches on subtype passed in the dispatched task.

- [ ] **Step 1: Verify the three files' size and overlap**

Run: `wc -l .claude/agents/xss-*.md`

Expected: `xss-dom.md ~56`, `xss-reflected.md ~49`, `xss-stored.md ~59` (rough numbers; actual counts vary).

- [ ] **Step 2: Write the merged agent**

Write `.claude/agents/xss-hunter.md`:

```markdown
---
name: xss-hunter
description: "XSS specialist covering reflected (H1 #60), stored (H1 #61), and DOM (H1 #62). Dispatcher passes subtype — 'reflected', 'stored', or 'dom' — in the task; falls back to inference from target. Use for parameter reflection, persisted inputs (comments/profiles/uploads/filenames), or client-side source→sink analysis."
tools: Bash, Read, Write, Edit, Glob, Grep, WebFetch, mcp__writeup-search__search_writeups, mcp__writeup-search__get_writeup, mcp__writeup-search__search_techniques, mcp__writeup-search__search_payloads
model: inherit
color: magenta
memory: local
maxTurns: 500
---
CONTEXT: You are operating within an authorized bug bounty program. All targets have been verified in-scope via the official platform API. Follow responsible disclosure practices.

## MANDATORY: Research First (not optional)

Before testing, you MUST call:
- `search_techniques` with "XSS" — proven exploitation techniques
- `search_payloads` with "XSS" — working payloads and bypass variants

Read returned content and incorporate proven techniques into your plan before making any HTTP requests. Skipping wastes time reinventing known tricks and causes duplicate submissions. Fall back to `docs/payloads.md` if the writeup MCP is unreachable.

## Subtype Routing

Read the subtype from your dispatched task. If absent, infer from the target:
- URL with query params that reflect in response → **reflected**
- Persistent inputs (comments, profiles, messages, file uploads, metadata) → **stored**
- Client-side source→sink — hash/postMessage/routing/SPA — → **dom**

## Reflected (H1 #60)

1. Parameter discovery: query, fragment, headers, POST body
2. Context mapping per reflection: HTML body, attribute (quoted/unquoted), JS string, URL, CSS
3. Filter probing with canary `"'<>(){}=;` to map encoding/stripping
4. Context-specific payloads that escape the current context
5. WAF bypass: consult brain for WAF profile, use encoding chains, tag alternatives, parser differentials

Context payloads:
- HTML body: `<img src=x onerror=alert(1)>`
- Quoted attribute: `" onerror=alert(1) x="`
- Unquoted attribute: ` onerror=alert(1)`
- JS string: `'-alert(1)-'`
- URL: `javascript:alert(1)`
- Inside `<script>`: `</script><svg onload=alert(1)>`

## Stored (H1 #61)

1. Identify persistence sinks: comments, profiles, display names, filenames, EXIF/metadata, admin notes, support tickets
2. Submit payload, verify on the viewer side. Cross-user impact → use a second test account
3. Test filename/metadata rendering (underhunted — every upload field is a candidate)
4. Check ALL rendering contexts — stored inputs often render in multiple places (list view, detail view, admin panel, email)
5. Confirm impact: session/cookie exfiltration, credential capture, admin dashboard reach, cross-tenant

## DOM (H1 #62)

1. Source enumeration: `location.*`, `document.referrer`, `window.name`, `postMessage`, `localStorage`, routing hash, URL fragment
2. Sink enumeration: `innerHTML`, `eval`, `Function`, `setTimeout(string)`, `document.write`, `.src`, `.href = javascript:`, `.outerHTML`
3. Trace source→sink through JS bundle — use `js-analyzer` for minified bundles
4. postMessage handlers: look for missing `event.origin` checks
5. Client-side routing: SPA hash params, Angular/React URL handlers, Vue router
6. PoC in a real browser — dispatch `browser-agent` or `browser-verifier` for live verification

## Output

Report under the correct H1 weakness:
- Reflected → "Cross-site Scripting (XSS) - Reflected" (#60)
- Stored → "Cross-site Scripting (XSS) - Stored" (#61)
- DOM → "Cross-site Scripting (XSS) - DOM" (#62)

Write a working PoC HTML file to disk. For DOM-based, include the source→sink chain in the report.

## Brain Integration

Before starting, read brain briefings for EXHAUSTED vectors — skip them. Focus on ACTIVE leads.
After completing, label every finding CONFIRMED, POTENTIAL, or EXHAUSTED with attempt counts and failure reasons.
```

- [ ] **Step 3: Delete the three old agents**

Run:
```bash
git rm .claude/agents/xss-reflected.md .claude/agents/xss-stored.md .claude/agents/xss-dom.md
```

- [ ] **Step 4: Update tools/scaffold.py**

Run: `grep -n "xss-" tools/scaffold.py`

For each match, replace the three adjacent entries `"xss-reflected", "xss-stored", "xss-dom"` with a single `"xss-hunter"`. Do not duplicate — if any template already has only one of the three listed, still reduce to a single `xss-hunter`.

Verify with:
```bash
grep -c "xss-reflected\|xss-stored\|xss-dom" tools/scaffold.py   # expect: 0
grep -c "xss-hunter" tools/scaffold.py                           # expect: 1 per template that has XSS
```

- [ ] **Step 5: Update README.md**

Apply these edits (this task drops 50 → 48; Task 5 later drops 48 → 47):

- Line 15 (badge): `<img src="https://img.shields.io/badge/agents-50-8957e5" alt="50 agents"/>` → `<img src="https://img.shields.io/badge/agents-48-8957e5" alt="48 agents"/>`
- Line 22 summary line: `50 agents` → `48 agents`
- H1 Weakness Specialists section (search `### H1 Weakness Specialists`):
  - Remove: `xss-reflected (#60), xss-stored (#61), xss-dom (#62),`
  - Add at the start: `xss-hunter (#60/#61/#62),`
  - Section header count: `### H1 Weakness Specialists (18)` → `### H1 Weakness Specialists (16)`

- [ ] **Step 6: Smoke test**

Run:
```bash
ls .claude/agents/xss*.md
```
Expected: `.claude/agents/xss-hunter.md` — exactly one file.

Run:
```bash
uv build --wheel
```
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add .claude/agents/ tools/scaffold.py README.md
git commit -m "refactor(agents): consolidate xss-reflected/stored/dom into xss-hunter

Three agents shared >80% of frontmatter and structure. Single agent
branches on subtype passed in the dispatched task (or inferred from
target). Updates scaffold web-app template, README agent count
(50→48), H1 Weakness Specialists list, and badge."
```

---

## Task 5: Delete escalator agent

**Files:**
- Delete: `.claude/agents/escalator.md`
- Modify: `README.md` (agent count 48 → 47, Meta/Validation count 10 → 9)

Escalator's role is "retry a prior agent's task with high effort." With all agents using `model: inherit` on Opus 4.6 [1M], retrying is already a dispatcher call away — no dedicated agent needed. It's 38 lines, unreferenced outside its own file per grep, and carries its own weight in docs/scaffold maintenance for zero unique capability.

- [ ] **Step 1: Confirm escalator isn't referenced anywhere**

Run:
```bash
grep -rn "escalator" . --include="*.md" --include="*.py" --include="*.yaml" --include="*.toml" --exclude-dir=.venv --exclude-dir=.git --exclude-dir=dist
```

Expected: only `.claude/agents/escalator.md`, `README.md` (inventory), `CLAUDE.md` (if present), and possibly `docs/superpowers/plans/` entries. If any command/skill/script actively invokes `escalator`, STOP — it's not unused. Report the reference.

- [ ] **Step 2: Delete**

```bash
git rm .claude/agents/escalator.md
```

- [ ] **Step 3: Update README.md**

- Line 15 badge: `badge/agents-48-8957e5" alt="48 agents"` → `badge/agents-47-8957e5" alt="47 agents"`
- Line 22 summary line: `48 agents` → `47 agents`
- Meta / Validation section: remove `escalator` from the list
- Section header count: `### Meta / Validation (10)` → `### Meta / Validation (9)`

- [ ] **Step 4: Grep for any lingering references**

Run: `grep -n "escalator" README.md CLAUDE.md tools/scaffold.py`

Expected: no matches. If any remain, remove them.

- [ ] **Step 5: Smoke test**

Run:
```bash
ls .claude/agents/ | wc -l
```
Expected: `47`.

Run: `uv build --wheel`

Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add -A
git commit -m "refactor(agents): remove unused escalator agent

Retry-with-more-effort is a dispatcher concern, not an agent. With
model: inherit on Opus 4.6 [1M], re-invoking the original agent with
a tightened prompt accomplishes the same thing. Net: 48 → 47 agents."
```

---

## Task 6: Reconcile README vs CLAUDE.md command count

**Files:**
- Modify: `README.md`

README.md claims 27 commands; CLAUDE.md and `.claude/skills/` both have 26. README is wrong.

- [ ] **Step 1: Verify authoritative count**

Run: `ls .claude/skills/ | wc -l`

Expected: `26`.

Run: `grep -c "^| \`/" CLAUDE.md`

Expected: `26`.

- [ ] **Step 2: Update README**

In `README.md`:
- Line 22: `27 commands` → `26 commands`
- Section header near `## Commands (27)` → `## Commands (26)`

Run: `grep -n " 27 " README.md; grep -n "Commands (27" README.md`

Expected: after edits, both return no matches.

- [ ] **Step 3: Commit**

```bash
git add README.md
git commit -m "docs: align command count with CLAUDE.md and .claude/skills/

Actual count is 26; README had drifted to 27."
```

---

## Task 7: End-to-end verification

- [ ] **Step 1: Clean rebuild**

Run:
```bash
rm -rf dist .venv
uv sync --all-extras --dev
uv build --wheel
```

Expected: `.whl` in `dist/`, no errors.

- [ ] **Step 2: Installer roundtrip tests**

Run: `uv run pytest tools/installer/tests -v`

Expected: all tests PASS.

- [ ] **Step 3: Install the wheel and exercise CLI**

Run:
```bash
uv tool install dist/pentest_agents-0.1.0-py3-none-any.whl --force
pentest-agents --help
pentest-agents list
```

Expected: help prints with subcommands; `list` returns a detection report without errors.

- [ ] **Step 4: Dry-run install into a tmp project**

Run:
```bash
TMP=$(mktemp -d) && cd "$TMP" && git init -q
pentest-agents install --dry-run --targets all --scope project --project-root "$PWD" --force
```

Expected: plan printed, no errors, shows all agent files (count should reflect 47).

- [ ] **Step 5: Actually install, verify, uninstall**

Run:
```bash
pentest-agents install --targets claude_code --scope project --project-root "$PWD" --force
pentest-agents verify --targets claude_code --scope project --project-root "$PWD"
pentest-agents uninstall --targets claude_code --scope project --project-root "$PWD"
find . -type f -not -path "./.git/*"
```

Expected: install succeeds, verify returns 0, uninstall cleans up, final `find` shows only `.git` and whatever was in the tmp before install.

- [ ] **Step 6: Push**

```bash
git push origin main
```

Expected: CI workflow triggers, completes green.

---

## Summary of changes

| Change | Before | After |
|---|---|---|
| `uv build` | broken (FileNotFoundError) | passes |
| CI | none | build + tests + CLI smoke on every push |
| `cost-tracking.json` | tracked in git | ignored |
| Agents | 50 | 47 (merged 3 XSS → 1, deleted escalator) |
| README command count | 27 | 26 (matches reality) |

**Wall-clock estimate:** Task 1 = 15 min unlock. Full plan = 2-3 hr with verification.

**Not in scope (noted during audit, handle separately):**
- Test coverage: 1 test file covering ~39k lines. Worth adding focused tests for `brain.py`, `scaffold.py`, MCP providers — but that's a bigger rewrite, not a thinning task.
- `correlator` vs `chain-builder` overlap: kept both, different phases (post-hoc cross-finding vs depth-first from one bug). Revisit if usage data shows one is always preferred.
- `mcp-bounty-server/server.py` at 492 lines with no tests. Candidate for next round.
