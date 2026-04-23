# Mistakes Integration Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Route the engagement lessons from `/root/mistakes/*.md` into the pentest-agents toolchain at their natural homes (rules, agent prompts, skill preambles, hooks, vendor-status), replace the 62KB `rules/mistakes.md` monolith with a thin index, and add 5 Claude Code hooks that actively block the enforceable classes of mistakes.

**Architecture:** Hybrid distribute-plus-hooks model. Lessons land at one home each (routed by category), hooks enforce the subset that can be checked programmatically (file-path existence, scope wildcards, required HTTP headers, CVSS version, artifact persistence), and a 4KB `rules/mistakes.md` stays as a provenance map pointing at each lesson's real location.

**Tech Stack:** Python 3.11+ for hook scripts (stdlib only; no new deps), pytest for hook tests, markdown for rules/agents/skills, JSON for `.claude/settings.json`.

---

## File Structure

**New files:**
- `rules/vendor-status.md` — vendor-posture kill-list (Azure patched, Chrome CSP drift, framework fingerprints, cloud hardening table).
- `tools/hooks/__init__.py` — empty marker.
- `tools/hooks/file_path_guard.py` — PreToolUse hook blocking report writes that reference non-existent files.
- `tools/hooks/scope_wildcard_guard.py` — PreToolUse hook using `scope_check.py` to block OOS under multi-wildcard scopes.
- `tools/hooks/policy_header_injector.py` — PreToolUse hook blocking outbound HTTP commands missing required policy headers.
- `tools/hooks/cvss_version_guard.py` — PreToolUse hook blocking CVSS:4.0 in reports when `scope.yaml` platform is HackerOne.
- `tools/hooks/artifact_persistence_check.py` — SubagentStop hook logging claimed-but-missing artifact references.
- `tests/hooks/test_file_path_guard.py`
- `tests/hooks/test_scope_wildcard_guard.py`
- `tests/hooks/test_policy_header_injector.py`
- `tests/hooks/test_cvss_version_guard.py`
- `tests/hooks/test_artifact_persistence_check.py`
- `tests/hooks/fixtures/scope_hackerone.yaml`
- `tests/hooks/fixtures/scope_bugcrowd.yaml`
- `tests/hooks/fixtures/policy_braze.md`

**Modified files:**
- `rules/hunting.md` — append Rules 23–29.
- `rules/never-submit.md` — append 6 bullets.
- `rules/techniques.md` — append 3 techniques.
- `rules/mistakes.md` — truncate 62KB → ~4KB index.
- `.claude/agents/report-writer.md` — add CVSS version, CWE specificity, BEFORE/EXPLOIT/AFTER template, file-path verification requirement.
- `.claude/agents/quality-check.md` — add file-existence checklist.
- `.claude/agents/validator.md` — replace mistakes.md read with pointers to distributed rules.
- `.claude/agents/recon.md` — add resolver-diversity and rate-limit rules.
- `.claude/agents/browser-verifier.md` — add single-instance rule + artifact path convention.
- `.claude/agents/idor-hunter.md`, `xss-reflected.md`, `xss-stored.md`, `xss-dom.md`, `ssrf-hunter.md`, `sqli-hunter.md`, `rce-hunter.md` — inline "HTTP 200 ≠ impact" and credential-state references.
- `.claude/skills/autopilot/SKILL.md` — replace "inject Top 10 block from mistakes.md" with narrow ORCHESTRATION CONSTRAINTS block.
- `.claude/skills/hunt/SKILL.md` — replace mistakes.md read with 3-line preamble.
- `.claude/skills/validate/SKILL.md` — point at distributed rules instead of mistakes.md sections.
- `.claude/skills/report/SKILL.md` — add file-path verification checkpoint.
- `.claude/settings.json` — add 5 hook entries.
- `CLAUDE.md` — rewrite "Mistake Prevention (MANDATORY)" section (lines 46–50).

---

## Task 0: Create feature branch

**Files:**
- N/A (git operation)

- [ ] **Step 1: Create branch from main**

Run:
```bash
cd /root/Tools/pentest-agents-suite/pentest-agents && git checkout -b mistakes-integration
```

Expected: `Switched to a new branch 'mistakes-integration'`

- [ ] **Step 2: Verify clean state**

Run: `git status`
Expected: `On branch mistakes-integration` and `nothing to commit, working tree clean` (the untracked `uv.lock` from the parent status is acceptable).

---

## Task 1: Create rules/vendor-status.md

**Files:**
- Create: `rules/vendor-status.md`

- [ ] **Step 1: Write the file**

```markdown
# Vendor Posture — Patched Bugs & Framework Fingerprints

> Kill-list of patched attack classes, fingerprint signatures for framework detection,
> and cooldown tables for takeover-style bugs. Updated as engagements reveal drift.
> Agents consulting this file: recon, subdomain-takeover, idor-hunter, auth-tester.

## Patched — do not test

| Vector | Patched by | Evidence | First seen |
|---|---|---|---|
| `*.azurewebsites.net` subdomain takeover | Microsoft reserves deprovisioned hostnames | engagements: bookingcom, anduril | 2024 |
| AWS S3 public-bucket default | Block Public Access enabled by default since 2023 | AWS docs + engagements | 2023 |
| GCS uniform bucket-level access | Default for new buckets since 2020 | GCP docs | 2020 |

## Fingerprint signatures

### Keycloak vs Spring Authorization Server
- **Keycloak**: `/realms/<realm>/.well-known/openid-configuration` returns `"issuer":"https://.../realms/<realm>"`, `Set-Cookie: KEYCLOAK_SESSION=`, admin at `/auth/admin/`.
- **Spring Authorization Server**: `/.well-known/openid-configuration` at root, `"issuer"` matches server URL, cookie `JSESSIONID` only.
- Why it matters: exploit payloads differ; running Keycloak CVEs against Spring wastes budget.

### Azure App Service vs static S3 hosting
- Azure: `x-powered-by: ASP.NET`, `Server: Microsoft-IIS/...`, or `x-aspnet-version` header.
- S3: `Server: AmazonS3`, `x-amz-request-id`, `x-amz-id-2`.

## Cooldown table (subdomain takeover unclaimed-name availability)

| Service | Cooldown | Notes |
|---|---|---|
| Azure App Service | Indefinite (names reserved) | Do not test |
| Heroku | Immediate after delete | `herokuapp.com` still viable; check program scope |
| GitHub Pages | Immediate | Test only when dangling CNAME confirmed |
| Fastly | Immediate | Requires CNAME + service config check |
| AWS S3 | Immediate | Test via bucket-name + region |

## Chrome CSP drift

Chrome tightens CSP parsing roughly yearly. Re-check expected vs blocked behavior
on any CSP-related finding:
- `unsafe-inline` with `nonce` — nonce wins (expected).
- `'strict-dynamic'` + legacy `unsafe-inline` — strict-dynamic ignores unsafe-inline on Chrome 83+.
- Scheme-source `https:` without host — allowed but increasingly restricted in extension contexts.

**Source:** Snapchat and Coinmate engagements flagged CSP drift as a false-positive source.
```

- [ ] **Step 2: Verify file written**

Run: `wc -l /root/Tools/pentest-agents-suite/pentest-agents/rules/vendor-status.md`
Expected: roughly 40 lines.

- [ ] **Step 3: Commit**

```bash
cd /root/Tools/pentest-agents-suite/pentest-agents && git add rules/vendor-status.md && git commit -m "feat(rules): add vendor-status kill-list and fingerprint signatures"
```

---

## Task 2: Append Rules 23–29 to rules/hunting.md

**Files:**
- Modify: `rules/hunting.md` (append after last rule)

- [ ] **Step 1: Append new rules block**

Append to `/root/Tools/pentest-agents-suite/pentest-agents/rules/hunting.md`:

```markdown

---

## Rule 23: Probabilistic exploits require N=5–10 runs

**Claim:** An exploit only "works" if it fires reproducibly. LLM injection, timing oracles, and race conditions all return different results across runs.

**Apply:** Before writing any report, run the exploit 5–10 times and record the hit rate. Report the hit rate in the PoC ("fires 9/10 runs"). A 1/10 hit rate is not a finding — it's noise.

**Source:** mistakes-neon.md, mistakes-snapchat.md.

## Rule 24: HTTP 200 alone is not impact

**Claim:** A 200 status code on a request a user shouldn't be able to make proves nothing. Impact requires demonstrating a downstream read (data shows in a response) or write (state changes observable to another user).

**Apply:** Every IDOR/BAC finding must include a follow-up request on the affected resource that returns the data or shows the state change. Status-code asymmetry is a lead, not a finding.

**Source:** mistakes-zendesk.md, mistakes-mpesa.md.

## Rule 25: Token oracle testing requires a variant matrix

**Claim:** A timing or error-message oracle is only credible after testing 8+ variants (format, length, timing, encoding). A single observation of "wrong token takes longer" is selection bias.

**Apply:** For any claimed oracle, test: valid token, invalid token of same length, invalid token of different length, token with wrong charset, empty token, token with encoding tricks. Record timing distribution per variant.

**Source:** mistakes-bookingcom.md.

## Rule 26: Staging parity is not a bug

**Claim:** If a behavior on staging matches production, that is expected behavior — not a vulnerability.

**Apply:** Before submitting anything staging-related, confirm the behavior *differs* from production in a way that impacts real users. Submitting "staging has auth" when prod also has auth is an N/A.

**Source:** mistakes-snapchat.md.

## Rule 27: Third-party takeover — ask the program first

**Claim:** A dangling CNAME pointing at a third-party service is not automatically in scope. Many programs explicitly exclude third-party service takeovers.

**Apply:** Before attempting claim/registration on an unclaimed third-party name, re-read `policy.md` and search for "third party" / "subsidiary" / "external services" clauses. If unclear, message the program before acting.

**Source:** mistakes-robinhood.md, mistakes-bookingcom.md.

## Rule 28: Credential state machine — don't escalate mid-exploit

**Claim:** If an exploit chain starts as user A, it must complete as user A. Swapping to an admin token mid-chain to "make the PoC work" invalidates the finding.

**Apply:** Pick your starting credential before step 1. Every request in the chain uses that credential only. If the exploit requires a second credential, that's a separate chain and needs its own validation.

**Source:** mistakes-23andme.md.

## Rule 29: Time-box each vector at 20 minutes

**Claim:** Sunk-cost thinking on a single vector destroys hourly ROI. If no progress after 20 minutes, the vector is EXHAUSTED — not broken.

**Apply:** Set a 20-minute timer per vector. At expiry, mark the vector EXHAUSTED in `brain.py`, rotate to the next vector. Only return if new intel surfaces.

**Source:** all engagement files (convergence signal for autopilot).
```

- [ ] **Step 2: Verify append**

Run: `grep -c "^## Rule " /root/Tools/pentest-agents-suite/pentest-agents/rules/hunting.md`
Expected: `29` (was 22 before this task, now 22 + 7 = 29). If the count is different, the file had a different baseline — read the last section of `hunting.md` and renumber to continue the sequence.

- [ ] **Step 3: Commit**

```bash
git add rules/hunting.md && git commit -m "feat(rules): add Rules 23-29 covering probabilistic exploits, HTTP 200, token oracles, staging parity, third-party takeover, credential state, time-boxing"
```

---

## Task 3: Append never-submit bullets

**Files:**
- Modify: `rules/never-submit.md` (append before the "Conditionally valid" chain table at the end)

- [ ] **Step 1: Read existing structure**

Run: `cat /root/Tools/pentest-agents-suite/pentest-agents/rules/never-submit.md`

Identify the section boundary: the chain table at the end starts with `| You Have | Chain Needed | Combined Impact |`. Insert the new bullets above that table.

- [ ] **Step 2: Insert bullets above the chain table**

Use the Edit tool to insert these lines immediately before the chain table header:

```markdown
## Engagement-proven never-submits

- **CORS `Access-Control-Allow-Origin: *` without credentials** — theoretical; browsers won't send credentials. Not a finding without a working credentialed-theft PoC.
- **OIDC `.well-known/openid-configuration` discovery endpoints** — informational disclosure of intended-public metadata. Only valuable if chained into an auth bypass.
- **Missing security headers alone** (CSP, HSTS, X-Frame-Options) — informational. Submit only as part of a chain that exploits the missing header.
- **Sourcemap exposure without a working credential** — informational. Extract credentials, prove they authenticate to an in-scope host, then report the chain. The map alone is not a finding.
- **Single-account IDOR** — an ID parameter you can increment is not proof. You need two real accounts (attacker + victim) and a request from the attacker that returns the victim's data.
- **Theoretical chains** — "If an attacker had X, they could do Y." If you don't have X, the chain is hypothetical. Demonstrate X first or don't submit.

```

- [ ] **Step 3: Verify insertion**

Run: `grep -c "^- \*\*" /root/Tools/pentest-agents-suite/pentest-agents/rules/never-submit.md`
Expected: at least 6 additional bullets compared to the previous count.

- [ ] **Step 4: Commit**

```bash
git add rules/never-submit.md && git commit -m "feat(rules): add 6 engagement-proven never-submit entries"
```

---

## Task 4: Append techniques to rules/techniques.md

**Files:**
- Modify: `rules/techniques.md` (append at end)

- [ ] **Step 1: Append techniques**

Append to `/root/Tools/pentest-agents-suite/pentest-agents/rules/techniques.md`:

```markdown

---

## Timing-based SSRF oracle classification

**Pattern:** A parameter-controlled URL fetch returns different response times for different hosts. Classifies SSRF when direct output isn't visible.

**Detection steps:**
1. Establish baseline — 20 requests to a known-reachable external host (`https://example.com`). Record mean + stddev.
2. Send 20 requests to a known-unreachable IP (`10.255.255.1` with a firewall drop). Record mean + stddev.
3. Send 20 requests to the candidate internal host (`169.254.169.254`, `127.0.0.1:80`). Record distribution.
4. Classify: if candidate distribution matches "unreachable", target is SSRF but rejecting; if it matches "reachable", target is SSRF and hitting the internal host.
5. Threshold: >2 stddev separation between reachable and unreachable baselines is required to claim a timing oracle.

**Key insight:** Probabilistic — requires Rule 23 hit-rate measurement. Don't claim a one-off 500ms delay.

**Source:** mistakes-neon.md.

---

## LLM extraction reliability measurement

**Pattern:** Prompt-injection-based data extraction from an LLM-backed feature. Hit rate varies wildly between sessions.

**Detection steps:**
1. Craft the extraction payload. Send it 10 times in fresh sessions (new cookies, cleared context).
2. Record hit rate (how many sessions returned the target data).
3. Report only if hit rate ≥ 50% AND impact is concrete (secret data, another user's content).
4. If hit rate is lower but data is catastrophic, escalate (but disclose hit rate in the report).

**Key insight:** LLM outputs are non-deterministic. A 1/10 extraction is noise; a 10/10 extraction is a bug.

**Source:** mistakes-neon.md.

---

## Framework fingerprint before CVE probing

**Pattern:** Running a CVE for framework X against a target actually running framework Y wastes budget and lights up WAFs.

**Detection steps:**
1. Before probing any framework-specific CVE, collect 5 signals: response headers, cookie names, error page format, `.well-known` endpoints, JS bundle content.
2. Match against `rules/vendor-status.md` fingerprint table.
3. Only probe CVEs that target the confirmed framework. If fingerprint is ambiguous, run a safe probe first (e.g., harmless endpoint that differentiates).

**Key insight:** Confidence in fingerprint drives confidence in CVE applicability. A 3/5 signal match is not enough.

**Source:** mistakes-coinmate.md, mistakes-anduril.md.
```

- [ ] **Step 2: Verify append**

Run: `grep -c "^## " /root/Tools/pentest-agents-suite/pentest-agents/rules/techniques.md`
Expected: at least 3 new `##` headers compared to baseline.

- [ ] **Step 3: Commit**

```bash
git add rules/techniques.md && git commit -m "feat(rules): add SSRF timing, LLM extraction reliability, framework fingerprinting techniques"
```

---

## Task 5: Create hooks package scaffold

**Files:**
- Create: `tools/hooks/__init__.py`
- Create: `tests/hooks/__init__.py`
- Create: `tests/hooks/conftest.py`

- [ ] **Step 1: Create package markers**

```bash
cd /root/Tools/pentest-agents-suite/pentest-agents && mkdir -p tools/hooks tests/hooks tests/hooks/fixtures && touch tools/hooks/__init__.py tests/hooks/__init__.py
```

- [ ] **Step 2: Write conftest.py with shared fixtures**

Create `tests/hooks/conftest.py`:

```python
"""Shared pytest fixtures for hook tests."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest


@pytest.fixture
def fixtures_dir() -> Path:
    return Path(__file__).parent / "fixtures"


@pytest.fixture
def run_hook(tmp_path, monkeypatch):
    """Run a hook script with a given stdin payload. Returns (returncode, stdout, stderr)."""
    import subprocess
    import sys

    def _run(script_path: Path, stdin_payload: dict, cwd: Path | None = None) -> tuple[int, str, str]:
        result = subprocess.run(
            [sys.executable, str(script_path)],
            input=json.dumps(stdin_payload),
            capture_output=True,
            text=True,
            cwd=cwd or tmp_path,
            timeout=5,
        )
        return result.returncode, result.stdout, result.stderr

    return _run
```

- [ ] **Step 3: Write fixture files**

Create `tests/hooks/fixtures/scope_hackerone.yaml`:

```yaml
platform: hackerone
program: test-program
in_scope:
  - "*.target.com"
out_of_scope:
  - "admin.target.com"
  - "legacy.target.com"
required_headers:
  X-HackerOne-Research: "researcher-handle"
  User-Agent: "bb-research/1.0"
```

Create `tests/hooks/fixtures/scope_bugcrowd.yaml`:

```yaml
platform: bugcrowd
program: test-bc
in_scope:
  - "*.bc-target.com"
out_of_scope: []
required_headers:
  X-Bugcrowd-Research: "researcher"
```

Create `tests/hooks/fixtures/policy_braze.md`:

```markdown
# Policy

Required headers:
- X-HackerOne-Research: your-handle
- User-Agent must start with bb-research/

Prohibited:
- DoS, brute force, social engineering
```

- [ ] **Step 4: Commit scaffolding**

```bash
git add tools/hooks/__init__.py tests/hooks/__init__.py tests/hooks/conftest.py tests/hooks/fixtures/ && git commit -m "chore(hooks): scaffold tools/hooks package and test fixtures"
```

---

## Task 6: Build file_path_guard hook (TDD)

**Files:**
- Create: `tests/hooks/test_file_path_guard.py`
- Create: `tools/hooks/file_path_guard.py`

**Purpose:** PreToolUse on Write/Edit of `reports/*`. Parses the new file content for referenced file paths (screenshots, PoCs, evidence). If any path doesn't exist, blocks the write.

- [ ] **Step 1: Write failing tests**

Create `tests/hooks/test_file_path_guard.py`:

```python
"""Tests for file_path_guard hook."""
from __future__ import annotations

from pathlib import Path

HOOK_SCRIPT = Path(__file__).parents[2] / "tools/hooks/file_path_guard.py"


def test_blocks_report_referencing_missing_poc(run_hook, tmp_path):
    report_path = tmp_path / "reports" / "finding.md"
    report_path.parent.mkdir()
    payload = {
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(report_path),
            "content": "PoC at `poc/exploit.html` and screenshot `evidence/1.png`.",
        },
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert "block" in stdout
    assert "poc/exploit.html" in stdout


def test_allows_report_when_referenced_files_exist(run_hook, tmp_path):
    (tmp_path / "poc").mkdir()
    (tmp_path / "poc" / "exploit.html").write_text("<html></html>")
    report_path = tmp_path / "reports" / "finding.md"
    report_path.parent.mkdir()
    payload = {
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(report_path),
            "content": "See PoC at `poc/exploit.html`.",
        },
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_ignores_writes_outside_reports(run_hook, tmp_path):
    target = tmp_path / "notes.md"
    payload = {
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(target),
            "content": "Reference to `poc/missing.html`.",
        },
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_ignores_non_write_tools(run_hook, tmp_path):
    payload = {"tool_name": "Bash", "tool_input": {"command": "echo hi"}}
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_ignores_urls_and_absolute_externals(run_hook, tmp_path):
    report_path = tmp_path / "reports" / "finding.md"
    report_path.parent.mkdir()
    payload = {
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(report_path),
            "content": "External https://example.com/page and /etc/passwd reference.",
        },
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""
```

- [ ] **Step 2: Run tests and verify they fail**

Run: `cd /root/Tools/pentest-agents-suite/pentest-agents && python -m pytest tests/hooks/test_file_path_guard.py -v`
Expected: All 5 tests FAIL with `ModuleNotFoundError` or file-not-found — because `tools/hooks/file_path_guard.py` doesn't exist yet.

- [ ] **Step 3: Implement the hook**

Create `tools/hooks/file_path_guard.py`:

```python
#!/usr/bin/env python3
"""PreToolUse hook blocking report writes that reference missing local files.

Reads a Claude Code PreToolUse payload from stdin. If the tool is Write/Edit and
the target is under `reports/`, scans the new content for local file references
(markdown links, backtick paths) and blocks when any referenced path is missing.

Exit code is always 0 — blocking is signaled via stdout JSON per Claude Code
hook protocol.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

_PATH_RE = re.compile(
    r"`([^`\s]+?\.(?:html|png|jpg|jpeg|gif|svg|mp4|mov|pdf|txt|json|yaml|yml|py|sh|js))`"
    r"|!\[[^\]]*\]\(([^)\s]+?)\)"
    r"|\[[^\]]*\]\(([^)\s]+?\.(?:html|png|jpg|jpeg|gif|svg|mp4|mov|pdf|txt|json))\)"
)


def _extract_paths(content: str) -> list[str]:
    paths: list[str] = []
    for match in _PATH_RE.finditer(content):
        for group in match.groups():
            if group:
                paths.append(group)
    return paths


def _is_local_path(path: str) -> bool:
    if path.startswith(("http://", "https://", "//", "mailto:", "#")):
        return False
    if path.startswith("/") and not path.startswith(("/poc", "/reports", "/evidence", "/recon")):
        return False  # absolute external path
    return True


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0

    tool_name = payload.get("tool_name", "")
    if tool_name not in ("Write", "Edit"):
        return 0

    tool_input = payload.get("tool_input", {})
    target = tool_input.get("file_path", "")
    if "reports/" not in target and not target.endswith("report.md"):
        return 0

    content = tool_input.get("content") or tool_input.get("new_string") or ""
    if not content:
        return 0

    missing: list[str] = []
    cwd = Path.cwd()
    for path in _extract_paths(content):
        if not _is_local_path(path):
            continue
        resolved = (cwd / path).resolve()
        if not resolved.exists():
            missing.append(path)

    if missing:
        sys.stdout.write(json.dumps({
            "decision": "block",
            "reason": f"Report references missing files: {', '.join(missing[:5])}. "
                      "Per CLAUDE.md §NEVER HALLUCINATE FILES, verify each path with `ls` "
                      "before including it in a report. Remove references or create the files.",
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run tests and verify they pass**

Run: `python -m pytest tests/hooks/test_file_path_guard.py -v`
Expected: All 5 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add tests/hooks/test_file_path_guard.py tools/hooks/file_path_guard.py && git commit -m "feat(hooks): add file_path_guard blocking reports with missing artifact references"
```

---

## Task 7: Build scope_wildcard_guard hook (TDD)

**Files:**
- Create: `tests/hooks/test_scope_wildcard_guard.py`
- Create: `tools/hooks/scope_wildcard_guard.py`

**Purpose:** PreToolUse on Bash. Parses `scope.yaml` (both `in_scope` wildcards and `out_of_scope` explicit hosts) and blocks commands targeting OOS hosts under multi-wildcard scopes. Mirrors but extends the existing inline hook in `.claude/settings.json:41-52`.

- [ ] **Step 1: Write failing tests**

Create `tests/hooks/test_scope_wildcard_guard.py`:

```python
"""Tests for scope_wildcard_guard hook."""
from __future__ import annotations

import shutil
from pathlib import Path

HOOK_SCRIPT = Path(__file__).parents[2] / "tools/hooks/scope_wildcard_guard.py"


def test_blocks_explicit_out_of_scope_host(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "curl https://admin.target.com/api"},
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert "block" in stdout
    assert "admin.target.com" in stdout


def test_allows_in_scope_wildcard_match(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "curl https://api.target.com/v1"},
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_blocks_host_outside_any_wildcard(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "curl https://unrelated-site.com/"},
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert "block" in stdout
    assert "unrelated-site.com" in stdout


def test_passthrough_when_no_scope_file(run_hook, tmp_path):
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "curl https://target.com/"},
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_ignores_non_http_commands(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "ls -la"},
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""
```

- [ ] **Step 2: Run tests and verify they fail**

Run: `python -m pytest tests/hooks/test_scope_wildcard_guard.py -v`
Expected: All 5 tests FAIL.

- [ ] **Step 3: Implement the hook**

Create `tools/hooks/scope_wildcard_guard.py`:

```python
#!/usr/bin/env python3
"""PreToolUse hook blocking Bash commands targeting out-of-scope hosts.

Reads a PreToolUse payload from stdin. If the tool is Bash and the command
contains an http(s) URL, parses scope.yaml in cwd and blocks when the URL host:
  1. Appears in out_of_scope (explicit block), OR
  2. Does not match any in_scope wildcard/literal.

Passes through when no scope.yaml exists or the command has no URL.
"""
from __future__ import annotations

import fnmatch
import json
import re
import sys
from pathlib import Path

_URL_RE = re.compile(r"https?://([a-zA-Z0-9][a-zA-Z0-9.\-]*)")


def _parse_scope(scope_path: Path) -> tuple[list[str], list[str]]:
    in_scope: list[str] = []
    out_of_scope: list[str] = []
    section: str | None = None
    for line in scope_path.read_text().splitlines():
        stripped = line.strip()
        if stripped == "in_scope:":
            section = "in"
            continue
        if stripped == "out_of_scope:":
            section = "out"
            continue
        if stripped.startswith("-") and section:
            value = stripped.lstrip("- ").strip().strip('"\'')
            if not value or value == "[]":
                continue
            if section == "in":
                in_scope.append(value)
            elif section == "out":
                out_of_scope.append(value)
        elif stripped and not stripped.startswith("-") and ":" in stripped:
            section = None
    return in_scope, out_of_scope


def _host_matches(host: str, pattern: str) -> bool:
    return fnmatch.fnmatch(host, pattern)


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0

    if payload.get("tool_name") != "Bash":
        return 0

    command = payload.get("tool_input", {}).get("command", "")
    url_match = _URL_RE.search(command)
    if not url_match:
        return 0

    host = url_match.group(1)
    scope_path = Path.cwd() / "scope.yaml"
    if not scope_path.exists():
        return 0

    in_scope, out_of_scope = _parse_scope(scope_path)

    for pattern in out_of_scope:
        if _host_matches(host, pattern):
            sys.stdout.write(json.dumps({
                "decision": "block",
                "reason": f"BLOCKED: {host} matches out_of_scope entry '{pattern}' in scope.yaml",
            }))
            return 0

    if in_scope and not any(_host_matches(host, p) for p in in_scope):
        sys.stdout.write(json.dumps({
            "decision": "block",
            "reason": f"BLOCKED: {host} does not match any in_scope pattern in scope.yaml",
        }))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run tests and verify they pass**

Run: `python -m pytest tests/hooks/test_scope_wildcard_guard.py -v`
Expected: All 5 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add tests/hooks/test_scope_wildcard_guard.py tools/hooks/scope_wildcard_guard.py && git commit -m "feat(hooks): add scope_wildcard_guard enforcing multi-wildcard scope parsing"
```

---

## Task 8: Build policy_header_injector hook (TDD)

**Files:**
- Create: `tests/hooks/test_policy_header_injector.py`
- Create: `tools/hooks/policy_header_injector.py`

**Purpose:** PreToolUse on Bash matching curl/httpx. Reads `scope.yaml` for `required_headers:`. If the command is missing any required header, blocks with the exact `-H` flag to add.

- [ ] **Step 1: Write failing tests**

Create `tests/hooks/test_policy_header_injector.py`:

```python
"""Tests for policy_header_injector hook."""
from __future__ import annotations

import shutil
from pathlib import Path

HOOK_SCRIPT = Path(__file__).parents[2] / "tools/hooks/policy_header_injector.py"


def test_blocks_curl_missing_required_header(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "curl https://api.target.com/v1"},
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert "block" in stdout
    assert "X-HackerOne-Research" in stdout


def test_allows_curl_with_all_required_headers(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    cmd = (
        'curl -H "X-HackerOne-Research: researcher-handle" '
        '-H "User-Agent: bb-research/1.0" https://api.target.com/v1'
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": cmd}}
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_ignores_non_http_tool_commands(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "ls -la"},
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_passthrough_when_no_scope_file(run_hook, tmp_path):
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "curl https://target.com/"},
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_httpx_command_also_checked(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "httpx -l hosts.txt"},
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert "block" in stdout
```

- [ ] **Step 2: Run tests and verify they fail**

Run: `python -m pytest tests/hooks/test_policy_header_injector.py -v`
Expected: All 5 tests FAIL.

- [ ] **Step 3: Implement the hook**

Create `tools/hooks/policy_header_injector.py`:

```python
#!/usr/bin/env python3
"""PreToolUse hook blocking HTTP-sending commands missing required policy headers.

Reads a PreToolUse payload from stdin. If the tool is Bash and the command
starts with a known HTTP-sending binary (curl, httpx, nuclei, ffuf, wget),
parses scope.yaml's required_headers: block and blocks when any required header
is absent from the command string.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

_HTTP_TOOLS = ("curl", "httpx", "nuclei", "ffuf", "wget", "feroxbuster")


def _parse_required_headers(scope_path: Path) -> dict[str, str]:
    headers: dict[str, str] = {}
    in_section = False
    for line in scope_path.read_text().splitlines():
        stripped = line.strip()
        if stripped == "required_headers:":
            in_section = True
            continue
        if in_section:
            if stripped and not line.startswith(" ") and not line.startswith("\t"):
                break
            if ":" in stripped and not stripped.startswith("#"):
                key, _, value = stripped.partition(":")
                headers[key.strip()] = value.strip().strip('"\'')
    return headers


def _command_uses_http(command: str) -> bool:
    tokens = command.strip().split()
    if not tokens:
        return False
    binary = Path(tokens[0]).name
    return binary in _HTTP_TOOLS


def _header_present(command: str, header_name: str) -> bool:
    # Matches: -H "X: ..." or -H 'X: ...' or -H X:...
    pattern = rf"(?:-H|--header)\s+['\"]?{re.escape(header_name)}\s*:"
    return bool(re.search(pattern, command, re.IGNORECASE))


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0

    if payload.get("tool_name") != "Bash":
        return 0

    command = payload.get("tool_input", {}).get("command", "")
    if not _command_uses_http(command):
        return 0

    scope_path = Path.cwd() / "scope.yaml"
    if not scope_path.exists():
        return 0

    required = _parse_required_headers(scope_path)
    if not required:
        return 0

    missing: list[str] = [
        name for name in required if not _header_present(command, name)
    ]
    if missing:
        hints = " ".join(f'-H "{name}: {required[name]}"' for name in missing)
        sys.stdout.write(json.dumps({
            "decision": "block",
            "reason": f"BLOCKED: command missing required policy headers: {', '.join(missing)}. "
                      f"Add: {hints}",
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run tests and verify they pass**

Run: `python -m pytest tests/hooks/test_policy_header_injector.py -v`
Expected: All 5 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add tests/hooks/test_policy_header_injector.py tools/hooks/policy_header_injector.py && git commit -m "feat(hooks): add policy_header_injector enforcing required HTTP headers"
```

---

## Task 9: Build cvss_version_guard hook (TDD)

**Files:**
- Create: `tests/hooks/test_cvss_version_guard.py`
- Create: `tools/hooks/cvss_version_guard.py`

**Purpose:** PreToolUse on Write/Edit. Reads `scope.yaml` for `platform:`. If platform is `hackerone` and the draft contains `CVSS:4.0`, blocks. If platform is any other value and the draft contains `CVSS:3.1`, warns (non-blocking — CVSS 3.1 is still accepted on most platforms).

- [ ] **Step 1: Write failing tests**

Create `tests/hooks/test_cvss_version_guard.py`:

```python
"""Tests for cvss_version_guard hook."""
from __future__ import annotations

import shutil
from pathlib import Path

HOOK_SCRIPT = Path(__file__).parents[2] / "tools/hooks/cvss_version_guard.py"


def test_blocks_cvss_4_on_hackerone(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    report = tmp_path / "reports" / "finding.md"
    report.parent.mkdir()
    payload = {
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(report),
            "content": "Severity: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
        },
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert "block" in stdout
    assert "HackerOne" in stdout


def test_allows_cvss_3_1_on_hackerone(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    report = tmp_path / "reports" / "finding.md"
    report.parent.mkdir()
    payload = {
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(report),
            "content": "Severity: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        },
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_allows_cvss_4_on_bugcrowd(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_bugcrowd.yaml", tmp_path / "scope.yaml")
    report = tmp_path / "reports" / "finding.md"
    report.parent.mkdir()
    payload = {
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(report),
            "content": "Severity: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H",
        },
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_ignores_non_report_writes(run_hook, tmp_path, fixtures_dir):
    shutil.copy(fixtures_dir / "scope_hackerone.yaml", tmp_path / "scope.yaml")
    payload = {
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(tmp_path / "notes.md"),
            "content": "CVSS:4.0 discussion",
        },
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_passthrough_when_no_scope_file(run_hook, tmp_path):
    report = tmp_path / "reports" / "finding.md"
    report.parent.mkdir()
    payload = {
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(report),
            "content": "CVSS:4.0 reference",
        },
    }
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""
```

- [ ] **Step 2: Run tests and verify they fail**

Run: `python -m pytest tests/hooks/test_cvss_version_guard.py -v`
Expected: All 5 tests FAIL.

- [ ] **Step 3: Implement the hook**

Create `tools/hooks/cvss_version_guard.py`:

```python
#!/usr/bin/env python3
"""PreToolUse hook blocking CVSS:4.0 in HackerOne reports.

HackerOne does not support CVSS 4.0. All other platforms accept either version.
This hook blocks Write/Edit to reports/*.md when scope.yaml platform is hackerone
and the content contains a CVSS:4.0 vector.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

_CVSS_4_RE = re.compile(r"CVSS:4\.0/", re.IGNORECASE)
_PLATFORM_RE = re.compile(r"^platform:\s*(.+)$", re.MULTILINE | re.IGNORECASE)


def _platform_from_scope(scope_path: Path) -> str | None:
    if not scope_path.exists():
        return None
    match = _PLATFORM_RE.search(scope_path.read_text())
    return match.group(1).strip().strip('"\'').lower() if match else None


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0

    if payload.get("tool_name") not in ("Write", "Edit"):
        return 0

    target = payload.get("tool_input", {}).get("file_path", "")
    if "reports/" not in target and not target.endswith("report.md"):
        return 0

    content = (
        payload.get("tool_input", {}).get("content")
        or payload.get("tool_input", {}).get("new_string")
        or ""
    )
    if not _CVSS_4_RE.search(content):
        return 0

    platform = _platform_from_scope(Path.cwd() / "scope.yaml")
    if platform == "hackerone":
        sys.stdout.write(json.dumps({
            "decision": "block",
            "reason": "BLOCKED: HackerOne does not support CVSS 4.0. Use CVSS 3.1 instead. "
                      "See CLAUDE.md §CVSS Version Policy.",
        }))
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run tests and verify they pass**

Run: `python -m pytest tests/hooks/test_cvss_version_guard.py -v`
Expected: All 5 tests PASS.

- [ ] **Step 5: Commit**

```bash
git add tests/hooks/test_cvss_version_guard.py tools/hooks/cvss_version_guard.py && git commit -m "feat(hooks): add cvss_version_guard blocking CVSS:4.0 on HackerOne reports"
```

---

## Task 10: Build artifact_persistence_check hook (TDD)

**Files:**
- Create: `tests/hooks/test_artifact_persistence_check.py`
- Create: `tools/hooks/artifact_persistence_check.py`

**Purpose:** SubagentStop. Parses the subagent transcript for "written to X" / "saved at X" / "PoC at X" claims. For each claim, verifies the file exists. Writes a warning to `warnings/artifact-persistence.log` for missing claims. Does NOT block (the subagent is already done) — this surfaces the issue before downstream agents trust the claim.

- [ ] **Step 1: Write failing tests**

Create `tests/hooks/test_artifact_persistence_check.py`:

```python
"""Tests for artifact_persistence_check hook."""
from __future__ import annotations

from pathlib import Path

HOOK_SCRIPT = Path(__file__).parents[2] / "tools/hooks/artifact_persistence_check.py"


def test_warns_when_claimed_file_missing(run_hook, tmp_path):
    payload = {
        "transcript_path": str(tmp_path / "transcript.jsonl"),
    }
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(
        '{"role":"assistant","content":"I have written the report to reports/finding.md"}\n'
    )
    rc, _, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    log = tmp_path / "warnings" / "artifact-persistence.log"
    assert log.exists()
    assert "reports/finding.md" in log.read_text()


def test_no_warning_when_file_exists(run_hook, tmp_path):
    (tmp_path / "reports").mkdir()
    (tmp_path / "reports" / "finding.md").write_text("ok")
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(
        '{"role":"assistant","content":"saved PoC at reports/finding.md"}\n'
    )
    payload = {"transcript_path": str(transcript)}
    rc, _, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    log = tmp_path / "warnings" / "artifact-persistence.log"
    assert not log.exists()


def test_silent_when_no_transcript_path(run_hook, tmp_path):
    payload = {}
    rc, stdout, _ = run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    assert rc == 0
    assert stdout.strip() == ""


def test_multiple_claims_all_checked(run_hook, tmp_path):
    (tmp_path / "poc").mkdir()
    (tmp_path / "poc" / "ok.html").write_text("<html></html>")
    transcript = tmp_path / "transcript.jsonl"
    transcript.write_text(
        '{"role":"assistant","content":"PoC at poc/ok.html and evidence at evidence/missing.png"}\n'
    )
    payload = {"transcript_path": str(transcript)}
    run_hook(HOOK_SCRIPT, payload, cwd=tmp_path)
    log = tmp_path / "warnings" / "artifact-persistence.log"
    assert log.exists()
    text = log.read_text()
    assert "evidence/missing.png" in text
    assert "poc/ok.html" not in text
```

- [ ] **Step 2: Run tests and verify they fail**

Run: `python -m pytest tests/hooks/test_artifact_persistence_check.py -v`
Expected: All 4 tests FAIL.

- [ ] **Step 3: Implement the hook**

Create `tools/hooks/artifact_persistence_check.py`:

```python
#!/usr/bin/env python3
"""SubagentStop hook verifying that files the subagent claimed to write exist.

Parses the subagent transcript for phrases like:
  - "written to <path>"
  - "saved at <path>"
  - "PoC at <path>"
  - "report at <path>"
  - "evidence at <path>"
For each extracted path, checks existence. Missing paths are appended to
warnings/artifact-persistence.log. Non-blocking (subagent has already stopped).
"""
from __future__ import annotations

import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

_CLAIM_RE = re.compile(
    r"(?:written to|saved (?:at|to)|PoC at|report at|evidence at|file at)\s+"
    r"`?([A-Za-z0-9_./\-]+\.(?:md|html|png|jpg|jpeg|gif|svg|mp4|mov|pdf|txt|json|yaml|yml|py|sh|js))`?",
    re.IGNORECASE,
)


def _extract_claims(transcript_path: Path) -> list[str]:
    if not transcript_path.exists():
        return []
    claims: list[str] = []
    for line in transcript_path.read_text().splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        content = entry.get("content", "")
        if isinstance(content, list):
            content = " ".join(
                item.get("text", "") if isinstance(item, dict) else str(item)
                for item in content
            )
        for match in _CLAIM_RE.finditer(content):
            claims.append(match.group(1))
    return claims


def _log_missing(cwd: Path, missing: list[str]) -> None:
    warnings_dir = cwd / "warnings"
    warnings_dir.mkdir(exist_ok=True)
    log_file = warnings_dir / "artifact-persistence.log"
    timestamp = datetime.now(timezone.utc).isoformat()
    with log_file.open("a") as f:
        for path in missing:
            f.write(f"{timestamp}\tMISSING\t{path}\n")


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except json.JSONDecodeError:
        return 0

    transcript_path = payload.get("transcript_path")
    if not transcript_path:
        return 0

    cwd = Path.cwd()
    claims = _extract_claims(Path(transcript_path))
    missing = [path for path in claims if not (cwd / path).exists()]
    if missing:
        _log_missing(cwd, missing)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run tests and verify they pass**

Run: `python -m pytest tests/hooks/test_artifact_persistence_check.py -v`
Expected: All 4 tests PASS.

- [ ] **Step 5: Run the full hooks test suite**

Run: `python -m pytest tests/hooks/ -v`
Expected: 24 tests pass (5 + 5 + 5 + 5 + 4).

- [ ] **Step 6: Commit**

```bash
git add tests/hooks/test_artifact_persistence_check.py tools/hooks/artifact_persistence_check.py && git commit -m "feat(hooks): add artifact_persistence_check logging missing claimed-artifact paths"
```

---

## Task 11: Wire hooks into .claude/settings.json

**Files:**
- Modify: `.claude/settings.json`

- [ ] **Step 1: Back up current settings**

```bash
cp /root/Tools/pentest-agents-suite/pentest-agents/.claude/settings.json /tmp/settings.json.bak
```

- [ ] **Step 2: Update hooks block**

Edit `.claude/settings.json`. Replace the entire `"hooks":` object (lines 6–67 as of this plan's baseline) with:

```json
  "hooks": {
    "SubagentStop": [
      {
        "hooks": [
          { "type": "command", "command": "python3 tools/cost_hook.py", "async": true },
          { "type": "command", "command": "python3 tools/hooks/artifact_persistence_check.py", "async": true }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          { "type": "command", "command": "python3 tools/cost_hook.py", "async": true }
        ]
      }
    ],
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "echo '{\"hookSpecificOutput\":{\"hookEventName\":\"SessionStart\",\"additionalContext\":\"Bug bounty workspace active. Commands: /status /hunt /surface /resume /triage /chain /autopilot. Check scope FIRST.\"}}'",
            "timeout": 5,
            "statusMessage": "Loading bug bounty workspace..."
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "python3 tools/hooks/scope_wildcard_guard.py", "timeout": 3, "statusMessage": "Checking scope..." },
          { "type": "command", "command": "python3 tools/hooks/policy_header_injector.py", "timeout": 3, "statusMessage": "Checking policy headers..." }
        ]
      },
      {
        "matcher": "Write|Edit",
        "hooks": [
          { "type": "command", "command": "python3 tools/hooks/file_path_guard.py", "timeout": 3, "statusMessage": "Verifying referenced files..." },
          { "type": "command", "command": "python3 tools/hooks/cvss_version_guard.py", "timeout": 3, "statusMessage": "Checking CVSS version..." }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "jq -r '.tool_input.command // empty' | { read -r cmd; if echo \"$cmd\" | grep -qE '^(curl|httpx|nuclei|ffuf|nmap|sqlmap|subfinder|katana|feroxbuster|amass|masscan|nikto) '; then python3 tools/cost_hook.py 2>/dev/null; fi; }",
            "timeout": 3,
            "async": true
          }
        ]
      }
    ]
  },
```

Note: the inline PreToolUse scope hook (`jq -r '.tool_input.command'...`) from the baseline is being REPLACED by `scope_wildcard_guard.py`, which handles the same job plus wildcard scopes.

- [ ] **Step 3: Validate JSON**

Run: `python3 -c "import json; json.load(open('.claude/settings.json'))"`
Expected: No output (valid JSON). If there's a `json.decoder.JSONDecodeError`, restore from `/tmp/settings.json.bak` and re-edit.

- [ ] **Step 4: Smoke test each hook with a real payload**

Run each of the following; expected stdout shown:

```bash
cd /tmp && mkdir -p hook-smoke && cd hook-smoke && \
  cp /root/Tools/pentest-agents-suite/pentest-agents/tests/hooks/fixtures/scope_hackerone.yaml scope.yaml

# file_path_guard — should block (reports missing file)
echo '{"tool_name":"Write","tool_input":{"file_path":"reports/x.md","content":"see `poc/missing.html`"}}' \
  | python3 /root/Tools/pentest-agents-suite/pentest-agents/tools/hooks/file_path_guard.py
# expect: {"decision":"block",...}

# scope_wildcard_guard — should block admin.target.com
echo '{"tool_name":"Bash","tool_input":{"command":"curl https://admin.target.com/"}}' \
  | python3 /root/Tools/pentest-agents-suite/pentest-agents/tools/hooks/scope_wildcard_guard.py
# expect: {"decision":"block",...}

# policy_header_injector — should block curl missing X-HackerOne-Research
echo '{"tool_name":"Bash","tool_input":{"command":"curl https://api.target.com/"}}' \
  | python3 /root/Tools/pentest-agents-suite/pentest-agents/tools/hooks/policy_header_injector.py
# expect: {"decision":"block","reason":"... X-HackerOne-Research ..."}

# cvss_version_guard — should block CVSS:4.0 on HackerOne
echo '{"tool_name":"Write","tool_input":{"file_path":"reports/x.md","content":"CVSS:4.0/AV:N/..."}}' \
  | python3 /root/Tools/pentest-agents-suite/pentest-agents/tools/hooks/cvss_version_guard.py
# expect: {"decision":"block",...}
```

All four should print a JSON `decision:block` object.

- [ ] **Step 5: Commit**

```bash
cd /root/Tools/pentest-agents-suite/pentest-agents && git add .claude/settings.json && git commit -m "feat(settings): wire 5 new hooks (scope wildcard, policy headers, file paths, CVSS version, artifact persistence)"
```

---

## Task 12: Update report-writer agent prompt

**Files:**
- Modify: `.claude/agents/report-writer.md`

**Purpose:** Add the REPORTING category rules inline so the agent acts on them without needing to load a 62KB file: CVSS version switch, CWE specificity, BEFORE/EXPLOIT/AFTER template, mandatory file-existence verification.

- [ ] **Step 1: Read current file**

Run: `cat .claude/agents/report-writer.md | head -60`
Identify the location of any existing "Read `rules/mistakes.md` REPORTING section" directive.

- [ ] **Step 2: Replace mistakes.md directive with inline rules**

Use the Edit tool to replace the existing "BEFORE WRITING: Read `rules/mistakes.md` REPORTING section. Common mistakes to avoid: [8 specific mistakes]" block with:

```markdown
**BEFORE WRITING — report quality gates:**

1. **CVSS version** — Read `scope.yaml` `platform:` field. If `hackerone`, use `CVSS:3.1/...`. Any other platform, use `CVSS:4.0/...`. Never mix versions in a single report. (Hook `tools/hooks/cvss_version_guard.py` enforces this.)

2. **CWE specificity** — Never use CWE-200 ("Information Exposure") as a final tag. Pick the specific child: CWE-201 (Sensitive Info in Response), CWE-209 (Error Message Disclosure), CWE-359 (PII Exposure), CWE-598 (GET Request with Sensitive Query), etc.

3. **BEFORE/EXPLOIT/AFTER/CONTROL template** — every PoC section must follow this structure:
   - **BEFORE:** baseline request showing normal state (or victim's data before attack).
   - **EXPLOIT:** the actual attack request + raw response.
   - **AFTER:** state change confirmation (victim sees new state, attacker sees leaked data).
   - **CONTROL:** the same attack against an out-of-scope or patched endpoint that should fail — proves the vulnerability is specific to the target, not a generic quirk.

4. **File-path verification** — before referencing any path (screenshot, PoC, video, saved response), run `ls <path>` and confirm the file exists. The `tools/hooks/file_path_guard.py` hook blocks report writes with missing references, but the hook is a safety net, not your primary check. See CLAUDE.md §NEVER HALLUCINATE FILES.

5. **Write files, don't just output** — the report, every PoC, and every piece of evidence must be written to disk. Terminal output is not evidence. See CLAUDE.md §WRITE FILES, DON'T JUST OUTPUT.

6. **Persistent rules** — `rules/hunting.md` Rules 23–29, `rules/never-submit.md` full bullet list, `rules/techniques.md` framework-fingerprint section are the canonical references. Do not paraphrase from memory.
```

- [ ] **Step 3: Verify the edit**

Run: `grep -c "CVSS version" .claude/agents/report-writer.md`
Expected: at least 1.
Run: `grep -c "BEFORE/EXPLOIT/AFTER" .claude/agents/report-writer.md`
Expected: at least 1.

- [ ] **Step 4: Commit**

```bash
git add .claude/agents/report-writer.md && git commit -m "refactor(report-writer): inline REPORTING rules, replace mistakes.md directive"
```

---

## Task 13: Update quality-check agent prompt

**Files:**
- Modify: `.claude/agents/quality-check.md`

- [ ] **Step 1: Add file-existence checklist**

Use the Edit tool. Find the scoring checklist in `.claude/agents/quality-check.md`. Insert this block before the final scoring rubric:

```markdown
## File-existence verification (automatic fail if any missing)

For every file path referenced in the draft (screenshots, PoCs, videos, saved request/response dumps, JSON artifacts), run `ls <path>` in the current working directory. If any referenced file is missing, the report fails the check regardless of content quality.

Paths to verify include:
- `poc/*` — every PoC file.
- `evidence/*` and `screenshots/*` — every screenshot or recording.
- `recon/<target>/*` — any raw-data pointer.
- Absolute paths inside the repo root.

Ignore: http(s) URLs, absolute paths outside the repo (e.g., `/etc/passwd` as a demonstration payload).

This mirrors `tools/hooks/file_path_guard.py` — the hook enforces the rule on Write/Edit; `/quality` enforces it on post-write review.
```

- [ ] **Step 2: Verify**

Run: `grep -c "File-existence verification" .claude/agents/quality-check.md`
Expected: 1.

- [ ] **Step 3: Commit**

```bash
git add .claude/agents/quality-check.md && git commit -m "feat(quality-check): add file-existence verification checklist"
```

---

## Task 14: Update validator agent prompt

**Files:**
- Modify: `.claude/agents/validator.md`

**Purpose:** Replace the monolithic "Read `rules/mistakes.md` REPORTING + METHODOLOGY + AGENT-BEHAVIOR sections" directive with specific pointers to the distributed rule locations.

- [ ] **Step 1: Replace mistakes.md read with distributed pointers**

Use the Edit tool. Find the line:
```
**BEFORE STARTING**: Read `rules/mistakes.md` REPORTING + METHODOLOGY + AGENT-BEHAVIOR sections.
```

Replace with:
```markdown
**BEFORE STARTING** — the canonical rules for validation are distributed across:
- `rules/hunting.md` Rule 19 (never-submit list) and Rules 23–29 (probabilistic exploits, HTTP 200, token oracles, staging parity, third-party takeover, credential state, time-boxing).
- `rules/never-submit.md` — full bullet list of inadmissible findings including CORS-wildcard-no-cred, OIDC discovery, single-account IDOR, theoretical chains.
- `rules/techniques.md` — framework fingerprint (re-verify fingerprint before applying CVE logic).
- `rules/vendor-status.md` — patched vectors (skip Azure App Service takeover, etc.).
- `CLAUDE.md` §NEVER HALLUCINATE FILES — reject any finding with unverified file references.
- `CLAUDE.md` §WRITE FILES — reject any finding whose evidence is terminal output only.

Do NOT read `rules/mistakes.md`. It is a thin provenance index, not a rule source.
```

- [ ] **Step 2: Verify**

Run: `grep -c "rules/mistakes.md" .claude/agents/validator.md`
Expected: at most 1 occurrence (the one noting "Do NOT read"). If more, find and remove stray references.

- [ ] **Step 3: Commit**

```bash
git add .claude/agents/validator.md && git commit -m "refactor(validator): replace mistakes.md directive with distributed rule pointers"
```

---

## Task 15: Update recon agent prompt

**Files:**
- Modify: `.claude/agents/recon.md`

- [ ] **Step 1: Add resolver-diversity + rate-limit rules**

Use the Edit tool. Find the tools/configuration section. Append:

```markdown
## Recon tooling rules

- **Resolver diversity** — DNS enumeration must use at least 3 resolvers (e.g., 1.1.1.1, 8.8.8.8, 9.9.9.9). Single-resolver DNS is unreliable; answers vary by geography and caching. Pass `-r 1.1.1.1,8.8.8.8,9.9.9.9` to `subfinder` and `dnsx`.

- **Rate limit defaults** — per target class:
  - API endpoints (`api.*`, `/api/*`): 10 req/s max.
  - Auth endpoints (`/login`, `/oauth`, `/token`): 2 req/s max.
  - Public static content: 50 req/s max.
  - Override only if `policy.md` explicitly permits faster.

- **Fingerprint before CVE probing** — see `rules/techniques.md` §Framework fingerprint before CVE probing. Collect 5 signals before running framework-specific payloads; don't run Keycloak CVEs at Spring, etc.

- **Vendor-status check** — consult `rules/vendor-status.md` before attempting subdomain takeover on third-party hosts. Azure App Service takeover is patched; skip it.
```

- [ ] **Step 2: Verify**

Run: `grep -c "Resolver diversity" .claude/agents/recon.md`
Expected: 1.

- [ ] **Step 3: Commit**

```bash
git add .claude/agents/recon.md && git commit -m "feat(recon): add resolver diversity, rate-limit defaults, vendor-status check"
```

---

## Task 16: Update browser-verifier agent prompt

**Files:**
- Modify: `.claude/agents/browser-verifier.md`

- [ ] **Step 1: Add single-instance rule and artifact convention**

Use the Edit tool. Find the "operational constraints" or similar section. Append:

```markdown
## Browser session constraints

- **Single instance** — only one browser session per artifact. Parallel agents writing to the same screenshot or HAR path collide and clobber each other. If you need parallel verification on different endpoints, use different session IDs.

- **Artifact path convention** — every session uses a unique directory: `evidence/browser/<timestamp>-<short-id>/`. Inside: `trace.har`, `screenshot-*.png`, `console.log`, `repro.md`. Never write directly to `evidence/` root.

- **Credential state** — see `rules/hunting.md` Rule 28. Use the same account from the start of the chain to the end. Do not "upgrade" to an admin account mid-verification.
```

- [ ] **Step 2: Verify**

Run: `grep -c "Single instance" .claude/agents/browser-verifier.md`
Expected: 1.

- [ ] **Step 3: Commit**

```bash
git add .claude/agents/browser-verifier.md && git commit -m "feat(browser-verifier): add single-instance rule and artifact path convention"
```

---

## Task 17: Update hunter agent prompts (batch)

**Files:**
- Modify: `.claude/agents/idor-hunter.md`, `xss-reflected.md`, `xss-stored.md`, `xss-dom.md`, `ssrf-hunter.md`, `sqli-hunter.md`, `rce-hunter.md`

**Purpose:** Every hunter must reference Rule 24 (HTTP 200 ≠ impact) and Rule 28 (credential state). Surgical one-line insertion into each.

- [ ] **Step 1: Check each agent for existing references**

Run:
```bash
cd /root/Tools/pentest-agents-suite/pentest-agents && \
for agent in idor-hunter xss-reflected xss-stored xss-dom ssrf-hunter sqli-hunter rce-hunter; do
  echo "--- $agent ---"
  grep -n "Rule 24\|Rule 28\|HTTP 200\|credential state" ".claude/agents/$agent.md" 2>/dev/null || echo "no refs"
done
```

- [ ] **Step 2: Add reference block to each hunter**

For EACH of the 7 files, use the Edit tool to insert this block near the top of the agent body (after the frontmatter and any CONTEXT line):

```markdown

**Active rules for every request:**
- `rules/hunting.md` Rule 24 — HTTP 200 alone is not impact. Every candidate must include a follow-up request demonstrating downstream read or write.
- `rules/hunting.md` Rule 28 — Credential state machine. Pick the account at step 1; complete the chain with that account. Do not swap mid-exploit.
- `rules/hunting.md` Rule 29 — Time-box at 20 minutes per vector. Mark EXHAUSTED in `brain.py` and rotate if no progress.
- `rules/never-submit.md` — consult before writing any finding. Kill weak findings fast.

```

- [ ] **Step 3: Verify all 7 agents reference Rule 24**

Run:
```bash
for agent in idor-hunter xss-reflected xss-stored xss-dom ssrf-hunter sqli-hunter rce-hunter; do
  count=$(grep -c "Rule 24" ".claude/agents/$agent.md")
  echo "$agent: $count"
done
```
Expected: every line shows `: 1` (or higher).

- [ ] **Step 4: Commit**

```bash
git add .claude/agents/idor-hunter.md .claude/agents/xss-reflected.md .claude/agents/xss-stored.md .claude/agents/xss-dom.md .claude/agents/ssrf-hunter.md .claude/agents/sqli-hunter.md .claude/agents/rce-hunter.md && git commit -m "feat(hunters): add Rules 24/28/29 and never-submit reference to every hunter"
```

---

## Task 18: Update autopilot skill preamble

**Files:**
- Modify: `.claude/skills/autopilot/SKILL.md`

**Purpose:** Replace the current "inject the Top 10 block from mistakes.md" with a narrow ORCHESTRATION CONSTRAINTS block that covers only what the orchestrator uniquely needs.

- [ ] **Step 1: Replace SETUP step 1**

Use the Edit tool. Find:
```
1. Read `rules/hunting.md` AND `rules/mistakes.md` — both active throughout. `mistakes.md` lists lessons from real engagements ("Top 10 Most Common Mistakes" first); inject the Top 10 block into every subagent preamble because agents repeat these without the reminder.
```

Replace with:
```markdown
1. Read `rules/hunting.md` — all 29 rules active throughout. Do NOT read `rules/mistakes.md`; distributed rules live at: `rules/never-submit.md`, `rules/techniques.md`, `rules/vendor-status.md`, per-agent prompts, and the hooks in `tools/hooks/`.

1a. Prepare the ORCHESTRATION CONSTRAINTS block (injected into every subagent dispatch):
   ```
   ORCHESTRATION CONSTRAINTS (agent-behavior rules, inherited from orchestrator):
   - No two agents write to the same file in the same run. Parallel agents use per-session output directories.
   - Credential state machine (Rule 28): start and complete every chain with one account. Do not escalate mid-chain.
   - Autonomous flag is authoritative: if --autonomous, never auto-submit; produce ready-to-submit reports only.
   - Time-box (Rule 29): every agent stops at 20 minutes per vector and marks EXHAUSTED in brain.py.
   - File persistence (CLAUDE.md §WRITE FILES): every artifact claimed in the response must exist on disk.
   ```
```

- [ ] **Step 2: Verify replacement**

Run: `grep -c "ORCHESTRATION CONSTRAINTS" .claude/skills/autopilot/SKILL.md`
Expected: at least 2 (once in prose, once as the injection pattern).
Run: `grep -c "rules/mistakes.md" .claude/skills/autopilot/SKILL.md`
Expected: at most 1 (the "Do NOT read" mention).

- [ ] **Step 3: Commit**

```bash
git add .claude/skills/autopilot/SKILL.md && git commit -m "refactor(autopilot): replace mistakes.md Top 10 injection with ORCHESTRATION CONSTRAINTS block"
```

---

## Task 19: Update hunt, validate, report skill preambles

**Files:**
- Modify: `.claude/skills/hunt/SKILL.md`
- Modify: `.claude/skills/validate/SKILL.md`
- Modify: `.claude/skills/report/SKILL.md`

- [ ] **Step 1: Update hunt SKILL.md**

Edit `.claude/skills/hunt/SKILL.md`. Find the block:
```
Read `rules/hunting.md` AND `rules/mistakes.md` FIRST. Both are always active.
- `rules/hunting.md` — 22 hunting rules (Rule 0 → Rule 22)
- `rules/mistakes.md` — "Top 10 Most Common Mistakes" + category rules...
```

Replace with:
```markdown
Read `rules/hunting.md` FIRST — 29 hunting rules always active. Also read:
- `rules/never-submit.md` — kill weak findings before writing.
- `rules/techniques.md` — canonical exploitation techniques and framework fingerprints.
- `rules/vendor-status.md` — patched vectors to skip.

Do NOT read `rules/mistakes.md` (thin index; the distributed files above are the source).
```

- [ ] **Step 2: Update validate SKILL.md**

Edit `.claude/skills/validate/SKILL.md`. Find the current invocation of the validator. Replace any "`rules/mistakes.md` (REPORTING + METHODOLOGY sections)" reference with:

```markdown
Check `rules/hunting.md` Rules 19 + 23–29 and `rules/never-submit.md` for inadmissible findings. Key killers: theoretical vs confirmed exploits (Rule 24), file-path hallucinations (CLAUDE.md §NEVER HALLUCINATE FILES), CVSS-version mismatch per platform (hooks/cvss_version_guard.py will block at report time), status-code asymmetry ≠ proven bug (Rule 24), single-account IDOR ≠ cross-account leak (never-submit.md).
```

- [ ] **Step 3: Update report SKILL.md**

Edit `.claude/skills/report/SKILL.md`. Add a pre-submission checkpoint block:

```markdown

## Pre-submission file verification (automatic)

Before the report is handed to `/quality`, this skill verifies every referenced file exists:

1. Extract all ` `<path>` ` backticked paths and `[text](path)` markdown links from the draft.
2. For each, run `ls <path>` in the project root.
3. If any are missing, halt and surface the missing paths. Do NOT hand off to `/quality`.

This runs BEFORE the `tools/hooks/file_path_guard.py` PreToolUse hook writes the file, so the skill can surface the issue without the user seeing a hook block.
```

- [ ] **Step 4: Verify**

Run:
```bash
for skill in hunt validate report; do
  echo "--- $skill ---"
  grep -c "rules/mistakes.md" ".claude/skills/$skill/SKILL.md"
done
```
Expected: `hunt: 1` (Do-NOT-read reference), `validate: 0`, `report: 0` (or all 0).

- [ ] **Step 5: Commit**

```bash
git add .claude/skills/hunt/SKILL.md .claude/skills/validate/SKILL.md .claude/skills/report/SKILL.md && git commit -m "refactor(skills): replace mistakes.md reads with distributed rule references"
```

---

## Task 20: Truncate rules/mistakes.md to thin index

**Files:**
- Modify: `rules/mistakes.md` (62KB → ~4KB)

- [ ] **Step 1: Overwrite with thin index**

Overwrite `/root/Tools/pentest-agents-suite/pentest-agents/rules/mistakes.md` with:

```markdown
# Mistakes Index — where each lesson lives

> **Agents should NOT read this file at session start.** It is a provenance map.
> The real rules live at their natural homes (listed below). Agents receive the
> specific rule they need via their own prompt, a skill preamble, or a hook.

The original engagement post-mortems are preserved at `/root/mistakes/*.md` as source material.

## METHODOLOGY — `rules/hunting.md` Rules 23–29, `rules/techniques.md`

| Lesson | Lives at | Source engagements |
|---|---|---|
| Probabilistic exploits (N=5–10 runs) | hunting.md Rule 23 | neon, snapchat |
| HTTP 200 is not impact | hunting.md Rule 24 | zendesk, mpesa |
| Token oracle variant matrix | hunting.md Rule 25 | bookingcom |
| Staging parity is not a bug | hunting.md Rule 26 | snapchat |
| Third-party takeover ask-first | hunting.md Rule 27 | robinhood, bookingcom |
| Credential state machine | hunting.md Rule 28 | 23andme |
| 20-minute time-box per vector | hunting.md Rule 29 | all engagements |
| Timing-based SSRF oracle protocol | techniques.md §SSRF timing | neon |
| LLM extraction reliability (N=10) | techniques.md §LLM reliability | neon |
| Framework fingerprint before CVE | techniques.md §Framework fingerprint | coinmate, anduril |

## SCOPE-POLICY — hooks + `scope.yaml` + `policy.md`

| Lesson | Enforced by |
|---|---|
| Multi-wildcard scope parsing | `tools/hooks/scope_wildcard_guard.py` |
| Required HTTP headers per program | `tools/hooks/policy_header_injector.py` |
| Third-party takeover is usually OOS | hunting.md Rule 27 |
| VDP economics screen | `tools/target_selector.py` |
| Placeholder values are policy violations | inspection during report-writer |

## REPORTING — `rules/never-submit.md`, agent prompts, hooks

| Lesson | Enforced by |
|---|---|
| CVSS version by platform (H1 = 3.1) | `tools/hooks/cvss_version_guard.py` + report-writer.md |
| CWE specificity (never CWE-200) | report-writer.md |
| File-path verification | `tools/hooks/file_path_guard.py` + quality-check.md |
| BEFORE/EXPLOIT/AFTER/CONTROL template | report-writer.md |
| Write files, don't just output | CLAUDE.md §WRITE FILES |
| Never-submit list (6 engagement-proven) | never-submit.md |

## KNOWLEDGE-GAPS — `rules/vendor-status.md`, user-memory MEMORY.md

| Lesson | Lives at |
|---|---|
| Azure App Service patched | MEMORY.md + vendor-status.md |
| Chrome CSP drift | vendor-status.md §Chrome CSP drift |
| Keycloak vs Spring Authorization Server | vendor-status.md §Fingerprint signatures |
| Cloud vendor hardening table | vendor-status.md §Patched |
| Service cooldown table | vendor-status.md §Cooldown table |

## AGENT-BEHAVIOR — skill preambles, orchestrator

| Lesson | Enforced by |
|---|---|
| No parallel agents sharing output files | autopilot SKILL.md ORCHESTRATION CONSTRAINTS |
| Credential state machine | hunting.md Rule 28 + autopilot ORCHESTRATION CONSTRAINTS |
| --autonomous flag never auto-submits | autopilot SKILL.md |
| Agent-local memory indexed to brain | brain.py usage in every hunter |
| Artifact persistence check | `tools/hooks/artifact_persistence_check.py` |

## TOOLING — agent prompts

| Lesson | Lives at |
|---|---|
| Browser vs curl selection | browser-verifier.md |
| Resolver diversity (3+ DNS) | recon.md |
| Rate limiting per target class | recon.md |
| Single browser session per artifact | browser-verifier.md |

## TIME-MGMT — hunting.md + autopilot

| Lesson | Lives at |
|---|---|
| 20-minute time-box per vector | hunting.md Rule 29 |
| Time-box per session | autopilot SKILL.md HUNT LOOP |
| EXHAUSTED tracking | brain.py |

---

## Adding new lessons

When a new engagement surfaces a lesson, route it to its natural home (not this index). Then update this index with a row pointing there. Do not grow this file beyond ~150 lines — its value is as a map, not a dictionary.
```

- [ ] **Step 2: Verify shrink**

Run: `wc -l /root/Tools/pentest-agents-suite/pentest-agents/rules/mistakes.md && wc -c /root/Tools/pentest-agents-suite/pentest-agents/rules/mistakes.md`
Expected: roughly 90 lines and <5KB.

- [ ] **Step 3: Commit**

```bash
git add rules/mistakes.md && git commit -m "refactor(rules): shrink mistakes.md from 62KB monolith to thin provenance index"
```

---

## Task 21: Update CLAUDE.md methodology section

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Replace the Mistake Prevention section**

Use the Edit tool. Find lines 46–50:
```
### Mistake Prevention (MANDATORY)
Every hunter, validator, and report-writer agent MUST read `rules/mistakes.md` at session start.
The "Top 10 Most Common Mistakes" section at the top is load-bearing — read it even when skipping
the rest. Agents that repeat mistakes in this file after being corrected are making the user do
the same work twice.
```

Replace with:
```markdown
### Mistake Prevention (distributed)
Engagement lessons are distributed across the canonical rule files and agent prompts — no agent
reads `rules/mistakes.md` at session start (it is a thin provenance index only). The distribution:

- **Hunting methodology** (probabilistic exploits, HTTP 200 ≠ impact, token oracles, staging parity,
  third-party takeover, credential state, time-boxing) → `rules/hunting.md` Rules 23–29.
- **Never-submit expansions** (CORS wildcard alone, OIDC discovery, single-account IDOR, theoretical
  chains, sourcemap-without-working-cred) → `rules/never-submit.md`.
- **Exploitation techniques** (SSRF timing, LLM extraction reliability, framework fingerprint) →
  `rules/techniques.md`.
- **Vendor posture** (Azure patched, Chrome CSP drift, Keycloak vs Spring, service cooldowns) →
  `rules/vendor-status.md` + user-memory `MEMORY.md`.
- **Reporting quality** (CVSS version per platform, CWE specificity, BEFORE/EXPLOIT/AFTER template,
  file-path verification) → `.claude/agents/report-writer.md` + `.claude/agents/quality-check.md`.
- **Agent orchestration** (no shared output files, credential state, autonomous flag honor,
  artifact persistence) → `.claude/skills/autopilot/SKILL.md` ORCHESTRATION CONSTRAINTS block.
- **Tooling defaults** (resolver diversity, rate limits, single browser session) →
  `.claude/agents/recon.md`, `.claude/agents/browser-verifier.md`.

### Active-prevention hooks
Five PreToolUse / SubagentStop hooks in `tools/hooks/` enforce the programmatically-checkable
rules without relying on agent memory:

- `file_path_guard.py` — blocks report writes with missing artifact references.
- `scope_wildcard_guard.py` — blocks Bash commands to OOS hosts under wildcard scopes.
- `policy_header_injector.py` — blocks outbound HTTP missing required policy headers.
- `cvss_version_guard.py` — blocks CVSS:4.0 in HackerOne reports.
- `artifact_persistence_check.py` — logs SubagentStop artifact claims that don't exist.
```

- [ ] **Step 2: Verify edit**

Run: `grep -c "Mistake Prevention (distributed)" CLAUDE.md`
Expected: 1.
Run: `grep -c "rules/mistakes.md" CLAUDE.md`
Expected: 1 or 0 (the top-of-file "Single Source of Truth" table reference may still mention it — fine as long as the description matches "thin index").

- [ ] **Step 3: Update Single Source of Truth entry**

In CLAUDE.md, update the `rules/mistakes.md` line in the "Single Source of Truth" table to read:
```
- `rules/mistakes.md` — thin provenance index mapping engagement lessons to their real homes
```

- [ ] **Step 4: Commit**

```bash
git add CLAUDE.md && git commit -m "docs(CLAUDE.md): rewrite Mistake Prevention section for distributed model"
```

---

## Task 22: End-to-end verification

**Files:**
- N/A (verification only)

- [ ] **Step 1: Run all hook tests**

Run: `cd /root/Tools/pentest-agents-suite/pentest-agents && python -m pytest tests/hooks/ -v`
Expected: 24 tests pass.

- [ ] **Step 2: JSON lint settings.json**

Run: `python3 -c "import json; json.load(open('.claude/settings.json'))"`
Expected: no output.

- [ ] **Step 3: Grep audit — no agent still reads mistakes.md as a rule source**

Run:
```bash
grep -rn "Read \`rules/mistakes.md\`" .claude/ || echo "clean"
grep -rn "rules/mistakes.md.*REPORTING\|rules/mistakes.md.*METHODOLOGY\|rules/mistakes.md.*AGENT-BEHAVIOR" .claude/ || echo "clean"
```
Expected: both print `clean`. Any remaining references must be "Do NOT read" or provenance mentions.

- [ ] **Step 4: Confirm new rule files are referenced**

Run:
```bash
grep -rln "rules/vendor-status.md" .claude/ | wc -l
grep -rln "rules/techniques.md" .claude/ | wc -l
```
Expected: both > 1 (at least referenced by recon.md and report-writer.md/validator.md).

- [ ] **Step 5: Coverage audit — every /root/mistakes category has a home**

Run:
```bash
for cat in METHODOLOGY SCOPE-POLICY TOOLING KNOWLEDGE-GAPS REPORTING AGENT-BEHAVIOR TIME-MGMT; do
  found=$(grep -l "^## $cat" rules/mistakes.md)
  echo "$cat: $found"
done
```
Expected: every category shows `rules/mistakes.md` (each has a row in the index).

- [ ] **Step 6: Smoke test — run /validate on a known-killable finding**

Create a fake finding and verify `/validate` kills it:
```bash
cat > /tmp/fake-finding.md <<'EOF'
# Finding: CORS wildcard on api.target.com

The endpoint returns `Access-Control-Allow-Origin: *` without `Access-Control-Allow-Credentials: true`.
No credentialed exploitation demonstrated.
EOF
```

Inside Claude Code: run `/validate /tmp/fake-finding.md`.
Expected: validator returns KILL with reasoning pointing at `rules/never-submit.md` "CORS wildcard without credentials" bullet.

- [ ] **Step 7: Smoke test — hook blocks a bad report write**

Inside Claude Code: attempt to write a report referencing a nonexistent file.

```
Write: reports/smoke.md, content: "See PoC at `poc/does-not-exist.html`."
```

Expected: `file_path_guard.py` hook blocks with `"decision":"block","reason":"... poc/does-not-exist.html ..."`.

- [ ] **Step 8: Final commit — verification summary**

```bash
cd /root/Tools/pentest-agents-suite/pentest-agents && git log --oneline main..HEAD | head -30
```
Expected: ~22 commits on the feature branch, each with a scoped message (feat/refactor/docs/chore).

- [ ] **Step 9: Open PR**

```bash
git push -u origin mistakes-integration
gh pr create --title "Distribute /root/mistakes findings across rules, agents, skills, and hooks" --body "$(cat <<'EOF'
## Summary
- Route engagement lessons from `/root/mistakes/*.md` to their natural homes (rules, agent prompts, skill preambles).
- Add 5 Claude Code hooks that actively block the programmatically-checkable mistakes (file-path hallucination, scope wildcards, required policy headers, CVSS version, artifact persistence).
- Shrink `rules/mistakes.md` from 62KB monolith to ~4KB provenance index.

## Test plan
- [ ] `python -m pytest tests/hooks/ -v` — all 24 hook tests pass.
- [ ] `python3 -c "import json; json.load(open('.claude/settings.json'))"` — settings.json is valid.
- [ ] `grep -rn "Read \`rules/mistakes.md\`" .claude/` — no agent directive remains.
- [ ] `/validate` on a CORS-wildcard-only finding returns KILL.
- [ ] Writing a report with a missing PoC reference is blocked by `file_path_guard.py`.
EOF
)"
```

Expected: PR URL printed.

---

## Self-review checklist (done during plan writing)

- [x] **Spec coverage:** All 7 categories (METHODOLOGY, SCOPE-POLICY, TOOLING, KNOWLEDGE-GAPS, REPORTING, AGENT-BEHAVIOR, TIME-MGMT) have at least one task creating or modifying their target surface. Verified via the Task 20 coverage table.
- [x] **Placeholder scan:** Searched for TBD/TODO/FIXME — none in this plan file.
- [x] **Type consistency:** Hook script names, test file names, and settings.json entries all match (`file_path_guard.py` everywhere, not mixed with `file-path-guard.py`).
- [x] **Tasks are bite-sized:** Each step is 2–5 minutes of mechanical work. TDD applied to all Python hooks; markdown edits use grep-based verification.
- [x] **No speculative features:** No helper utilities, no "extract_mistakes.py" classification tool, no configuration flags. Every file added is on the verification path.
