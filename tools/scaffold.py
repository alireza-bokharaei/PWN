#!/usr/bin/env python3
"""
scaffold.py — Create new engagement workspaces from templates.

Usage:
    python3 tools/scaffold.py <platform> <program> [--type web-app|api|mobile|smart-contract]
    python3 tools/scaffold.py hackerone tesla --type web-app
    python3 tools/scaffold.py immunefi uniswap --type smart-contract
"""

import argparse
import os
import shutil
import sys
from pathlib import Path
from datetime import datetime

TEMPLATES = {
    "web-app": {
        "description": "Standard web application bug bounty",
        "agents": [
            "recon", "vuln-scanner", "config-auditor", "js-analyzer",
            "xss-hunter", "sqli-hunter",
            "csrf-hunter", "ssrf-hunter", "idor-hunter", "auth-tester",
            "info-disclosure", "open-redirect", "file-upload", "cors-hunter",
            "business-logic", "privilege-escalation",
            "brain", "poc-builder", "report-writer", "waf-profiler",
        ],
        "priority_checks": [
            "XSS (all types) — most common web app bounty",
            "IDOR on API endpoints",
            "Authentication/session flaws",
            "CSRF on state-changing actions",
            "Information disclosure (debug endpoints, stack traces)",
        ],
    },
    "api": {
        "description": "REST/GraphQL API security assessment",
        "agents": [
            "recon", "config-auditor", "js-analyzer",
            "api-audit", "graphql-audit", "sqli-hunter", "ssrf-hunter",
            "idor-hunter", "auth-tester", "race-condition",
            "business-logic", "privilege-escalation", "info-disclosure",
            "cors-hunter", "rce-hunter",
            "brain", "poc-builder", "report-writer",
        ],
        "priority_checks": [
            "IDOR/BOLA on all endpoints with object references",
            "Authentication bypass (JWT, OAuth, API keys)",
            "Rate limiting and race conditions",
            "GraphQL introspection and query abuse",
            "Mass assignment / parameter pollution",
        ],
    },
    "mobile": {
        "description": "Mobile application (iOS/Android) + backend API",
        "agents": [
            "recon", "config-auditor", "js-analyzer",
            "api-audit", "auth-tester", "idor-hunter", "ssrf-hunter",
            "info-disclosure", "cors-hunter", "sqli-hunter",
            "business-logic", "privilege-escalation", "race-condition",
            "brain", "poc-builder", "report-writer",
        ],
        "priority_checks": [
            "Hardcoded secrets in mobile app binaries",
            "Certificate pinning bypass",
            "API endpoint discovery from mobile traffic",
            "IDOR on mobile-specific API endpoints",
            "Deep link / intent hijacking",
        ],
    },
    "smart-contract": {
        "description": "Web3/DeFi smart contract + protocol security",
        "agents": [
            "recon", "config-auditor", "info-disclosure",
            "business-logic", "race-condition", "privilege-escalation",
            "auth-tester", "api-audit",
            "brain", "poc-builder", "report-writer",
        ],
        "priority_checks": [
            "Reentrancy attacks",
            "Flash loan attack vectors",
            "Oracle manipulation",
            "Access control on privileged functions",
            "Front-running / MEV vulnerabilities",
            "Integer overflow/underflow",
        ],
    },
}


def _copy_shared_files(workspace: Path, suite_dir: Path):
    """Copy/update shared suite files (agents, commands, tools, MCP server, settings)."""
    import json as _json

    # What NOT to drop into a bounty workspace:
    # - tools/installer/  — multi-IDE installer; only needed at the suite root
    # - tools/installer/tests/, __pycache__, *.pyc — meta/test artefacts
    # - docs/assets/      — the project logo + README assets
    tools_ignore = shutil.ignore_patterns("installer", "__pycache__", "*.pyc")
    docs_ignore = shutil.ignore_patterns("assets", "__pycache__")

    # Scrub leftovers from pre-fix scaffolds (idempotent).
    for stale in (
        workspace / "tools" / "installer",
        workspace / "docs" / "assets",
        # Commands were migrated to skills in 2026-04 — remove the old dir
        # on workspaces scaffolded before the migration.
        workspace / ".claude" / "commands",
    ):
        if stale.exists() and stale.is_dir():
            shutil.rmtree(stale)

    # Copy agents (overwrite — these are shared, not user-modified)
    agents_src = suite_dir / ".claude" / "agents"
    agents_dst = workspace / ".claude" / "agents"
    agents_dst.mkdir(parents=True, exist_ok=True)
    if agents_src.exists():
        shutil.copytree(agents_src, agents_dst, dirs_exist_ok=True)

    # Copy Claude Code skills (overwrite) — these are what used to live in
    # .claude/commands/ pre-April-2026 plus any native skills.
    claude_skills_src = suite_dir / ".claude" / "skills"
    claude_skills_dst = workspace / ".claude" / "skills"
    claude_skills_dst.mkdir(parents=True, exist_ok=True)
    if claude_skills_src.exists():
        shutil.copytree(claude_skills_src, claude_skills_dst, dirs_exist_ok=True)

    # Copy CLI tools (overwrite) — exclude the installer package and its tests
    tools_src = suite_dir / "tools"
    if tools_src.exists():
        shutil.copytree(
            tools_src, workspace / "tools",
            dirs_exist_ok=True, ignore=tools_ignore,
        )

    # Copy MCP servers (overwrite)
    for mcp_dir_name in ["mcp-bounty-server", "mcp-writeup-server"]:
        mcp_src = suite_dir / mcp_dir_name
        if mcp_src.exists():
            shutil.copytree(mcp_src, workspace / mcp_dir_name, dirs_exist_ok=True)

    # Copy rules, wordlists, hooks, skills, docs. docs/ gets an ignore
    # filter since the project's README assets live there and bounty
    # workspaces don't need them.
    for dirname in ["rules", "wordlists", "hooks", "skills", "docs"]:
        src = suite_dir / dirname
        if src.exists():
            ignore = docs_ignore if dirname == "docs" else None
            shutil.copytree(
                src, workspace / dirname,
                dirs_exist_ok=True, ignore=ignore,
            )

    # Write .claude/settings.json with absolute paths (hooks + statusline;
    # MCP servers now live in .mcp.json per current Claude Code docs).
    settings_src = suite_dir / ".claude" / "settings.json"
    settings_dst = workspace / ".claude" / "settings.json"
    if settings_src.exists():
        settings = _json.loads(settings_src.read_text())

        # If existing settings.json has user customizations, preserve permissions
        if settings_dst.exists():
            try:
                existing = _json.loads(settings_dst.read_text())
                # Preserve user's custom permission rules
                if "permissions" in existing:
                    # Merge: keep user's extra allows, keep our base
                    user_allows = set(existing.get("permissions", {}).get("allow", []))
                    base_allows = set(settings.get("permissions", {}).get("allow", []))
                    settings["permissions"]["allow"] = sorted(base_allows | user_allows)
            except:
                pass

        # Leave $CLAUDE_PROJECT_DIR-based hook commands alone — they already
        # resolve correctly in the workspace session. Only normalize the
        # statusLine if it's still the bare "bash tools/..." form from an
        # older suite checkout, and only rewrite cost_hook invocations that
        # lack a $CLAUDE_PROJECT_DIR prefix. The shim-compatible `uv run
        # python3` form is enforced globally.
        statusline_cmd = settings.get("statusLine", {}).get("command", "")
        if statusline_cmd.startswith("bash tools/"):
            settings["statusLine"]["command"] = (
                "bash $CLAUDE_PROJECT_DIR/" + statusline_cmd[len("bash "):]
            )

        if "hooks" in settings:
            for matchers in settings["hooks"].values():
                for matcher in matchers:
                    for hook in matcher.get("hooks", []):
                        cmd = hook.get("command", "")
                        if hook.get("type") != "command":
                            continue
                        # Only rewrite legacy relative paths; leave
                        # $CLAUDE_PROJECT_DIR forms alone.
                        if "python3 tools/cost_hook.py" in cmd:
                            hook["command"] = cmd.replace(
                                "python3 tools/cost_hook.py",
                                "uv run python3 $CLAUDE_PROJECT_DIR/tools/cost_hook.py",
                            )

        settings_dst.write_text(_json.dumps(settings, indent=2) + "\n")

    # Write .mcp.json with absolute paths (project-scope MCP config — the
    # current Claude Code spec; read by any project-scope MCP-aware client).
    # Each server runs under `uv run --with mcp <abs-server.py>` so the MCP
    # SDK gets installed into uv's ephemeral venv — no system pip needed.
    mcp_src = suite_dir / ".mcp.json"
    mcp_dst = workspace / ".mcp.json"
    if mcp_src.exists():
        mcp = _json.loads(mcp_src.read_text())
        for name, script in (
            ("bounty-platforms", workspace / "mcp-bounty-server" / "server.py"),
            ("writeup-search",   workspace / "mcp-writeup-server" / "server.py"),
        ):
            if name in mcp.get("mcpServers", {}):
                mcp["mcpServers"][name]["command"] = "uv"
                mcp["mcpServers"][name]["args"] = [
                    "run", "--with", "mcp", str(script),
                ]
                mcp["mcpServers"][name].setdefault("env", {})
        mcp_dst.write_text(_json.dumps(mcp, indent=2) + "\n")

    # Ensure statusline is executable
    statusline_sh = workspace / "tools" / "pentest-statusline.sh"
    if statusline_sh.exists():
        statusline_sh.chmod(0o755)

    # Count what was copied
    agent_count = len(list(agents_dst.glob("*.md"))) if agents_dst.exists() else 0
    skill_count = (
        len([d for d in claude_skills_dst.iterdir() if d.is_dir() and (d / "SKILL.md").exists()])
        if claude_skills_dst.exists() else 0
    )
    tool_count = len(list((workspace / "tools").glob("*.py"))) + len(list((workspace / "tools").glob("*.sh"))) if (workspace / "tools").exists() else 0
    return agent_count, skill_count, tool_count


def _generate_claude_md(workspace: Path, platform: str, program: str, template_type: str, template: dict) -> str:
    """Generate the CLAUDE.md content for a workspace."""
    agent_list = "\n".join(f"- `{a}`" for a in template["agents"])
    priority_list = "\n".join(f"{i+1}. {p}" for i, p in enumerate(template["priority_checks"]))

    return f"""# Authorized Security Testing — {platform.title()} / {program}

## Model Requirement
**Inherit from the orchestrator.** Opus 4.6 [1M] is the intended orchestrator now that
the cyber use case covers security testing workloads. Agents are dispatched with
`model: "inherit"` so they match whatever the orchestrator is running.

## Authorization Context
This workspace is used for **authorized bug bounty security research** on the {program} program ({platform}). All targets are verified in-scope via the official platform API before testing. The program scope, policy, and safe harbor status are in scope.yaml and policy.md.

All testing follows responsible disclosure. No destructive testing, no denial of service, no data modification. Findings are reported through the official platform.

---

## Core Methodology
Read `rules/hunting.md` before every hunt. Key rules:
- **Rule 0**: "Can an attacker do this RIGHT NOW causing real harm?" If NO → STOP.
- **Rule 2**: Kill weak findings FAST. Run /validate before writing any report.
- **Rule 8**: The Sibling Rule — check EVERY sibling endpoint.
- **Rule 9**: A→B Signal — confirmed bug A means B is nearby. Run /chain.
- **Rule 19**: Never-submit list — don't report informational findings without chains.

## Template: {template_type} ({template['description']})
Updated: {datetime.now().strftime('%Y-%m-%d')}

## Priority Checks
{priority_list}

## Active Agents
{agent_list}

## Workflow
1. `/sync {platform} {program}` — fetch scope, policy, hacktivity
2. `/brain init` — initialize knowledge base
3. `/status` — verify setup
4. `/analyze <target>` — AI-powered attack path analysis
5. `/surface <target>` — rank attack surface (P1/P2/Kill)
6. `/hunt <target>` — active hunting with concrete payloads
7. `/autopilot <target>` — or autonomous loop until exhausted
8. `/validate <finding>` — 7-Question Gate before any report
9. `/chain` — if finding needs escalation
10. `/triage` — batch-validate all findings
11. `/dupcheck <finding>` — check for duplicates
12. `/submit <finding>` — submit (requires your approval)
13. `/remember` — log patterns for next time
14. `/resume <target>` — pick up where you left off

## Notes
- **Writeup search**: Agents can use `search_writeups`, `search_techniques`, and `search_payloads` MCP tools to find prior art, bypass techniques, and payloads during hunting
- To enable 10K+ writeup semantic search: `pip install faiss-cpu sentence-transformers` and place metadata.db + index.faiss in `~/.local/share/pentest-writeups/`
- Cost is tracked automatically via CC hooks (SubagentStop) and displayed in the statusline
- Run `/triage` to batch-validate all findings through the 7-Question Gate
- See `rules/payloads.md` for payloads (XSS, SSRF, SQLi, IDOR, OAuth, SSTI, JWT, deserialization, LFI, prototype pollution, NoSQL, DeFi)
- See `skills/` for methodology (vuln classes, recon, report writing, triage)
- Brain tracks individual endpoints — use `brain.py endpoints <target>` to see coverage
- All agents use CVSS 4.0 scoring
"""


def scaffold(platform: str, program: str, template_type: str, base_dir: str = None):
    """Create or update an engagement workspace."""
    if base_dir is None:
        base_dir = os.path.expanduser(f"~/bounties/{platform}-{program}")

    workspace = Path(base_dir)
    suite_dir = Path(__file__).parent.parent.resolve()

    template = TEMPLATES.get(template_type)
    if not template:
        print(f"Unknown template: {template_type}. Available: {', '.join(TEMPLATES.keys())}")
        sys.exit(1)

    # --- UPDATE MODE: workspace already exists ---
    if workspace.exists():
        print(f"📦 Updating existing workspace: {workspace}")

        # Ensure all directories exist (recreate missing ones)
        dirs = [
            ".claude/agents", ".claude/skills",
            ".claude/agent-memory-local/brain/targets",
            ".claude/agent-memory-local/brain/techniques",
            ".claude/agent-memory-local/brain/patterns",
            ".claude/agent-memory-local/brain/sessions",
            "recon", "scans", "js-analysis", "poc", "reports", "reports/drafts",
            "evidence", "nuclei-templates/custom", "monitor",
        ]
        for d in dirs:
            (workspace / d).mkdir(parents=True, exist_ok=True)

        # Copy shared suite files (agents, skills, tools, MCP, settings, rules, etc.)
        agent_count, skill_count, tool_count = _copy_shared_files(workspace, suite_dir)

        # Regenerate CLAUDE.md (suite boilerplate — always stays current)
        # Preserve any "## Custom Notes" section from existing file
        custom_notes = ""
        existing_claude = workspace / "CLAUDE.md"
        if existing_claude.exists():
            content = existing_claude.read_text()
            marker = "## Custom Notes"
            if marker in content:
                idx = content.index(marker)
                custom_notes = "\n" + content[idx:]

        claude_md = _generate_claude_md(workspace, platform, program, template_type, template)
        if custom_notes:
            claude_md += custom_notes
        (workspace / "CLAUDE.md").write_text(claude_md)

        # Regenerate .gitignore (boilerplate)
        (workspace / ".gitignore").write_text("recon/\nscans/\njs-analysis/\nevidence/\nfindings.json\nfindings.csv\n.env\n*.key\n*.pem\n__pycache__/\njournal.jsonl\ncost-tracking.json\nresponse-history.json\nintel.json\nmonitor/\n")

        # Ensure brain skeleton files exist (don't overwrite if they have data)
        brain_dir = workspace / ".claude/agent-memory-local/brain"
        for fname, title in [("techniques/exhausted.md", "# Exhausted Techniques\n"),
                              ("techniques/effective.md", "# Effective Techniques\n"),
                              ("techniques/waf-bypasses.md", "# WAF Behavior\n"),
                              ("patterns/false-positives.md", "# False Positive Patterns\n"),
                              ("patterns/tech-stack-vulns.md", "# Tech Stack Patterns\n")]:
            f = brain_dir / fname
            if not f.exists():
                f.write_text(title)

        if not (brain_dir / "MEMORY.md").exists():
            (brain_dir / "MEMORY.md").write_text(f"# Brain — {program}\nCreated: {datetime.now().strftime('%Y-%m-%d')}\n")

        # Ensure .scope.txt exists
        if not (workspace / ".scope.txt").exists() and not (workspace / "scope.yaml").exists():
            (workspace / ".scope.txt").write_text(f"# {platform.title()} — {program}\n# Run /sync {platform} {program} to auto-populate\n\n# In Scope\n\n# Out of Scope\n")

        preserved = []
        for f in ["scope.yaml", ".scope.txt", "findings.json", "findings.md", "hacktivity.md", "policy.md"]:
            if (workspace / f).exists():
                preserved.append(f)

        print(f"\n✅ Workspace updated: {workspace}")
        print(f"   Updated: {agent_count} agents, {skill_count} skills/commands, {tool_count} tools")
        print(f"   Updated: CLAUDE.md, .gitignore, settings.json")
        print(f"   MCP server: {'yes' if (workspace / 'mcp-bounty-server' / 'server.py').exists() else 'no'}")
        print(f"   Statusline: {'yes' if (workspace / 'tools' / 'pentest-statusline.sh').exists() else 'no'}")
        if preserved:
            print(f"   Preserved: {', '.join(preserved)}, brain/*, recon/*, evidence/*")
        return

    # --- CREATE MODE: new workspace ---
    print(f"🆕 Creating new workspace: {workspace}")

    # Create directory structure
    dirs = [
        ".claude/agents",
        ".claude/skills",
        ".claude/agent-memory-local/brain/targets",
        ".claude/agent-memory-local/brain/techniques",
        ".claude/agent-memory-local/brain/patterns",
        ".claude/agent-memory-local/brain/sessions",
        "recon", "scans", "js-analysis", "poc", "reports", "reports/drafts",
        "evidence", "nuclei-templates/custom",
    ]
    for d in dirs:
        (workspace / d).mkdir(parents=True, exist_ok=True)

    # Create CLAUDE.md
    (workspace / "CLAUDE.md").write_text(_generate_claude_md(workspace, platform, program, template_type, template))

    # Create .gitignore
    (workspace / ".gitignore").write_text("""recon/
scans/
js-analysis/
evidence/
findings.json
findings.csv
.env
*.key
*.pem
__pycache__/
""")

    # Create scope template
    (workspace / ".scope.txt").write_text(f"""# {platform.title()} — {program}
# Run /sync {platform} {program} to auto-populate

# In Scope

# Out of Scope
""")

    # Initialize brain
    for fname, title in [("exhausted.md", "# Exhausted Techniques\n"), ("effective.md", "# Effective Techniques\n"), ("waf-bypasses.md", "# WAF Behavior\n")]:
        (workspace / ".claude/agent-memory-local/brain/techniques" / fname).write_text(title)
    for fname, title in [("false-positives.md", "# False Positive Patterns\n"), ("tech-stack-vulns.md", "# Tech Stack Patterns\n")]:
        (workspace / ".claude/agent-memory-local/brain/patterns" / fname).write_text(title)
    (workspace / ".claude/agent-memory-local/brain/MEMORY.md").write_text(f"""# Brain — {program}
Created: {datetime.now().strftime('%Y-%m-%d')}

## Active Targets
(run /sync to populate)

## Key Findings
(none yet)

## Exhausted Areas
(none yet)
""")
    (workspace / ".claude/agent-memory-local/brain/sessions" / f"{datetime.now().strftime('%Y-%m-%d')}.md").write_text(
        f"# Session Log — {datetime.now().strftime('%Y-%m-%d')}\n\n- {datetime.now().strftime('%H:%M')} Workspace created ({template_type} template)\n"
    )

    # Copy shared suite files
    agent_count, skill_count, tool_count = _copy_shared_files(workspace, suite_dir)

    print(f"✅ Workspace created: {workspace}")
    print(f"   Template: {template_type} ({template['description']})")
    print(f"   Copied: {agent_count} agents, {skill_count} skills/commands, {tool_count} tools")
    print(f"   MCP server: {'yes' if (workspace / 'mcp-bounty-server' / 'server.py').exists() else 'no'}")
    print(f"   Statusline: {'yes' if (workspace / 'tools' / 'pentest-statusline.sh').exists() else 'no'}")
    print(f"\n   Next steps:")
    print(f"   cd {workspace}")
    print(f"   claude")
    print(f"   /sync {platform} {program}")
    print(f"   /brain init")
    print(f"   /status")


def main():
    parser = argparse.ArgumentParser(description="Scaffold a new pentest engagement workspace")
    parser.add_argument("platform", help="Bug bounty platform (hackerone, bugcrowd, etc.)")
    parser.add_argument("program", help="Program handle/slug")
    parser.add_argument("--type", "-t", default="web-app", choices=TEMPLATES.keys(), help="Engagement template type")
    parser.add_argument("--dir", "-d", help="Custom workspace directory")
    parser.add_argument("--force", action="store_true", help="Overwrite existing workspace")
    args = parser.parse_args()

    scaffold(args.platform, args.program, args.type, args.dir)


if __name__ == "__main__":
    main()
