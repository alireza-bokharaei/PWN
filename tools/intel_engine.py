#!/usr/bin/env python3
"""
intel_engine.py — Hacktivity intelligence extraction.

Analyzes disclosed reports to find patterns: what vuln classes get paid,
what programs pay best, what endpoints are common targets.

Usage:
    python3 tools/intel_engine.py analyze              # analyze hacktivity.md
    python3 tools/intel_engine.py patterns             # show learned patterns
    python3 tools/intel_engine.py suggest <tech-stack>  # suggest vuln classes for a tech stack
"""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path


def analyze_hacktivity(hacktivity_path: Path = None):
    """Extract intelligence from hacktivity data."""
    if hacktivity_path is None:
        hacktivity_path = Path("hacktivity.md")
    if not hacktivity_path.exists():
        print("No hacktivity.md found. Run /sync first.")
        return {}

    content = hacktivity_path.read_text()
    vuln_types = Counter()
    severities = Counter()
    bounties = []

    for line in content.splitlines():
        # Parse lines like: - [HIGH] ($5,000) IDOR on /api/users — api.example.com (resolved)
        m = re.match(r'- \[(\w+)\]\s*(?:\(\$?([\d,]+)\))?\s*(.*)', line)
        if m:
            sev = m.group(1).lower()
            bounty = int(m.group(2).replace(",", "")) if m.group(2) else 0
            title = m.group(3)
            severities[sev] += 1
            if bounty > 0:
                bounties.append({"severity": sev, "amount": bounty, "title": title})

            # Extract vuln type from title
            for vt in ["IDOR", "XSS", "SSRF", "SQLi", "CSRF", "RCE", "Auth Bypass",
                        "Open Redirect", "GraphQL", "Race Condition", "XXE", "File Upload",
                        "Info Disclosure", "CORS", "OAuth", "Business Logic"]:
                if vt.lower() in title.lower():
                    vuln_types[vt] += 1
                    break

    intel = {
        "total_reports": sum(severities.values()),
        "by_severity": dict(severities),
        "by_vuln_type": dict(vuln_types.most_common()),
        "bounties": {
            "total": sum(b["amount"] for b in bounties),
            "count": len(bounties),
            "avg": int(sum(b["amount"] for b in bounties) / len(bounties)) if bounties else 0,
            "max": max((b["amount"] for b in bounties), default=0),
        },
    }

    # Save intel
    Path("intel.json").write_text(json.dumps(intel, indent=2))

    print(f"📊 Hacktivity Intel ({intel['total_reports']} reports)")
    print(f"   Bounties: {intel['bounties']['count']} paid, avg ${intel['bounties']['avg']:,}, max ${intel['bounties']['max']:,}")
    print(f"\n   Most reported vuln types:")
    for vt, count in vuln_types.most_common(10):
        print(f"     {vt}: {count}")
    print(f"\n   By severity:")
    for sev in ["critical", "high", "medium", "low"]:
        print(f"     {sev}: {severities.get(sev, 0)}")

    return intel


TECH_VULN_MAP = {
    "rails": ["IDOR", "Mass Assignment", "SSTI"],
    "django": ["IDOR", "SSTI", "Auth Bypass"],
    "flask": ["SSTI", "SSRF", "Path Traversal"],
    "express": ["Prototype Pollution", "Path Traversal", "NoSQL Injection"],
    "next.js": ["SSRF (Server Actions)", "Open Redirect", "Auth Bypass"],
    "spring": ["Actuator Endpoints", "SSTI", "SpEL Injection"],
    "graphql": ["Introspection + Auth Bypass", "IDOR via node()", "Batch DoS"],
    "react": ["DOM XSS", "Prototype Pollution"],
    "php": ["File Upload", "LFI/RFI", "Type Juggling", "SQL Injection"],
    "java": ["Deserialization", "XXE", "SSTI"],
    "golang": ["Path Traversal", "Race Conditions"],
    "postgresql": ["SQL Injection", "COPY FROM PROGRAM RCE"],
    "mongodb": ["NoSQL Injection", "SSRF"],
    "redis": ["SSRF", "Unauthorized Access"],
    "s3": ["Bucket Listing", "Public Write", "Subdomain Takeover"],
    "okta": ["OAuth Misconfiguration", "SAML Bypass"],
    "cloudflare": ["Cache Poisoning", "WAF Bypass"],
}


def suggest_for_tech(tech_stack: str):
    """Suggest vuln classes based on tech stack."""
    tech_lower = tech_stack.lower()
    suggestions = []
    for tech, vulns in TECH_VULN_MAP.items():
        if tech in tech_lower:
            suggestions.extend([(tech, v) for v in vulns])

    if suggestions:
        print(f"🎯 Suggested vuln classes for '{tech_stack}':")
        for tech, vuln in suggestions:
            print(f"   [{tech}] → {vuln}")
    else:
        print(f"No specific suggestions for '{tech_stack}'. Try: rails, django, express, next.js, graphql, php, spring")


def show_patterns():
    """Show accumulated intel patterns."""
    intel_path = Path("intel.json")
    if not intel_path.exists():
        print("No intel data. Run: python3 tools/intel_engine.py analyze")
        return
    intel = json.loads(intel_path.read_text())
    print(json.dumps(intel, indent=2))


def main():
    parser = argparse.ArgumentParser(description="Hacktivity intelligence engine")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("analyze", help="Analyze hacktivity.md")
    sub.add_parser("patterns", help="Show learned patterns")
    suggest_p = sub.add_parser("suggest", help="Suggest vulns for tech stack")
    suggest_p.add_argument("tech_stack")

    args = parser.parse_args()
    if args.command == "analyze":
        analyze_hacktivity()
    elif args.command == "patterns":
        show_patterns()
    elif args.command == "suggest":
        suggest_for_tech(args.tech_stack)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
