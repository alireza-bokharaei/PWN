#!/usr/bin/env python3
"""Hacktivity intelligence extraction + deep hunt matrix generation.

Analyzes disclosed reports to find patterns:
* what vuln classes get paid (regex-based classification, not substring)
* what programs pay best (ROI per class: avg + max + count)
* what endpoints are common targets (path hotspots from titles)

Also generates a structured test matrix so autopilot/hunt loops can expand
from single-payload probing to a Cartesian exploration across vectors,
encodings, and bypass families.

Usage:
    python3 tools/intel_engine.py analyze
    python3 tools/intel_engine.py patterns
    python3 tools/intel_engine.py suggest "<tech-stack>"
    python3 tools/intel_engine.py matrix <vuln-class> [--limit N]
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path


SEVERITY_ALIASES = {
    "crit": "critical",
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "med": "medium",
    "low": "low",
    "info": "info",
    "informational": "info",
    "none": "none",
}

# Regex patterns for vuln class detection in report titles. Each pattern is a
# word-boundary match — avoids the old bug where "rce" in "forcefully" counted.
VULN_PATTERNS = {
    "IDOR": [
        r"\bidor\b",
        r"insecure direct object",
        r"broken object[- ]level",
        r"\bbola\b",
    ],
    "XSS": [r"\bxss\b", r"cross[\s-]?site scripting", r"dom[\s-]?based"],
    "SSRF": [r"\bssrf\b", r"server[\s-]?side request forgery"],
    "SQLi": [r"\bsqli\b", r"sql injection"],
    "CSRF": [r"\bcsrf\b", r"cross[\s-]?site request forgery"],
    "RCE": [r"\brce\b", r"remote code execution", r"command injection"],
    "SSTI": [r"\bssti\b", r"template injection"],
    "Auth Bypass": [
        r"auth(?:entication)? bypass",
        r"account takeover",
        r"\bato\b",
        r"password reset",
    ],
    "Open Redirect": [r"open redirect"],
    "GraphQL": [r"graphql"],
    "Race Condition": [r"race condition", r"time[\s-]?of[\s-]?check", r"\btoctou\b"],
    "XXE": [r"\bxxe\b", r"xml external entity"],
    "File Upload": [r"file upload", r"unrestricted upload", r"arbitrary file (?:write|upload)"],
    "Info Disclosure": [
        r"info(?:rmation)? disclosure",
        r"data leak",
        r"sensitive data exposure",
        r"api key leak",
    ],
    "CORS": [r"\bcors\b"],
    "OAuth": [r"\boauth\b", r"\boidc\b", r"\bsaml\b"],
    "Business Logic": [r"business logic", r"workflow bypass", r"logic flaw"],
    "Prototype Pollution": [r"prototype pollution"],
    "Deserialization": [r"deserialization", r"unsafe deserialize", r"insecure deserial"],
    "LFI": [r"\blfi\b", r"local file inclusion", r"path traversal", r"directory traversal"],
}

# Accept $, €, £, ¥ currency markers; allow optional "EUR"/"USD" suffix.
# Normalises short-hand (7.5k, 1.2M) so ROI ranking isn't skewed.
_BOUNTY_RE = re.compile(
    r"""
    [$€£¥]?\s*
    (?P<amount>\d+(?:[.,]\d+)?)
    \s*
    (?P<unit>[kKmM])?
    \s*
    (?:USD|EUR|GBP|JPY)?
    """,
    re.VERBOSE,
)


def _normalize_severity(raw: str) -> str:
    return SEVERITY_ALIASES.get(raw.strip().lower(), raw.strip().lower())


def _parse_bounty(raw: str | None) -> int:
    """Parse a bounty amount supporting currency symbols and k/M shorthand."""
    if not raw:
        return 0
    m = _BOUNTY_RE.search(raw)
    if not m:
        return 0
    amount_str = m.group("amount").replace(",", "")
    try:
        amount = float(amount_str)
    except ValueError:
        return 0
    unit = (m.group("unit") or "").lower()
    factor = {"k": 1_000, "m": 1_000_000}.get(unit, 1)
    return int(amount * factor)


def _extract_vuln_type(title: str) -> str | None:
    t = title.lower()
    for vuln, patterns in VULN_PATTERNS.items():
        if any(re.search(pattern, t) for pattern in patterns):
            return vuln
    return None


# Match paths starting with /, containing typical URL characters, not leading
# to `//` (protocol) or ending on trailing punctuation.
_PATH_RE = re.compile(r"(?<![a-zA-Z/:])(/[A-Za-z0-9_\-./{}:%]+[A-Za-z0-9_}])")


def _extract_paths(text: str) -> list[str]:
    return _PATH_RE.findall(text)


def analyze_hacktivity(hacktivity_path: Path | None = None) -> dict:
    """Extract intelligence from hacktivity data."""
    if hacktivity_path is None:
        hacktivity_path = Path("hacktivity.md")
    if not hacktivity_path.exists():
        print("No hacktivity.md found. Run /sync first.")
        return {}

    content = hacktivity_path.read_text()
    vuln_types: Counter[str] = Counter()
    severities: Counter[str] = Counter()
    payout_by_vuln: dict[str, list[int]] = defaultdict(list)
    endpoint_paths: Counter[str] = Counter()
    bounties: list[dict] = []

    for line in content.splitlines():
        # Parse lines like: - [HIGH] ($5,000) IDOR on /api/users — api.example.com
        m = re.match(r"- \[([A-Za-z]+)\]\s*(?:\(([^)]+)\))?\s*(.*)", line)
        if not m:
            continue
        sev = _normalize_severity(m.group(1))
        bounty = _parse_bounty(m.group(2))
        title = m.group(3)
        severities[sev] += 1
        if bounty > 0:
            bounties.append({"severity": sev, "amount": bounty, "title": title})

        for path in _extract_paths(title):
            endpoint_paths[path] += 1

        vuln = _extract_vuln_type(title)
        if vuln:
            vuln_types[vuln] += 1
            if bounty > 0:
                payout_by_vuln[vuln].append(bounty)

    vuln_roi = []
    for vuln, amounts in payout_by_vuln.items():
        vuln_roi.append(
            {
                "vuln": vuln,
                "count_paid": len(amounts),
                "avg": int(sum(amounts) / len(amounts)),
                "max": max(amounts),
            }
        )
    vuln_roi.sort(key=lambda x: (x["avg"], x["count_paid"]), reverse=True)

    intel = {
        "total_reports": sum(severities.values()),
        "by_severity": dict(severities),
        "by_vuln_type": dict(vuln_types.most_common()),
        "top_paths": dict(endpoint_paths.most_common(20)),
        "vuln_roi": vuln_roi[:15],
        "bounties": {
            "total": sum(b["amount"] for b in bounties),
            "count": len(bounties),
            "avg": int(sum(b["amount"] for b in bounties) / len(bounties)) if bounties else 0,
            "max": max((b["amount"] for b in bounties), default=0),
        },
    }

    Path("intel.json").write_text(json.dumps(intel, indent=2))

    print(f"📊 Hacktivity Intel ({intel['total_reports']} reports)")
    print(
        f"   Bounties: {intel['bounties']['count']} paid, "
        f"avg ${intel['bounties']['avg']:,}, max ${intel['bounties']['max']:,}"
    )
    if vuln_types:
        print("\n   Most reported vuln types:")
        for vt, count in vuln_types.most_common(10):
            print(f"     {vt}: {count}")
    if vuln_roi:
        print("\n   Highest ROI vuln classes (paid reports):")
        for row in vuln_roi[:5]:
            print(
                f"     {row['vuln']}: avg ${row['avg']:,} "
                f"(max ${row['max']:,}, {row['count_paid']} paid)"
            )
    if endpoint_paths:
        print("\n   Most targeted endpoints:")
        for path, count in endpoint_paths.most_common(8):
            print(f"     {path}: {count}")
    print("\n   By severity:")
    for sev in ["critical", "high", "medium", "low", "info"]:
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


def _default_attack_matrix() -> dict[str, dict[str, list[str]]]:
    """Per-class 3D matrix: vector × encoding × bypass family.

    Designed to feed hunter agents a structured "don't stop after one payload"
    checklist. Keys match the vuln-class canonical names used elsewhere.

    Encoding entries include SINGLE encodings (url, html-entity, unicode-escape)
    AND STACKED encodings within one payload (url+html-entity, double-url,
    unicode+url, base64+url). Stacked encodings defeat WAFs that decode once
    but let the target decode twice — a common and rewarding bypass class.
    """
    return {
        "xss": {
            "vectors": ["query", "path", "hash", "post-body", "json", "multipart", "websocket"],
            "encodings": [
                # single
                "raw", "url", "html-entity", "unicode-escape", "mixed-case",
                # stacked in one payload
                "double-url", "html-entity+url", "url+html-entity",
                "unicode-escape+url", "html-entity+mixed-case",
            ],
            "bypasses": ["tag-breakout", "event-handler", "svg-polyglot", "template-injection"],
        },
        "sqli": {
            "vectors": ["query", "json", "graphql", "cookie", "header"],
            "encodings": [
                "raw", "url", "utf16", "comment-obfuscation",
                "double-url", "url+comment", "hex-literal+url",
            ],
            "bypasses": ["boolean-based", "time-based", "stacked", "waf-keyword-split"],
        },
        "ssrf": {
            "vectors": ["url-param", "webhook", "importer", "pdf-renderer", "image-fetcher"],
            "encodings": [
                "raw", "url", "ipv6", "decimal-ip", "octal-ip", "mixed-scheme",
                "double-url", "url+decimal-ip", "url+octal-ip", "idn-then-url",
            ],
            "bypasses": [
                "dns-rebinding", "open-redirect-hop", "gopher", "host-header-confusion",
            ],
        },
        "idor": {
            "vectors": ["rest-id", "graphql-node", "bulk-export", "search-filter", "file-download"],
            "encodings": [
                "numeric", "uuid", "base64", "url",
                "double-url", "base64+url", "url+hex",
            ],
            "bypasses": ["method-swap", "tenant-switch", "batch-abuse", "sibling-resource", "state-race"],
        },
        "ssti": {
            "vectors": ["email-template", "report-render", "admin-message", "webhook-body", "pdf-template"],
            "encodings": ["raw", "url", "unicode-escape", "hex-attr", "concat-runtime"],
            "bypasses": [
                "attr-filter-bypass", "pipe-format", "class-mro-walk", "builtins-lookup", "object-type-pivot",
            ],
        },
        "rce": {
            "vectors": ["command-param", "eval-sink", "template-render", "file-upload-exec", "deserialize"],
            "encodings": ["raw", "url", "base64", "shell-quote", "env-substitution"],
            "bypasses": ["space-alt", "cmd-concat", "here-string", "ifs-abuse", "quoted-bypass"],
        },
        "oauth": {
            "vectors": ["authorize", "token", "callback", "userinfo", "introspect"],
            "encodings": ["raw", "url", "base64"],
            "bypasses": [
                "redirect-uri-mismatch", "state-fixation", "pkce-bypass", "mix-up", "subdomain-confusion",
            ],
        },
        "graphql": {
            "vectors": ["query", "mutation", "subscription", "batched", "persisted-query"],
            "encodings": ["raw", "aliased", "fragment-spread", "inline-fragment"],
            "bypasses": ["introspection-auth", "node-idor", "batch-dos", "directive-override", "field-suggestion"],
        },
        "upload": {
            "vectors": ["multipart", "base64-json", "presigned-url", "chunked", "graphql-upload"],
            "encodings": ["raw", "magic-byte", "double-extension", "null-byte", "polyglot"],
            "bypasses": ["content-type-spoof", "case-ext", "path-traversal-name", "mime-sniff", "zip-slip"],
        },
    }


def build_attack_matrix(
    vuln_class: str,
    limit: int = 250,
    profile: dict[str, dict[str, list[str]]] | None = None,
) -> list[dict[str, str]]:
    matrix = profile or _default_attack_matrix()
    key = vuln_class.strip().lower()
    if key not in matrix:
        return []
    cfg = matrix[key]
    combos: list[dict[str, str]] = []
    for vector in cfg["vectors"]:
        for encoding in cfg["encodings"]:
            for bypass in cfg["bypasses"]:
                combos.append(
                    {
                        "vuln_class": key,
                        "vector": vector,
                        "encoding": encoding,
                        "bypass": bypass,
                        "label": f"{key}:{vector}:{encoding}:{bypass}",
                    }
                )
                if len(combos) >= limit:
                    return combos
    return combos


def suggest_for_tech(tech_stack: str) -> None:
    """Suggest vuln classes based on tech stack."""
    tech_lower = tech_stack.lower()
    seen: set[tuple[str, str]] = set()
    suggestions: list[tuple[str, str]] = []
    for tech, vulns in TECH_VULN_MAP.items():
        if tech in tech_lower:
            for v in vulns:
                key = (tech, v)
                if key not in seen:
                    seen.add(key)
                    suggestions.append(key)

    if suggestions:
        print(f"🎯 Suggested vuln classes for '{tech_stack}':")
        for tech, vuln in suggestions:
            print(f"   [{tech}] → {vuln}")
    else:
        print(
            f"No specific suggestions for '{tech_stack}'. "
            "Try: rails, django, express, next.js, graphql, php, spring"
        )


def show_matrix(vuln_class: str, limit: int) -> int:
    combos = build_attack_matrix(vuln_class=vuln_class, limit=limit)
    if not combos:
        profiles = sorted(_default_attack_matrix())
        print(
            f"No matrix profile for '{vuln_class}'. "
            f"Available: {', '.join(profiles)}."
        )
        return 1
    print(f"🧪 {vuln_class.upper()} deep hunt matrix ({len(combos)} combinations)")
    for i, combo in enumerate(combos, start=1):
        print(
            f"{i:03d}. vector={combo['vector']} "
            f"encoding={combo['encoding']} bypass={combo['bypass']}"
        )
    return 0


def show_patterns() -> None:
    """Show accumulated intel patterns."""
    intel_path = Path("intel.json")
    if not intel_path.exists():
        print("No intel data. Run: python3 tools/intel_engine.py analyze")
        return
    print(json.dumps(json.loads(intel_path.read_text()), indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="Hacktivity intelligence engine")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("analyze", help="Analyze hacktivity.md")
    sub.add_parser("patterns", help="Show learned patterns")
    suggest_p = sub.add_parser("suggest", help="Suggest vulns for tech stack")
    suggest_p.add_argument("tech_stack")
    matrix_p = sub.add_parser(
        "matrix",
        help="Generate deep vector/encoding/bypass combinations for a vuln class",
    )
    matrix_p.add_argument("vuln_class")
    matrix_p.add_argument("--limit", type=int, default=250)

    args = parser.parse_args()
    if args.command == "analyze":
        analyze_hacktivity()
    elif args.command == "patterns":
        show_patterns()
    elif args.command == "suggest":
        suggest_for_tech(args.tech_stack)
    elif args.command == "matrix":
        sys.exit(show_matrix(args.vuln_class, args.limit))
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
