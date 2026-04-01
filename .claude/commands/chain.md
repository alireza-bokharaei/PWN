---
name: chain
description: "Build deep exploit chains — given bug A, recursively walk the chain graph. No depth limit. Supports 2-link to 10+ link chains. Usage: /chain (then describe bug A)"
---
Build a deep exploit chain from a confirmed finding.

## Process
1. Ask user to describe bug A (or read from latest brain confirmed finding)
2. Launch `chain-builder` agent:
   "Given this confirmed bug: [A details].
   Walk the capability→next-bug table. At each step:
   - Map what you HAVE (capabilities from all confirmed links so far)
   - Search for the next link where your current capability is the input
   - Test the top candidate
   - If confirmed, extend the chain and keep walking
   - Stop when you reach a terminal impact (ATO, RCE, mass data exfil) or 3 candidates fail"
3. If writeup-search MCP is available, also instruct:
   "Use search_writeups at each chain step to find proven extensions from real-world reports"
4. Show the full chain with depth, capabilities at each link, and terminal impact
5. If chain reaches terminal impact: suggest `/validate` then `/report`
6. If chain is partial: show what's confirmed, what's needed to extend

## Deep Chain Examples
- 2-link: IDOR GET → IDOR DELETE (same path) = High
- 3-link: Open redirect → OAuth code theft → token exchange = Critical ATO
- 4-link: S3 listing → JS bundle → OAuth secret → PKCE bypass = Critical ATO
- 9-link: Self-XSS → drag-drop → postMessage → cookie bomb → ATO (Renwa 2026)

The chain-builder has no depth limit. It walks the graph until it hits a terminal impact or runs out of candidates. Each link's output feeds the next link's input.

Time-box: 20 minutes per link. If 3 candidates fail at any depth, report the chain so far.
