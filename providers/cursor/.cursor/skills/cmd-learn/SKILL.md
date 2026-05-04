---
name: learn
description: "Record a platform response and update learning. Usage: /learn <report_id> <status> [--bounty 500] [--vuln-type XSS]"
---

Record platform response: $ARGUMENTS

1. Parse arguments and run: `uv run python3 ../../tools/response_tracker.py log $ARGUMENTS`
2. Also update brain: `uv run python3 ../../tools/brain.py log "Report response: $ARGUMENTS"`
3. Sync to global brain: `uv run python3 ../../tools/global_brain.py sync-from-local`
4. Show updated insights: `uv run python3 ../../tools/response_tracker.py insights`
