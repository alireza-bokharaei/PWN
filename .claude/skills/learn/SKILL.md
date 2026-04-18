---
name: learn
description: "Record a platform response and update learning. Usage: /learn <report_id> <status> [--bounty 500] [--vuln-type XSS]"
disable-model-invocation: true
---
Record platform response: $ARGUMENTS

1. Parse arguments and run: `python3 tools/response_tracker.py log $ARGUMENTS`
2. Also update brain: `python3 tools/brain.py log "Report response: $ARGUMENTS"`
3. Sync to global brain: `python3 tools/global_brain.py sync-from-local`
4. Show updated insights: `python3 tools/response_tracker.py insights`
