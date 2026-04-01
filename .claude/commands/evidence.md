---
name: evidence
description: "Capture evidence for a finding. Usage: /evidence screenshot or /evidence record [duration] or /evidence stop"
---
Capture evidence: $ARGUMENTS

Route based on argument:
1. If "screenshot": Run `python3 tools/capture.py screenshot`
2. If "record" or "record 30": Run `python3 tools/capture.py record --duration <seconds>` (default 30s if no duration specified)
3. If "stop": Run `python3 tools/capture.py stop`
4. If "check": Run `python3 tools/capture.py check` to show available tools

After capture, tell the user the file path and remind them to include it in the report with `/submit`.
