---
name: correlate
description: "Run the finding correlation engine to discover attack chains from individual findings."
disable-model-invocation: false
---
Find attack chains by correlating all known findings.

1. `uv run python3 $CLAUDE_PROJECT_DIR/tools/statusline.py --compact` — show current state
2. Launch `correlator` agent: "Analyze ALL findings in brain and findings.json. Find attack chains where one finding enables another. Document each chain with combined CVSS 4.0 and end-to-end reproduction steps."
3. After agent returns, update brain with discovered chains.
4. Show the user any new high-impact chains found.
