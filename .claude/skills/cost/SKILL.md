---
name: cost
description: "Show cost tracking and ROI for this engagement."
disable-model-invocation: false
---
Show engagement cost data.

Run these in sequence:
1. `uv run python3 $CLAUDE_PROJECT_DIR/tools/cost.py summary`
2. `uv run python3 $CLAUDE_PROJECT_DIR/tools/cost.py roi`
3. Provide analysis: which agents consumed the most, whether the spend is justified by findings.
