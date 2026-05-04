---
name: status
description: "Show engagement dashboard with program info, scope, brain state, findings, agent activity, and cost estimate."
---

Show the engagement status dashboard.

Run `uv run python3 ../../tools/statusline.py` to display the full dashboard.

After displaying, offer relevant next actions based on the state:
- If no scope: suggest `/sync`
- If no brain: suggest `/brain init`
- If no findings: suggest `/quickscan` or `/fullscan`
- If findings but no reports: suggest `/report`
- If exhausted vectors are high: suggest focusing on untested areas
