---
name: quality
description: "Score a report draft before submission. Usage: /quality <draft-path-or-finding-description>"
disable-model-invocation: false
---
Quality-check a report draft: $ARGUMENTS

1. If a file path is given, read the draft file.
2. Launch `quality-check` agent with the draft content.
3. Show the score and any issues to fix.
4. If score < 7, recommend specific improvements.
5. If score >= 7, confirm the report is ready for submission.
