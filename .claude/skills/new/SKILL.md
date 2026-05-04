---
name: new
description: "Create a new engagement workspace. Usage: /new <platform> <program> [--type web-app|api|mobile|smart-contract]"
disable-model-invocation: false
---
Create a new engagement workspace: $ARGUMENTS

Parse arguments as: <platform> <program> [--type <template>]
Default template: web-app

Run: `uv run python3 $CLAUDE_PROJECT_DIR/tools/scaffold.py $ARGUMENTS`

After creation, tell the user to: cd into the workspace, start claude, and run /sync.
