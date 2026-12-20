---
harness: claude
probe: claude
command: claude --dangerously-skip-permissions
---
Anthropic Claude Code, interactive.

- `--dangerously-skip-permissions`: no tool approval prompts.
- First run in a new folder: "Trust this folder?" with "No, exit" preselected:
  answer with `down` then `enter`, never plain `enter`. It blocks the first
  message.
