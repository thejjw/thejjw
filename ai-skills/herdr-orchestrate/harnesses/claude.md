---
harness: claude
probe: claude
command: claude --dangerously-skip-permissions
---
Anthropic Claude Code, interactive.

- `--dangerously-skip-permissions`: no tool approval prompts. Until the user
  has accepted bypass mode once on a machine (or set
  `skipDangerousModePermissionPrompt`), Claude first asks to confirm it. That
  is a permission question, not a folder trust prompt: ask the user.
- First run in a new folder: "Trust this folder?" with "No, exit" preselected:
  answer with `down` then `enter`, never plain `enter`. It blocks the first
  message.
