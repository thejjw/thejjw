---
harness: claude
probe: claude
command: claude --dangerously-skip-permissions
---
Anthropic Claude Code, interactive.

- `--dangerously-skip-permissions`: no tool approval prompts. Until bypass
  mode has been accepted once on a machine, Claude may first ask to confirm
  it (not seen in testing; the setting that skips it, reportedly
  `skipDangerousModePermissionPrompt`, is unverified). That is a permission
  question, not a folder trust prompt: ask the user.
- First run in a new folder: "Trust this folder?" with "No, exit" preselected:
  answer with `down` then `enter`, never plain `enter`. It blocks the first
  message (tested 2026-12, Windows).
