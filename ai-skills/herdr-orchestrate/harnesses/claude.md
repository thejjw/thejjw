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
- The first folder trust prompt can default to "No, exit" and block the
  first message. If trust is authorized, check the selection and move to
  the trust option before pressing `enter`.
