---
harness: claude
probe: claude
command: claude --dangerously-skip-permissions --model opus --effort medium
---
Anthropic Claude Code, interactive.

- `--model opus`: floating alias for the latest Opus model (Opus 5.5 as of
  2026-12).
- `--effort medium`: pins Opus's unconfigured default reasoning effort so
  sessions do not inherit a different `effortLevel` saved in
  `~/.claude/settings.json` (verified 2026-12, Claude Code 2.1.353).
- `--dangerously-skip-permissions`: no tool approval prompts. Until bypass
  mode has been accepted once on a machine, Claude may first ask to confirm
  it (not seen in testing; the setting that skips it, reportedly
  `skipDangerousModePermissionPrompt`, is unverified). That is a permission
  question, not a folder trust prompt: ask the user.
- First run in a new folder: "Trust this folder?" with "No, exit" preselected:
  answer with `down` then `enter`, never plain `enter`. It blocks the first
  message (tested 2026-12, Windows).
