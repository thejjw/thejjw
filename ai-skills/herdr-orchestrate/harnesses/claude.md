---
harness: claude
probe: claude
command: claude --dangerously-skip-permissions --model opus --effort medium
---
Anthropic Claude Code, interactive.

- `--model opus`: floating alias for the latest Opus model (Opus 5.5 as of
  2026-12). No fallback order needed: if an organization blocks that
  version, the alias resolves to the newest Opus it permits.
- `--effort medium`: pins Opus 5.5's unconfigured default reasoning effort,
  overriding a level saved per model under `modelSettings` in
  `~/.claude/settings.json`. A `CLAUDE_CODE_EFFORT_LEVEL` environment
  variable still outranks it (verified 2026-12, Claude Code 2.1.353).
- `--dangerously-skip-permissions`: no tool approval prompts. Until bypass
  mode has been accepted once on a machine, Claude may first ask to confirm
  it (accepting it writes `skipDangerousModePermissionPrompt: true` to user
  settings, per Claude Code's settings reference). That is a permission
  question, not a folder trust prompt: ask the user.
- First run in a new folder: "Trust this folder?" with "No, exit" preselected:
  answer with `down` then `enter`, never plain `enter`. It blocks the first
  message (tested 2026-12, Windows).
