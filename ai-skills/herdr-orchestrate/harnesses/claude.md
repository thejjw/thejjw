---
harness: claude
probe: claude
command: claude --dangerously-skip-permissions --model opus --effort medium
---
Anthropic Claude Code, interactive.

- `--model opus`: floating alias for the provider's recommended Opus
  (Opus 5.5 as of 2026-12). `ANTHROPIC_DEFAULT_OPUS_MODEL` can override it.
  On the Anthropic API and Claude Platform on AWS, if an allowlist blocks
  that version, Claude selects the newest permitted Opus. If none is
  allowed, Claude warns at startup and uses the default model. Check
  `/model` after a substitution. See [model configuration](https://code.claude.com/docs/en/model-config).
- `--effort medium`: pins Opus 5.5's unconfigured default reasoning effort,
  overriding both `effortLevel` and per-model levels under `modelSettings`.
  `CLAUDE_CODE_EFFORT_LEVEL` still takes precedence and `maxEffortLevel`
  can cap effort (verified 2026-12, Claude Code 2.1.353).
- `--dangerously-skip-permissions`: skips ordinary tool approval prompts.
  Explicit `permissions.ask` rules can still prompt. Until bypass
  mode has been accepted once on a machine, Claude may first ask to confirm
  it (accepting it writes `skipDangerousModePermissionPrompt: true` to user
  settings, per Claude Code's settings reference). That is a permission
  question, not a folder trust prompt: ask the user.
- First run in a new folder: "Trust this folder?" with "No, exit" preselected:
  answer with `down` then `enter`, never plain `enter`. It blocks the first
  message (tested 2026-12, Windows).
