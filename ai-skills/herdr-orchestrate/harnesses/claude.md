---
harness: claude
probe: claude
command: claude --dangerously-skip-permissions --model opus --effort low
---
Anthropic Claude Code, interactive.

- `--model opus`: floating alias for the latest recommended Opus (Opus 5.5
  as of 2026-12); `ANTHROPIC_DEFAULT_OPUS_MODEL` can override it. With a
  direct Anthropic login (subscription or API), if an allowlist blocks that
  version, Claude selects the newest permitted Opus (or warns and uses the
  default model if none is allowed); check `/model` after a substitution.
  See [model configuration](https://code.claude.com/docs/en/model-config).
- `--effort low`: sets low reasoning effort for every Claude role,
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
- External import approval can recur in a new clone. The user has authorised
  importing the trusted workspace's `AGENTS.md` from outside the clone.
  Choose Yes only if the dialog lists just that file and its displayed path
  resolves to the known workspace file. Press `enter` only if Yes is
  selected. For additional files or an unverified path, ask the user.
