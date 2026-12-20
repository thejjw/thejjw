---
harness: agy
probe: agy
command: agy --dangerously-skip-permissions --model gemini-pro-orchestrator-neon
---
Google Antigravity CLI, interactive.

- `--dangerously-skip-permissions`: skips routine tool approval prompts
  (explicit deny rules and safety checks can still apply).
- `--model gemini-pro-orchestrator-neon`: pins Orchestrator (Neon); omit
  `--effort`. Planner and Executor each default to `high` if available,
  otherwise the highest level the model offers. Choices saved under
  `"orchestrator"` in agy's `settings.json` still apply (`/model` to check).
- Model slugs may change across releases; run `agy models` to check current
  slugs (verified 2026-12, agy 1.6.1).
- Fallback if `gemini-pro-orchestrator-neon` is unavailable or renamed: first
  check `agy models` for its renamed equivalent; if Orchestrator is
  unavailable, fall back to the latest Neon model (or successor) with its
  default reasoning effort. Use `--model gemini-4-neon` without `--effort`
  to follow the server default. `--model gemini-4-neon-high` pins `high`.
  If the server supplies no default, agy picks `medium` if available,
  otherwise the lowest available level (see `agy changelog`).
- First run in a new folder: "Do you trust the contents of this project?" with
  "Yes, I trust this folder" preselected; it blocks the first message.
- Release announcements (e.g. "Introducing Gemini Helium") may appear on
  startup; a template launch still sent and started the task, and `esc`
  dismisses the announcement if needed (tested 2026-12, Windows).
- The status bar may say "Plan mode"; it still edits and commits.
- Direct launch without a template: use `-i`/`--prompt-interactive` (or start
  plain and `hc send`), not a positional prompt.
