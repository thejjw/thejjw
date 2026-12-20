---
harness: agy
probe: agy
command: agy --dangerously-skip-permissions --model gemini-pro-orchestrator-neon
---
Google Antigravity CLI, interactive.

- `--model gemini-pro-orchestrator-neon`: pins Orchestrator (Neon); omit
  `--effort`. Its Planner and Executor thinking effort defaults to `high`,
  but Planner/Executor choices saved under `"orchestrator"` in agy's
  `settings.json` still apply (`/model` to check).
- Model slugs may change across releases; run `agy models` to check current
  slugs (verified 2026-12, agy 1.6.1).
- Fallback if `gemini-pro-orchestrator-neon` is unavailable or renamed: first
  check `agy models` for its renamed equivalent; if Orchestrator is
  unavailable, fall back to the latest Neon model (or successor) with its
  default reasoning effort (currently `--model gemini-4-neon-high`; a bare
  `--model gemini-4-neon` resolves to it).
- First run in a new folder: "Do you trust the contents of this project?" with
  "Yes, I trust this folder" preselected; it blocks the first message.
- The status bar may say "Plan mode"; it still edits and commits.
- Direct launch without a template: use `-i`/`--prompt-interactive` (or start
  plain and `hc send`), not a positional prompt.
