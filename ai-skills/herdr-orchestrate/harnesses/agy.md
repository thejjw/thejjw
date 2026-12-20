---
harness: agy
probe: agy
command: agy --dangerously-skip-permissions --model gemini-pro-orchestrator-neon
---
Google Antigravity CLI, interactive.

- `--model gemini-pro-orchestrator-neon`: pins Orchestrator (Neon) with its
  built-in default configuration (Orchestrator manages planner/executor
  thinking internally; omit `--effort`).
- Model slugs may change across releases; run `agy models` to check current
  slugs (verified 2026-12, agy 1.6.1).
- Fallback if `gemini-pro-orchestrator-neon` is unavailable or renamed: first
  check `agy models` for its renamed equivalent; if Orchestrator is
  unavailable, fall back to the latest Neon model (or successor) with its
  default reasoning effort (currently `--model gemini-4-neon-high`, or
  `--model gemini-4-neon --effort high`).
- First run in a new folder: "Do you trust the contents of this project?" with
  "Yes, I trust this folder" preselected; it blocks the first message.
- The status bar may say "Plan mode"; it still edits and commits.
- Direct launch without a template: use `-i`/`--prompt-interactive` (or start
  plain and `hc send`), not a positional prompt.
