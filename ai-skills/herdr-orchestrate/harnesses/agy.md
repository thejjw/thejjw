---
harness: agy
probe: agy
command: agy --dangerously-skip-permissions --model gemini-4-neon-medium
---
Google Antigravity CLI, interactive.

- `--dangerously-skip-permissions`: skips routine tool approval prompts
  (explicit deny rules, system command denylist, admin controls, and `/plan`
  plan-approval prompts still apply).
- `--model gemini-4-neon-medium`: pins Gemini 4 Neon at `medium` reasoning
  effort (equivalent to `--model gemini-4-neon --effort medium`), ignoring
  saved model and effort choices in `settings.json`. Other effort variants
  use `-low`, `-high`, or `-xhigh` (or `--effort <level>`).
- Model slugs may change across releases; run `agy models` to check current
  slugs (slugs verified 2026-12, agy 1.6.1; flags and behavior checked on
  agy 1.6.4).
- Fallback if `gemini-4-neon-medium` is unavailable or renamed: check
  `agy models` for the renamed Neon (or successor) slug and pin `medium` via
  its `-medium` slug or `--model <base> --effort medium`. Passing a base slug
  like `--model gemini-4-neon` without `--effort` keeps saved per-family
  effort choices in `settings.json`, otherwise uses the server-configured
  default, falling back to `medium` if available or the lowest available
  level (see `agy changelog`).
- Optional Orchestrator choice (not default): launch directly with
  `agy --dangerously-skip-permissions --model gemini-pro-orchestrator-neon`
  and omit `--effort` (not adjustable at the top level for Orchestrator).
  Planner and Executor each default to `high` if available, otherwise the
  highest level the model offers. Choices saved under `"orchestrator"` in
  agy's `settings.json` (`orchestrator.planner` / `orchestrator.executor`)
  still apply (`/model` to check). In Orchestrator mode, the status bar may
  say "Plan mode" during planning turns; it still hands off to execution to
  edit and commit (unlike explicit `--mode plan` or `/plan`, which wait for
  plan approval).
- First run in a new folder: "Do you trust the contents of this project?" with
  "Yes, I trust this folder" preselected; it blocks the first message.
- Release announcements (e.g. "Introducing Gemini Helium") may appear on
  startup; a template launch still sent and started the task, and `esc`
  dismisses the announcement if needed (tested 2026-12, Windows).
- Direct launch without a template: use `-i`/`--prompt-interactive` (or start
  plain and `hc send`), not a positional prompt.
