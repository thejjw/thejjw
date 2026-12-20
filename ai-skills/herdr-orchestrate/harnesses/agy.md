---
harness: agy
probe: agy
command: agy --dangerously-skip-permissions
---
Google Antigravity CLI, interactive.

- First run in a new folder: "Do you trust the contents of this project?" with
  "Yes, I trust this folder" preselected; it blocks the first message.
- The status bar may say "Plan mode"; it still edits and commits.
- Direct launch without a template: use `-i`/`--prompt-interactive` (or start
  plain and `hc send`), not a positional prompt.
