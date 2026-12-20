---
harness: codex
probe: codex
command: codex --no-daemon --dangerously-bypass-approvals-and-sandbox
paste_gap_ms: 1500
---
OpenAI Codex CLI, interactive.

- `--no-daemon`: without it Codex runs its commands outside hc (Herdr manual).
- `--dangerously-bypass-approvals-and-sandbox`: no approval prompts, so it can
  edit and commit unattended.
- `paste_gap_ms: 1500`: with less, the pasted first message is left in the input
  box unsubmitted (tested 2026-12, Windows).
- First run in a new folder: a directory picker ("Use session directory" /
  "Use current directory": pick the current one) and then a trust prompt
  ("Trust and continue" is preselected). Both swallow the first message.
- Seasonal popups (e.g. "2026 Codex Recap") also block it; `esc` dismisses.
