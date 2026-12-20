---
harness: codex
probe: codex
command: codex --no-daemon --dangerously-bypass-approvals-and-sandbox -m gpt-6.3-astra -c model_reasoning_effort=medium
paste_gap_ms: 1500
---
OpenAI Codex CLI, interactive.

- `--no-daemon`: without it Codex runs its commands outside hc (Herdr manual).
- `--dangerously-bypass-approvals-and-sandbox`: skips command approvals and
  disables the Codex sandbox, including for read-only roles.
- `-m gpt-6.3-astra -c model_reasoning_effort=medium`: pins the latest Astra
  model with its unconfigured default reasoning level (`medium`), overriding
  the model and effort in `~/.codex/config.toml`. The catalog lists no floating
  alias for Astra. Check current slugs and `default_reasoning_level` with
  `codex debug models` (verified 2026-12, codex-cli 0.179.0). `-c`/`--config`
  is marked deprecated in `codex --help`, so re-verify on upgrades.
- Fallback if Astra is unavailable or fails: use the latest Sol model with its
  unconfigured default reasoning level from `codex debug models` (currently
  `-m gpt-6.2-sol -c model_reasoning_effort=low`).
- `paste_gap_ms: 1500`: with less, the pasted first message is left in the input
  box unsubmitted (tested 2026-12, Windows).
- First run in a new folder: a directory picker ("Use session directory" /
  "Use current directory": pick the current one) and then a trust prompt
  ("Trust and continue" is preselected). Both swallow the first message.
- Seasonal popups (e.g. "2026 Codex Recap") also block it; `esc` dismisses.
