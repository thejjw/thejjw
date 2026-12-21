---
harness: omp
probe: omp
command: omp
---
oh-my-pi coding agent, interactive. No approval prompts by default.

- One-off model/thinking overrides: pass `--model <provider/slug>` and
  `--thinking <level>` (`off|minimal|low|medium|high|xhigh|max|persistent|auto`).
  Check exact model IDs and supported levels with `omp models [provider]`.
  Example presets (verified 2026-12, omp 19.8.6):
  - `omp --model coralbricks-subscription/deepseek-v4.1-flash-value --thinking max`
  - `omp --model minimax-code/DeepSeek-Flash --thinking max`
  - `omp --model opencode-go/deepseek-v4.1-flash --thinking max`
- No first-run trust prompt seen; the non-blocking "Update Available"
  startup banner did not interfere with `hc send` (tested 2026-12, Windows).
- On Windows the npm package installs an `omp` shell shim, which is what the
  template's `sh` finds. For a direct launch without a template, invoke via
  `sh -c 'omp ...'` or `omp.cmd`.
