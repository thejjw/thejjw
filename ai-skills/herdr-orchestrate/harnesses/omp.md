---
harness: omp
probe: omp
command: omp
---
oh-my-pi coding agent, interactive. No approval prompts by default.

- No first-run trust prompt seen (tested 2026-12, Windows).
- On Windows the npm package installs an `omp` shell shim, which is what the
  template's `sh` finds.
