---
harness: opencode
probe: opencode
command: opencode
paste_gap_ms: 800
---
OpenCode TUI, interactive, with its configured default model.

- `paste_gap_ms`: without it the pasted first message stays in the input box
  unsubmitted (tested 2026-12, Windows; 400 worked, 800 leaves margin).
- No first-run trust prompt seen.
- Direct launch without a template: a positional argument is `<directory>`,
  not a prompt; start plain and `hc send`, or pass `--prompt`.
