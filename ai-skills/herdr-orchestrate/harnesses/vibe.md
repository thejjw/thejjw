---
harness: vibe
probe: vibe
command: vibe --auto-approve --trust
paste_gap_ms: 800
---
Mistral Vibe CLI, interactive, with its configured default model.
Behavior below tested 2027-01 on Windows with vibe 3.2.10 and hc 0.1.23.

- `--auto-approve`: runs every tool call without asking, including for
  read-only roles. Ignored when the config sets `enable_auto_approve = false`.
- `--trust`: trusts the `--cwd` folder for this run only, so its `AGENTS.md`
  and `.vibe/` config load without the trust prompt. Nothing is saved.
- `paste_gap_ms`: with 200 or less, the pasted first message stays in the
  input box unsubmitted; 400 worked, 800 leaves margin.
- Vibe reports its own status to Herdr, so `hc wait` works as usual.
- Steering: while Vibe is working, `hc send` queues the message until the
  turn ends ("Queued - Enter to steer"). To deliver it now, leave the input
  box empty and run `hc keys <n> enter` once per queued message. Use
  `hc read <n>` to confirm the queue is empty.
- Sign-in: if "Welcome to Mistral Vibe" appears, no account or model provider
  is set up. Ask the user to run `vibe --setup`; do not continue the wizard.
- Update dialog ("A new Vibe release is available"): it blocks the first
  message. Keep the current version with `hc keys <n> right enter`; the held
  task is then sent. Do not pick "Update now": on Windows an update needs
  every Vibe session closed.
- Model override: launch directly with `--model <alias>` and
  `--thinking <level>` (`off|low|medium|high|xhigh|max`). Neither is saved.
  Aliases come from `/model` or the user's `config.toml`.
- Direct launch without a template: a positional argument is the prompt.
  Avoid `-p`, which runs headless and exits.
