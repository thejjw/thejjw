---
name: herdr-orchestrate
description: Drive other coding-agent harnesses (Codex, Antigravity CLI agy, omp, Claude Code, OpenCode, ...) through Herdr's hc CLI so several models work on one task, here or on other machines. Use when asked to have other agents or models review, implement, or check work, to run agents in sequence or in parallel, or to orchestrate agents with herdr/hc.
metadata:
  audience: agents
  auth: none
---

# Orchestrate agent harnesses with Herdr (hc)

Herdr's `hc` CLI starts programs in terminals that stay alive, detects when a
coding agent is working, blocked or done, and lets one agent drive others.
`hc --help` and `hc <command> --help` are the reference; this skill adds the
working routine and per-harness details.

## Before starting

- Check `hc` resolves (`hc --version`). If not, Herdr is not installed here: stop and say so.
- `HC_TERMINAL_ID` set means you run inside Herdr: terminals you start become
  your children and Herdr types short `<hc>` notes into your input when they
  finish or block. Without it, `hc run`/`hc wait` still work, just no notes.
- `hc ls --table` shows live terminals; `hc machine ls` shows other machines.
- Only start harnesses that resolve on the target machine (`Get-Command` / `command -v`).

## Launching each harness unattended

Pass the task as the harness's initial prompt. Use `--` before the program so
hc does not parse its flags.

| Harness | Command after `hc run --bg --name <n> --cwd <dir> --` |
| --- | --- |
| Codex | `codex --dangerously-bypass-approvals-and-sandbox "<task>"` |
| Antigravity CLI | `agy --dangerously-skip-permissions -i "<task>"` |
| omp | `omp "<task>"` |
| Claude Code | `claude --dangerously-skip-permissions "<task>"` |
| OpenCode | `opencode --prompt "<task>"` (TUI with an initial prompt) |

Known quirks:

- agy asks "Do you trust the contents of this project?" the first time in a
  folder and shows as blocked. Read it (`hc read <n>`), and if it is that
  prompt for the folder you intended, answer with `hc keys <n> enter`.
- agy's status bar may say "Plan mode" yet it still edits and commits.
- Without the bypass flags, agents stop at approval prompts and show as blocked.
- Skip-permission flags give the agent full control of the account. Use them
  only for work the user asked for, in the repo they named.

Long prompts: write the task to a file and pass its text, e.g. in PowerShell
`$p = (Get-Content -Raw task.txt).Trim()`. Avoid double quotes inside the task
on Windows PowerShell 5.1, which mangles them when passing native arguments.

## The routine

1. Fix a baseline: clean `git status`, then `git tag <name>-base` so the review
   covers exactly the agents' work.
2. Start one agent: `hc run --bg --name codex --cwd <repo> -- codex ... "<task>"`.
3. About 20-30 s later, `hc read <n>` once to confirm it took the task and is
   not stuck on a prompt.
4. Wait: `hc wait <n> --timeout 590` (`--json` for scripts). `reason:"timeout"`
   with `status:"working"` only means it is still busy: wait again. Do not
   poll with sleep. `status:"blocked"` means it needs input: `hc read` it.
5. When `status:"done"`: `git status` (should be clean), `git log <base>..HEAD`,
   and `hc read <n>` for its summary. If it left uncommitted changes or broke
   something, stop and ask the user instead of cleaning up after it.
6. `hc kill <n>`, then start the next agent.
7. After all agents: review every commit (`git log --stat <base>..HEAD`, `git show`),
   run the project's test suite, and report per commit: keep / follow-up /
   revert, with reasons. Do not revert or amend without the user's approval.
   A reviewer that did not write the commits (a subagent or another harness)
   gives a less anchored review.

## Sequential vs parallel

- Same repo and branch: run agents one at a time. Parallel agents in one
  working tree overwrite each other and mix commits.
- Parallel is fine for read-only work (reviews, research) or separate
  worktrees/clones: start several with `--bg`, then `hc wait --children all`
  (or `--children any` to handle each as it finishes).

## Prompt checklist for each agent

- The target (files/area) and the goal; let it choose scope if the user did.
- Read AGENTS.md / CLAUDE.md and follow repo conventions.
- Commit rules: branch or main as the user said, one logical change per
  commit, the repo's message style, never push.
- Run the relevant tests before each commit; never commit failing tests.
- Do not run commands that change this machine or external services beyond
  the task (installers, PATH, registry, deploys, network writes).
- Earlier agents may have committed: read `git log <base>..HEAD` first, build
  on it, do not redo or revert it.
- When finished, print a short summary of the commits and stop.

## Other machines

- `hc run --on <machine> --bg --name <n> -- <cmd>` runs there; the address is
  `<machine>/<t>`, and `hc read/wait/kill` take it.
- `--cwd` defaults to that machine's home; give a path that exists there.
- The harness must be installed and signed in on that machine.
- `hc exec --on <machine> "<cmd>"` runs a one-off command and returns its output.

## Useful extras

- `hc send <n> "<text>"`: follow-up message to an agent that is idle.
- `hc interrupt <n>`: stop its current turn.
- `hc attach <n>`: tell the user they can watch or take over an agent this way.
- `hc templates`: saved commands, run as `hc run <template> "<task>"`.
