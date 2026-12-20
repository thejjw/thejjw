---
name: herdr-orchestrate
description: Drive other coding-agent harnesses (e.g. Codex, Antigravity CLI agy, omp, Claude Code, OpenCode) through Herdr's hc CLI so several models work on one task, here or on other machines. Use when asked to have other agents or models review, implement, or check work, or to orchestrate agents with herdr/hc. Adds harness launch flags and a shared-repo routine on top of Herdr's own manual (hc --skill).
metadata:
  audience: agents
  auth: none
---

# Orchestrate agent harnesses with Herdr (hc)

## Step 1: read Herdr's manual

Run `hc --skill` and follow it. It is Herdr's own, current manual for agents:
delegating with `hc run --bg`, waiting (one `hc wait` per tool call, never a
loop), reading results, `<hc from=...>` notes, templates, other machines and
cleanup. If `hc` does not resolve, Herdr is not installed here: stop and say so.

This skill only adds what that manual cannot know: how to launch each
harness unattended, and a routine for several agents changing one repo.

## Launching each harness

First check `hc templates`; a template for the harness wins over this table.
Otherwise start the harness directly with the task as its first prompt:
`hc run --bg --name <n> --cwd <dir> -- <command below>`.

| Harness | Command |
| --- | --- |
| Codex | `codex --no-daemon --dangerously-bypass-approvals-and-sandbox "<task>"` |
| Antigravity CLI | `agy --dangerously-skip-permissions -i "<task>"` |
| omp | `omp "<task>"` |
| Claude Code | `claude --dangerously-skip-permissions "<task>"` |
| OpenCode | `opencode --prompt "<task>"` |

- Codex needs `--no-daemon`, or its commands run outside hc (Herdr manual).
- The skip-permission flags give the agent full control of the account. Use
  them only for work the user asked for, in the repo they named. Without them
  the agents stop at approval prompts and show as blocked.
- agy asks "Do you trust the contents of this project?" the first time in a
  folder and shows as blocked. `hc read` it; if it is that prompt for the
  folder the user named, "Yes" is preselected: `hc keys <n> enter`. Any other
  blocked prompt is a decision for the user: ask them.
- agy's status bar may say "Plan mode"; it still edits and commits.
- Windows PowerShell 5.1 mangles double quotes inside native arguments: keep
  them out of the task text. For long tasks, keep the text in a file and pass
  `(Get-Content -Raw task.txt).Trim()`.

## Several agents changing one repo

1. Clean `git status`, then `git tag <name>-base` so the review covers exactly
   the agents' work.
2. Run the agents one at a time. Parallel agents in one working tree overwrite
   each other and mix commits; run in parallel only read-only work or agents in
   separate worktrees or clones.
3. For each agent: start it, `hc read` it once after about 30 s to confirm it
   took the task, then `hc wait` until `done`.
4. Between agents: `git status` must be clean; list `git log <base>..HEAD` and
   `hc read` its summary. If it left uncommitted changes or failing tests,
   stop and ask the user rather than cleaning up after it.
5. `hc kill <n>` and `hc rm <n>`, then start the next agent.
6. After the last agent: review every commit (`git show`), run the project's
   test suite, and report per commit keep / follow-up / revert with reasons.
   A reviewer that did not write the commits gives a less anchored review.
   Do not revert or amend without the user's approval.

## Task text checklist (same text for every agent)

- Target and goal; let the agent choose scope if the user did.
- Read AGENTS.md / CLAUDE.md and follow the repo's conventions.
- Commit rules: the branch the user named, one logical change per commit, the
  repo's message style, never push.
- Run the relevant tests before each commit; never commit failing tests.
- Do not run anything that changes this machine or outside services beyond the
  task (installers, PATH, registry, deploys).
- Read `git log <base>..HEAD` first: build on earlier agents' commits, do not
  redo or revert them.
- No subagents or further agents unless assigned.
- Finish with a short summary of the commits, then stop.
