---
name: herdr-orchestrate
description: Drive other coding-agent harnesses (e.g. Codex, Antigravity CLI agy, omp, Claude Code, OpenCode, Mistral Vibe) through Herdr's hc CLI so several models work on one task, here or on other machines. Use when asked to have other agents or models review, implement, or check work, or to orchestrate agents with herdr/hc. Adds harness/role templates, startup-prompt handling and a shared-repo routine on top of Herdr's own manual (hc --skill).
metadata:
  audience: agents
  auth: none
---

# Orchestrate agent harnesses with Herdr (hc)

For questions about Claude presets, read `harnesses/claude.md` and discuss
the choices only. Do not start Herdr, install templates or test a provider
until the user requests execution.

## 1. Read Herdr's manual

Run `hc --skill` and follow it: delegating with `hc run --bg`, waiting (one
`hc wait` per tool call, never a loop), reading results, `<hc from=...>` notes,
other machines, cleanup. This skill adds only what that manual cannot know.

If `hc` does not resolve, check PATH and whether the sandbox blocks access
to the executable. On Windows, also check the usual install location by
running `& "$env:LOCALAPPDATA\Programs\herdr-core\hc.exe" --skill` in PowerShell.
If sandbox restrictions block discovery or execution, request permission
to retry `hc --skill` outside the sandbox using the absolute path. Follow
the same process for later `hc` commands as needed. If no permitted
attempt succeeds, stop and report the specific blocker.

## 2. Templates: one per harness and role

`hc templates` should list `<harness>-<role>` templates, e.g. `codex-dev`,
`agy-review`, `claude-verify`. Roles: `dev` (changes and commits), `review`,
`verify` and `critic` (read-only, web search allowed), `test-writer` (tests
only). The codex, claude, agy and vibe commands skip routine tool approvals
by design, so agents can work unattended on the task the user gave; use the
templates for that work. Read-only is an instruction, not a sandbox. The
`agy`, native `claude` and `codex` templates also pin their preferred model and
reasoning effort in `harnesses/*.md`, so sessions mostly ignore saved local
choices; the harness notes list what still applies. If a pinned model is
unavailable or renamed on a machine, follow the fallback notes in
`harnesses/<harness>.md` (launch directly with the fallback command where
the notes give one, or update the harness file and rerun the installer).

Before launching Claude Code (including `claude*` profile functions), follow
`harnesses/claude.md` for selection. Only native Claude uses `claude-<role>`.
Non-native presets require a direct launch and active preflight instead;
neither template fallback nor automatic substitution applies.
For omp, follow the model selection steps in `harnesses/omp.md`.

Before launching, resolve the coordinator's own address (`$env:HC_TERMINAL_ID`
in PowerShell, `$HC_TERMINAL_ID` in sh). Include the concrete return command
in every task, including direct launches, resends and follow-ups. For example,
if the coordinator is `t3` on the same machine:

    hc run --bg --json --name <n> --cwd <dir> <harness>-<role> "<task>. Report with hc send t3 when done or stuck."

Never send the variable name for the child to expand: it identifies the child.
For remote work, use a return address reachable from the child, not a bare
local ID. A Herdr `reach` instruction for the current message takes precedence.
If no return address is available, request a final reply and collect it with
`hc wait` and `hc read` instead.

If they are missing or stale, run the installer from this skill's folder. It
writes templates only for harnesses installed on that machine, and updates or
removes only templates it marked as its own; rerunning it is safe:

- Windows: `scripts/Install-HerdrTemplates.ps1` (Windows PowerShell)
- Linux/macOS: `sh scripts/install-herdr-templates.sh`

The sources are `harnesses/*.md` (launch command, Herdr settings, quirks) and
`roles/*.md` (instructions). Edit those, never the generated templates.
Filters (`-Harness`/`--harness`, `-Role`/`--role`) are lowercase and
case-sensitive, and a filtered run removes no stale templates; run it
unfiltered to clean up.

Windows needs `sh` on PATH, because Herdr runs template commands through it.
If `hc run` fails with `sh: not found on PATH`, ask the user to allow adding
Git's `C:\Program Files\Git\bin` to their user PATH (it holds sh.exe). Herdr
picks it up for new terminals without a restart.

## 3. Startup prompts

Check `first_message` in `hc run --json` (or `hc get <n>`). If `sent` is
false, or `started` stays false, `hc read <n>` and handle what is on screen:

- Folder trust or working-directory prompts, in any harness, for the `--cwd`
  you gave: the user has authorised answering these. Check that the folder
  shown is that `--cwd`, then choose the option that trusts or uses it, after
  checking which option is preselected (Claude preselects "No, exit":
  `hc keys <n> down enter`; Codex first asks which directory: pick the
  current one). A prompt for any other folder goes to the user.
- Task text left unsubmitted in the input box (even with a non-task popup
  above it, such as Codex's Recap): `hc keys <n> enter` submits the task
  and clears the popup.
- Popups that are not questions about the task (release notes, recaps)
  with an empty input box: dismiss with `esc`.
- For other startup prompts, read `harnesses/<harness>.md` and follow
  only responses explicitly authorised there.
- Anything else (tool permissions, Claude's bypass-mode confirmation, logins,
  payments, questions): ask the user.

After resolving a prompt, read the screen again. For Claude presets, resume
the preflight in `harnesses/claude.md` instead of resending or falling back.
For templates, if the task is missing and the agent is ready, send the
template body (below its header), a blank line and the task in one
`hc send <n> "<text>"`. Look on the target machine
under `%APPDATA%\herdr-core\templates` on Windows or
`~/.config/herdr-core/templates` elsewhere.

If a template cannot start (not a Claude preset), start its `command`
directly with no task argument (`hc run --bg --name <n> --cwd <dir>
<command>`), wait for readiness (`hc wait <n>`), handle any startup prompt,
and `hc send <n>` the role instructions and task (not every harness takes a
positional prompt: `opencode` treats a positional argument as a directory
and `agy` uses `-i`). If assembling the body from sources, prepend
`roles/_read-only.md` for `edits: no`, then include the role body without
its header. Keep agents interactive so they can be watched and steered.

## 4. Session reuse and communication

- Keep a child session open across related follow-up turns of the same task
  and role instead of killing and relaunching it after one turn. Send
  follow-ups with `hc send <n> "<text>"` (e.g. review findings back to the
  `-dev` child to fix, or a fix commit back to the `-review`, `-critic` or
  `-verify` child to re-check).
- Do not hesitate to open the same harness multiple times under distinct
  names for different roles (e.g. `codex-dev`, `codex-review`,
  `codex-critic`). Never try to repurpose an existing session into another
  role: template role rules are baked into the first message, so switching
  roles inside one session can confuse the agent or fail to hold.
- Keep communication hub-and-spoke through the coordinator: children report
  back to the address supplied in section 2, and the coordinator checks
  `git status`, diffs and tests between turns before relaying concise
  context (commit hashes, specific findings) to the next child. Avoid direct
  child-to-child messaging loops unless the user explicitly asks for them,
  and never between two writers sharing a working tree.
- Retire a child (`hc kill <n>` and `hc rm <n>`) and start fresh when moving
  to an unrelated task, when its context has grown stale or bloated after
  heavy external changes, or when you want an independent final review
  without prior back-and-forth bias. Otherwise keep needed children parked
  until the overall work is accepted, then clean up every child you started.

## 5. Several agents changing one repo

1. Check `git status`. If dirty, stop and ask how to preserve the existing
   work. Otherwise run `git tag <name>-base`.
2. Keep only one active writer at a time in a shared working tree: parallel
   writers overwrite each other. Parallel runs are fine for read-only roles
   or separate worktrees.
3. For each writer turn: start its `-dev` template with a task that names
   the base tag (or reuse its parked session via `hc send <n>` for follow-up
   fixes in the same task); handle startup prompts; `hc wait` until done.
4. Between writer turns: confirm the previous writer is idle/done
   (`hc get`), `git status` is clean, and check `git log <base>..HEAD` plus
   `hc read` of its summary. Uncommitted changes or failing tests: stop and
   ask the user.
5. Keep any child that may receive follow-up turns parked while idle, and
   `hc kill <n>` plus `hc rm <n>` children you no longer need. Once all
   work is accepted, clean up every child you started.
6. Finally review every commit (a reviewer session that did not write them,
   e.g. `<harness>-review`; prefer a fresh session after long
   back-and-forth), run the test suite, and report keep / follow-up /
   revert per commit. Revert or amend only with the user's approval.

On Windows PowerShell 5.1, keep double quotes out of task text, including text
read from a file (they are mangled in native arguments). For long tasks pass
`(Get-Content -Raw -Encoding UTF8 f).Trim()`; without `-Encoding UTF8`, 5.1
reads the file as ANSI and mangles non-ASCII text.

## 6. Maintenance

Herdr and the harnesses change quickly. When `hc update` or a harness update
lands, or a launch misbehaves:

- Re-read `hc --skill`; drop anything here that Herdr now covers and fix
  anything it contradicts.
- Check flags with `<harness> --help`, agy slugs with `agy models`, and
  Codex slugs and default effort with `codex debug models`. For effort
  defaults, run `agy --model <base> -p /effort` (in Git Bash:
  `MSYS_NO_PATHCONV=1` or `//effort`; the live default can differ from the
  models docs; `agy changelog` has the fallback rule) and check Claude's
  model configuration reference. Note new startup prompts or popups in the
  harness file.
- Rerun the installer on each machine; it updates only the templates it manages.
- Record what you verified and when in the harness file's notes.
