---
name: herdr-orchestrate
description: Drive other coding-agent harnesses (e.g. Codex, Antigravity CLI agy, omp, Claude Code, OpenCode) through Herdr's hc CLI so several models work on one task, here or on other machines. Use when asked to have other agents or models review, implement, or check work, or to orchestrate agents with herdr/hc. Adds harness/role templates, startup-prompt handling and a shared-repo routine on top of Herdr's own manual (hc --skill).
metadata:
  audience: agents
  auth: none
---

# Orchestrate agent harnesses with Herdr (hc)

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
only). The codex, claude and agy commands skip routine tool approvals by
design, so agents can work unattended on the task the user gave; use the
templates for that work. Read-only is an instruction, not a sandbox. The
`agy`, `claude` and `codex` templates also pin their preferred model (and,
for `claude` and `codex`, its unconfigured default reasoning effort) in
`harnesses/*.md`, so sessions mostly ignore saved local choices; the harness
notes list what still applies. If a pinned model is unavailable or renamed
on a machine, follow the fallback notes in `harnesses/<harness>.md` (launch
directly with the fallback command where the notes give one, or update the
harness file and rerun the installer).

Before launching omp, follow the model selection steps in `harnesses/omp.md`.
They determine whether to use the role template below or launch directly.

    hc run --bg --json --name <n> --cwd <dir> <harness>-<role> "<task>"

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
- Anything else (tool permissions, Claude's bypass-mode confirmation, logins,
  payments, questions): ask the user.

After resolving a prompt, read the screen again. If the task is missing
and the agent is ready, send the template body (below its header), a blank
line and the task in one `hc send <n> "<text>"`. Look on the target machine
under `%APPDATA%\herdr-core\templates` on Windows or
`~/.config/herdr-core/templates` elsewhere.

If a harness cannot start from a template on a machine, start its `command`
directly with no task argument (`hc run --bg --name <n> --cwd <dir>
<command>`), wait for readiness (`hc wait <n>`), handle any startup prompt,
and `hc send <n>` the role instructions and task (not every harness takes a
positional prompt: `opencode` treats a positional argument as a directory
and `agy` uses `-i`). If assembling the body from sources, prepend
`roles/_read-only.md` for `edits: no`, then include the role body without
its header. Keep agents interactive so they can be watched and steered.

## 4. Several agents changing one repo

1. Check `git status`. If dirty, stop and ask how to preserve the existing
   work. Otherwise run `git tag <name>-base`.
2. Run the agents one at a time: parallel agents in one working tree
   overwrite each other. Parallel is fine for read-only roles or separate
   worktrees.
3. For each: start its `-dev` template with a task that names the base tag;
   handle startup prompts; `hc wait` until done.
4. Between agents: `git status` must be clean; check `git log <base>..HEAD`
   and `hc read` its summary. Uncommitted changes or failing tests: stop and
   ask the user.
5. `hc kill <n>` and `hc rm <n>`, then the next agent.
6. Finally review every commit (a reviewer that did not write them, e.g.
   `<harness>-review`), run the test suite, and report keep / follow-up /
   revert per commit. Revert or amend only with the user's approval.

On Windows PowerShell 5.1, keep double quotes out of task text, including text
read from a file (they are mangled in native arguments). For long tasks pass
`(Get-Content -Raw -Encoding UTF8 f).Trim()`; without `-Encoding UTF8`, 5.1
reads the file as ANSI and mangles non-ASCII text.

## 5. Maintenance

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
