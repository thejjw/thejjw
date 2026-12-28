---
harness: claude
probe: claude
command: claude --dangerously-skip-permissions --model opus --effort low
---
Anthropic Claude Code, interactive.

## Choose a launch

- For a list or discussion, show native Claude and the presets without launching or
  probing anything. A preset is documented, not necessarily installed or working.
- **Native Claude** or an explicit `claude-<role>` means the existing template
  above, not a profile function. For bare "Claude", ask once per orchestration
  task: native or which preset? Honor a choice already made in discussion.
  Reuse it for follow-ups unless the user asks for another; use separate
  sessions for different presets or roles.
- Accept a named function (including its `d` form) or any unique match
  (e.g. Kimi alone selects `claudek`). Ask only about unresolved choices,
  e.g. which Qwen variant or whether DeepSeek Flash means direct or
  CoralBricks. Never infer abliterated from "Flash" or substitute providers.

## Profile presets

| Function | Provider | Expected host | Expected routing |
| --- | --- | --- | --- |
| `claudez` | Z.ai | `api.z.ai` | GLM-5.4 Opus, GLM-5.3 Flash Sonnet/Haiku |
| `claudezm` | Z.ai | `api.z.ai` | As above, Sonnet with 1M context |
| `claudeds` | DeepSeek | `api.deepseek.com` | V4 Pro |
| `claudeds2` | DeepSeek | `api.deepseek.com` | Flash |
| `claudemm` | MiniMax | `api.minimax.io` | M4 throughout |
| `claudek` | Kimi | `api.kimi.ai` | K3.1 Pro, K3.2 Flash for Sonnet/Haiku |
| `claudeq` | QwenCloud | `token-plan.maas.qwencloudapi.com` | Qwen 4 35B-A3B |
| `claudeq2` | QwenCloud | `token-plan.maas.qwencloudapi.com` | Qwen 4 Max |
| `claudecb` | CoralBricks | `inference.coralbricks.ai` | DeepSeek V4.1 Flash Value |
| `claudecba` | CoralBricks | `inference.coralbricks.ai` | DeepSeek V4.1 Flash Abliterated Value |

These are the shared local functions, not additional templates. For unattended
work append `d` once (`claudeq2` -> `claudeq2d`) for the template's permission
policy. Use the base function if the user requests normal approvals. Never
add native `--model` or `--effort` flags: the profile and saved settings
control those. Z.ai maps slots rather than forcing a primary model.

## Active preflight (non-native only)

Run once per new child, including replacements, not on follow-ups in that
same process. The probe uses provider quota. On Windows the launcher itself
may initialize Claude settings, global instructions or MCP servers on first use.
Serialize CoralBricks subscription work across both variants and omp, including
probes; tell those children not to start subagents.

1. On the **target machine**, check `claude` and the selected function in
   the profile-loaded shell below. Check the base function, its `d` wrapper
   if used and relevant helpers. Inspect only non-secret routing information
   locally: compare the installed HTTPS host and model assignments with the
   table. Stop and report any mismatch before launch. Let the launcher itself
   resolve credentials at startup. Never run a separate secret lookup or dump
   keys, environment, full function bodies or settings.
2. Launch **without a task**. Use separate arguments after
   `hc run --bg --json --name <n> --cwd <dir>` (add `--on` for another
   machine). Substitute only a listed function name, e.g.:
   - Windows: `powershell.exe -NoLogo -Command claudekd`
   - Linux: `bash -ic claudekd`
   - macOS: `zsh -ic claudekd`

   Do not use `sh`, `-NoProfile` or a shell that stays open after Claude exits.
   Run `hc wait --timeout 180 <n>`, then inspect `hc read <n>`. Handle
   startup prompts as in SKILL.md section 3. Even after timeout, a visible
   vault unlock, API-key approval or bypass confirmation is **blocked**, not
   failed. Keep the child, ask the user to act in its terminal and resume
   the startup wait after they finish. Never request or relay secrets, use
   `-CustomKey` or send text into a credential prompt.
3. At the ready Claude prompt, open `/status` with
   `hc keys <n> / s t a t u s enter`. Use PowerShell on Windows to avoid
   Git Bash path conversion. Literal keys avoid `hc send` message tags.
   Inspect `hc read <n>` for the effective base URL and active model. Compare
   both with the installed routing, then close the view with `hc keys <n> esc`.
   Stop if missing, conflicting or unverifiable. An OK alone proves no route.
4. In that same ready session, send
   `hc send --wait --timeout 180 <n> "Reply with exactly OK. Do not use tools."`
   and inspect `hc read <n>`. Require a **new assistant reply** of `OK`,
   not the echoed prompt or an idle status. Never match `--output OK`.
5. Only now send the role body and actual task together via `hc send`, including
   the concrete return address per SKILL.md section 2. Use the body of
   `claude-<role>` without its header, or assemble it from sources per section 3.
   The preset has already received its probe, not its role.

Fail fast on missing functions or credentials, unexpected routing, any early
exit (even code 0), API errors, timeout or a failed probe. Bound startup and
probe to one 180-second wait each, except for user prompts as above. Do not
retry automatically. Inspect a failed child's screen, kill it if live and
remove it. Report the preset,
target, failed step and redacted error to the user. Do not repair configuration,
switch providers or send the task. Ask how to proceed.

## Native template and shared startup prompts

- `--model opus`: floating alias for the latest recommended Opus;
  `ANTHROPIC_DEFAULT_OPUS_MODEL` can override it. With a
  direct Anthropic login (subscription or API), if an allowlist blocks that
  version, Claude selects the newest permitted Opus (or warns and uses the
  default model if none is allowed); check `/model` after a substitution.
  See [model configuration](https://code.claude.com/docs/en/model-config).
- `--effort low`: sets low reasoning effort for every Claude role,
  overriding both `effortLevel` and per-model levels under `modelSettings`.
  `CLAUDE_CODE_EFFORT_LEVEL` still takes precedence and `maxEffortLevel`
  can cap effort (verified 2026-12, Claude Code 2.1.353).
- `--dangerously-skip-permissions`: skips ordinary tool approval prompts.
  Explicit `permissions.ask` rules can still prompt. Until bypass
  mode has been accepted once on a machine, Claude may first ask to confirm
  it (accepting it writes `skipDangerousModePermissionPrompt: true` to user
  settings, per Claude Code's settings reference). That is a permission
  question, not a folder trust prompt: ask the user.
- First run in a new folder: "Trust this folder?" with "No, exit" preselected:
  answer with `down` then `enter`, never plain `enter`. It blocks the first
  message (tested 2026-12, Windows).
- External import approval can recur in a new clone. The user has authorised
  importing the trusted workspace's `AGENTS.md` from outside the clone.
  Choose Yes only if the dialog lists just that file and its displayed path
  resolves to the known workspace file. Press `enter` only if Yes is
  selected. For additional files or an unverified path, ask the user.
