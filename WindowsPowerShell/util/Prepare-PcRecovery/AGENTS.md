# AGENTS.md - Prepare-PcRecovery

Scope: the recovery-USB prep script lives in this folder; its offline suite lives
at `WindowsPowerShell/tests/Prepare-PcRecovery.Tests.ps1`.

Keep this file policy-level. Current catalog versions, hashes, release dates,
and asset sizes belong in the script, tests, or release data. Reviewer CLI
flags below are examples; re-check them with `--help` after upgrades. Change
this file only when a rule or review workflow changes.

## Layout

- `Prepare-PcRecovery.ps1` - the whole tool: catalog, download engine, tool
  flows, readme generators, orchestration. Single file, dot-sourceable.
- `WindowsPowerShell/tests/Prepare-PcRecovery.Tests.ps1` - loads only functions
  and shared constants from the script with the PowerShell AST parser; no
  execution, no network, no writes outside `TestDrive`.
- Generated tree: `README.txt`, `content\README.txt`,
  `content\04-etc\<topic>\README.txt`. Edit the text generators in the script,
  never the generated tree.

## Environment

- Windows PowerShell 5.1 is the floor. Do not use `-AdditionalChildPath`,
  ternary, `??`, or other pwsh-only syntax. `-in`/`-notin` are fine (PowerShell
  3.0+).
- `$ErrorActionPreference = 'Stop'` applies: any real IO call can throw. A
  helper that claims "never throws" must wrap `Get-FileHash`, `Move-Item`,
  `[IO.File]`, and `Invoke-*` in `try`/`catch`.
- `Join-Path` takes two positional arguments in 5.1; nested path building needs
  one call per path segment.
- When you edit by line number, take the numbers from a numbered read or a grep
  hit, never from counting lines in a raw or folded dump.
- Put verification downloads in an explicit scratch directory and remove it
  afterward. If a temp-dir `cd` fails, downloads land in the current directory;
  check the workspace root as well as the nested repo and never leave them for
  the next run.

## Contracts

- Every disk write runs under `ShouldProcess`; `-WhatIf` writes nothing and
  prints the plan table instead.
- Every failure goes through `Write-Failure` with actionable manual steps, and
  the run continues with the next entry. Exit code 1 when any failure exists.
- Success means observable state, not a return value: a file exists AND matches
  its expected SHA-256. Never document a file that was not verified this run.
- Never destroy the only working copy while updating. Versionless filenames
  need a backup (for example `.prev`), a rollback on failure, and orphan
  recovery at the start of the next run.
- Do not repin a content-changing build onto an existing unversioned filename:
  the stale-file path removes the verified copy before downloading its
  replacement. Use the official versioned URL and filename when upstream
  provides one (confirm the versioned URL actually serves the release); do not
  silently switch a stable pin to a dev/pre-release build.
- Re-runs must be safe: matching hashes skip, stale files re-download, stale
  `.partial` files are discarded when the release tag changes.
- Never migrate an older tree layout in the script: it runs against an empty
  root or one with the current layout. After a folder rename the operator
  renames existing trees by hand (for example `Rename-Item <root>\isos content`)
  before the next run. Do not add migration or conflict branches; the owner
  declined that on 2026-12-02 after a review round proposed it.
- Trust labels must be exact. A GitHub release-asset `digest` is a GitHub digest,
  not a publisher-signed checksum.
- `content\04-etc` is organized by topic folder (`copyparty\`, ...); root and
  content readmes name the topic folder.
- Linux artifacts, in preference order: an official static binary when the
  project publishes one; otherwise both RPM (EL/Fedora) and DEB
  (Debian/Ubuntu) for the target architecture; otherwise whichever single
  package is published. Never substitute a distro repackage for an official
  release asset.
- Manual-retry text must be traceable: after the user follows it, the very next
  run must actually change the outcome.

## Pinned catalog maintenance

- The `Get-RecoveryCatalog` header is authoritative; do not duplicate it here.
- Pinned rows are snapshots; update every version-bearing copy per the
  checklist.
- Keep a regression test for every sidecar branch in `Save-CatalogRow`; the
  branch rules live in the `Get-RecoveryCatalog` header.
- Size a large Hugging Face candidate without a multi-GB download: HTTP range
  requests against the pinned `resolve/<commit>/<file>` URL expose the zip
  central directory, member names, GGUF metadata (`general.architecture`,
  `*.context_length`), and the bundle's own `.args` defaults. Use them for a new
  model row and its sheet instead of guessing from the file name.
- Audit GitHub tags by full commit identity, never a short-prefix match.
  Annotated tags dereference to a commit (peel with `git ls-remote` or the
  GitHub API); a URL built from the tag object or a lookalike SHA can return a
  tiny error body. Download the archive and match its SHA-256 before changing
  or clearing a pin.
- When repinning a commit-based row, resolve every URL at the new commit
  (GitHub contents/commits API) and verify each artifact's hash. Upstream paths
  move even when bytes are unchanged (for example `LICENSE` to
  `Sans/LICENSE`); update the URL, About/Check text, readme generator, and
  tests together. Do not assign the primary artifact's date to a separately
  moved license file; label by commit when the date is unknown.
- Refresh reports separate safe updates from judgment calls (dev/pre-release
  builds, model curation, provenance or layout moves). Never silently replace
  a stable pin with a pre-release build.

## Verification

```powershell
cd WindowsPowerShell
Import-Module Pester -MinimumVersion 6.0 -Force
Invoke-Pester .\tests\Prepare-PcRecovery.Tests.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\util\Prepare-PcRecovery\Prepare-PcRecovery.ps1 -Root "$env:TEMP\pcr-whatif" -WhatIf
```

The suite needs Pester 6 (the inbox 3.4.0 cannot run `Should -Be`); see
`WindowsPowerShell/tests/README.md` for installation. Run the suite once after
the change; the `-WhatIf` smoke prints the plan table and must not touch the
network or disk.

Do not start a real (non-`-WhatIf`) run by default. Free space on the machine
cannot be assumed, so first ask the user whether to run a real download and
which `-Root` destination to use; proceed only when they explicitly approve a
destination. For an approved destination, run non-elevated with
`$env:GH_TOKEN = gh auth token` first (so GitHub lookups and CI artifacts are
not rate-limited), then run a second time: both must report `Failed: 0`, and the
second must be all verified skips. On a tree with no
`content\03-Installers\tiny11\tiny11.iso`, a non-elevated run records the
expected `Tiny11 ISO` skip-failure and exits 1, so pass `-SkipTiny11` when the
build is out of scope, or `-Elevate` from a non-elevated shell with inline sudo
enabled to include it. If you capture the Pester result object, do not pipe
`Invoke-Pester` into a redirection (`$r` comes back empty): use
`-Output None -PassThru`, optionally `6>$null` to quiet the information stream.

A new command path in a sheet is verified on the test PC before it ships (the
llamafile `bundle@gguf-member` invocation, `tar -xf` projector extraction,
`--nothink`). Put the measured numbers in the sheet; drop or flag anything not
run, and say which platforms stayed untested.

## Recurring review patterns

These classes recurred across review rounds. Check them before calling a
change done.

| Pattern | Failure shape | Guardrail |
|---|---|---|
| Dead-end retry advice | Instructions repeat a step the code will skip again (`-Elevate` in an already-elevated shell, re-run blocked by the same release check) | Trace the next-run path for every manual hint |
| Text/behavior drift | `.release` described as the source of files, rows documented before verification, comment naming the wrong path | Assert user-facing text against code order; re-read comments when ordering changes |
| Interruption windows | Backup moved but restore never reached; `.partial` resumed across releases; orphaned `.prev` | Enumerate state x operation: `{none, good, stale, .prev only, .partial}` x `{before lookup, after backup, during download, after verify}` |
| "Never throws" vs Stop | `Get-FileHash`/`Move-Item`/`[IO.File]` throw out of the helper and abort the batch | Wrap real IO; a throw fails one item, not the run |
| Data loss by ordering | Delete-before-download, declined backup then download, success assumed from a return value | Keep a restorable copy; verify on disk |
| Silent success | `ShouldProcess` returns true without writing; code treats that as downloaded | Success = file exists and hash matches |
| New branch, no test | Each fix adds a `catch`/`else`/`continue` that the next review finds untested | Regression test is part of the fix and fails when the branch is removed |
| Unfaithful test seams | Mocks write bytes that cannot match a fake digest, return true without a file, or a filtered Pester mock intercepts every call | Use real hashes of real content; mocks reproduce the callee contract |
| Trust-label inflation | GitHub asset digest presented as a publisher checksum | Name the trust boundary in the readme |
| Pin drift | Version changed in one row but not constants, metadata, readme, tests, or sidecar | Search all version forms and the old hash; use the catalog checklist |
| Rename without residue | A folder or shared name changes but prose, hints, test fixtures, or aligned readme columns keep the old one | Replace in one pass (identifiers first, then path literals, then prose by hand), search every form of the old name, reflow aligned columns |
| Sidecar trust | Sidecar missing the expected hash, stale, or an HTML interstitial | Validate content; remove and warn actionably; keep a regression test |
| Shared-prefix tag confusion | A short commit prefix matches both a tag object and a different commit; the wrong SHA yields an error body instead of an archive | Peel annotated tags; compare full 40-hex SHAs; download and hash the archive before touching the pin |
| Repin reuses unversioned filename | Updating a pinned build in place makes `Save-VerifiedFile` delete the only verified copy before the replacement downloads | Use upstream versioned filenames and URLs after confirming they serve the release; leave the older file for manual cleanup |
| Repo path moves on repin | A license or sidecar URL still points at the old repo path after a commit repin, or names the wrong path in user-facing text | Resolve every URL at the new commit; verify hashes; update About/Check text, readmes, and tests together |
| Fallback shadowed by fixture | The live metadata mock uses the same version as the fallback pin, so the fallback test passes without switching URL or filename | Mock a distinct live version; assert fallback URL, `FileName`, and `OutFile`; leave unrelated historical fixtures alone |
| PS 5.1 quirks | `Join-Path` arity, here-string backticks, `$Matches` reuse, `-WhatIf` vs `-Confirm` | Verify each quirk empirically once; keep it here |

## Polishing with claude -p

After a change is green locally, run the external review loop below. Claude is
the default reviewer; Codex is an opt-in alternative, fallback when Claude is
unavailable, or second opinion, see "Optional second reviewer: Codex CLI" below.
An authentication, login-time-limit, or rate-limit failure is Claude
unavailable: use the Codex fallback for that round; a failed reviewer run is
never a clean review. Run the loop from the repo root and feed the cumulative
local diff so the reviewer sees the whole change, not one commit:

```powershell
$base = 'origin/main'   # or the commit before the change under review
$OutputEncoding = [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$diff = @(git diff "$base...HEAD")
if ($diff.Count -eq 0) { throw "No changes in $base...HEAD; set `$base" }
$prompt = @'
Review the local commits on stdin (PowerShell 5.1 WindowsPowerShell/util/Prepare-PcRecovery/Prepare-PcRecovery.ps1 + WindowsPowerShell/tests/Prepare-PcRecovery.Tests.ps1). Review for actionable defects only: correctness bugs, regressions, broken tests, security or data-loss issues, misleading user-facing text, or missing coverage. Ignore style and anything pre-existing outside these commits. If nothing actionable remains, answer exactly 'NO ACTIONABLE FINDINGS'. Otherwise list findings with file:line, severity, and a concrete fix. Do not modify files.
'@
((@(git log --format='--- %h %s%n%b' "$base..HEAD") + $diff) -join "`r`n") |
    claude -p $prompt --model opus --tools Read Grep Glob --strict-mcp-config
```

- `$base` is `origin/main` or the commit before the change under review. The
  empty-diff guard prevents an unset base from producing a false clean review.
  The diff uses three dots (`base...HEAD`) so upstream commits that landed after
  the branch point do not appear as changes; the log keeps two dots because it
  should list only the commits under review.
- The UTF-8 line keeps non-ASCII diff text intact through the 5.1 pipe; the
  default `$OutputEncoding` is ASCII and would replace those characters.
- The reviewer gets only `Read`, `Grep`, and `Glob`, with all MCP servers
  disabled (`--strict-mcp-config`). That is an allowlist, so tools added to the
  CLI later stay unavailable without editing this file. If the installed CLI
  lacks `--tools`, fall back to a blocklist:
  `--disallowedTools Edit Write NotebookEdit Bash PowerShell EnterWorktree CronCreate RemoteTrigger --strict-mcp-config`,
  and re-check the list when new tools appear.
- Treat every claim as a hypothesis and reproduce it before editing: argv
  probes for language behavior, a Pester run, `git ls-files --eol`, the GitHub
  API for asset facts. Stale, duplicated, and wrong findings are normal; reject
  them with evidence and keep the code.
- Record each rejection and its evidence in the commit body (or the round
  summary), so the next round's `git log` shows why a claim was refused.
- Each accepted finding gets a regression test that fails when the branch is
  removed. Batch the fixes, run Pester once, then commit as one logical change.
- Loop shape: fix -> test -> commit -> re-review the cumulative diff. Keep the
  scope to the commits under review; do not re-litigate unrelated code.
- Termination rule: the polish loop ends in exactly one of two states.
  (a) No actionable claim remains: the round prints only
  `NO ACTIONABLE FINDINGS`. (b) Every remaining review claim has been
  rechecked and shown to be invalid, with the evidence recorded (argv probe,
  Pester run, file/tree check, upstream data). "Only low severity left" is not
  a stop condition while any claim is still valid, and a false claim is never
  a reason to weaken the code.

## Optional second reviewer: Codex CLI

Claude remains the default. Use Codex only when the user asks for it, when
Claude is unavailable or rate-limited and a review is still needed, or when a
model-diverse second opinion is worth the extra cost. Do not run both reviewers
every round.

Check availability and auth first:

```powershell
if (-not (Get-Command codex -ErrorAction SilentlyContinue)) {
    'codex not installed; use the Claude loop'
    return
}
codex --version
$previous = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$null = codex login status 2>$null
$loginCode = $LASTEXITCODE
$ErrorActionPreference = $previous
if ($loginCode -ne 0) {
    'codex not logged in; use the Claude loop'
    return
}
```

If any check fails, say so and fall back to the Claude loop. The example below
uses `$codexModel` at `high` effort. Model IDs and effort levels change; do not
assume a hardcoded ID from an earlier session. Verify the current review model
from `codex exec --help` and the account's configured or available models (for
example the `model` key in `$CODEX_HOME/config.toml`) before relying on it. Use
`high` for review; `xhigh`/`max` only when the user asks.

Same loop shape as Claude: feed the cumulative diff on stdin, ask for
`NO ACTIONABLE FINDINGS` or findings with file:line, severity, and a fix, and
capture the final message with `-o`. Codex streams progress/tool activity to
stderr and the final message to stdout; read the `-o` file, which holds only
the final message.

```powershell
$base = 'origin/main'   # or the commit before the change under review
$codexModel = $env:CODEX_REVIEW_MODEL
if (-not $codexModel) { throw 'Set CODEX_REVIEW_MODEL after checking codex exec --help and available models.' }
$OutputEncoding = [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$diff = @(git diff "$base...HEAD")
if ($diff.Count -eq 0) { throw "No changes in $base...HEAD; set `$base" }
$prompt = @'
Review the local commits on stdin (PowerShell 5.1 WindowsPowerShell/util/Prepare-PcRecovery/Prepare-PcRecovery.ps1 + WindowsPowerShell/tests/Prepare-PcRecovery.Tests.ps1). Review for actionable defects only: correctness bugs, regressions, broken tests, security or data-loss issues, misleading user-facing text, or missing coverage. Ignore style and anything pre-existing outside these commits. If nothing actionable remains, answer exactly 'NO ACTIONABLE FINDINGS'. Otherwise list findings with file:line, severity, and a concrete fix. Do not modify files.
'@
$reviewFile = Join-Path $env:TEMP ("codex-review-{0}.txt" -f [guid]::NewGuid())
$previous = $ErrorActionPreference
try {
    $ErrorActionPreference = 'Continue'
    ((@(git log --format='--- %h %s%n%b' "$base..HEAD") + $diff) -join "`r`n") |
        codex exec `
            -C (git rev-parse --show-toplevel) `
            -m $codexModel `
            -c model_reasoning_effort=high `
            -s read-only --ephemeral `
            -o $reviewFile `
            $prompt | Out-Null
    $exit = $LASTEXITCODE
    if ($exit -ne 0 -or -not (Test-Path -LiteralPath $reviewFile)) {
        throw "codex exec failed (exit $exit); no review produced"
    }
    $review = Get-Content -LiteralPath $reviewFile -Raw -Encoding UTF8
} finally {
    $ErrorActionPreference = $previous
    Remove-Item -LiteralPath $reviewFile -ErrorAction SilentlyContinue
}
$review
```

- Keep `-s read-only`: the reviewer must not write. Do not use
  `--dangerously-bypass-approvals-and-sandbox` for reviews.
- Do NOT add `--ignore-user-config` when the reviewer must inspect files. If
  read-only shell reads require a sandbox setting (for example
  `[windows] sandbox = "unelevated"`), that flag drops it and breaks file
  reads. `--ignore-rules` does not change that and is not needed.
- `-s read-only` constrains Codex's shell, not user MCP servers or hooks; those
  run as separate processes. Loading them is a deliberate tradeoff, not a
  sandbox guarantee. For a hermetic run, create a dedicated `CODEX_HOME`, run
  `codex login` there, and keep a minimal config that preserves
  `[windows] sandbox = "unelevated"` (if required for read-only shell reads)
  with no `[mcp_servers]` or hooks. Do not copy `auth.json` between
  homes; refresh tokens can rotate. These isolate user configuration only;
  project, system, and managed layers can still add MCP servers or hooks, so
  check every active layer before claiming a hermetic run.
- `--ephemeral` keeps session files out of `~/.codex`. `-o` captures the final
  message; the prompt is the argument and the git log/diff is piped stdin
  (Codex appends it as a `<stdin>` block). Keep the UTF-8 preamble so non-ASCII
  diff text survives the 5.1 pipe.
- If the installed `codex exec review` rejects a custom prompt for
  `--commit <sha>` or `--base <branch>`, use the generic `codex exec` above.
- The snippet lowers `$ErrorActionPreference` around `codex exec` because Codex
  streams progress to stderr; under PowerShell 5.1 `Stop`, a redirected native
  stderr line can terminate the review. The `finally` restores it and deletes
  the temp file.
- A non-zero exit is a failed review; exit 0 does not mean clean. A round is
  clean only when the trimmed `-o` message equals `NO ACTIONABLE FINDINGS`
  exactly. That is termination state (a); the loop may also end under state (b)
  of the termination rule above.
- Reviews of large diffs can run for many minutes. Run them in the background
  or with a generous tool timeout. A killed or timed-out run is a failed
  round, not a clean one. Put measured durations in the round summary, not
  here.
- If the active Codex config enables web search, verify any external citation
  before accepting a finding.

## Known false leads

- PowerShell 5.1 passes a comma-containing argument to a native program as one
  argument; `-v C:\data:data:r,admin` does not split (verified with an argv
  probe). Quoting it is still fine for clarity.
- copyparty dropped WinPE builds after v1.8.7; check the release assets before
  adding one back.
