# AI Skills

The shared directory is visible to OpenCode, Codex and other compatible tools.
The table lists installer destinations. Claude Code receives a separate copy of
each shared skill. Both Antigravity installations receive the entries marked
"Both", and the CLI also receives its two exclusive skills.

| Skill | Purpose | Shared | Antigravity |
|---|---|---|---|
| `agy-usage-query` | Read quota buckets for the signed-in CLI account | No | CLI only |
| `codebase-docs` | Initialize or update repository docs from Git changes | Yes | Both |
| `cpp-style` | Apply Google C++ conventions during implementation and review | Yes | Both |
| `deep-research` | Plan research, verify claims and write a cited report | Yes | Both |
| `deepseek-usage-query` | Check balance and estimate token budgets from current prices | Yes | No |
| `export-chat-codex` | Export a Codex transcript and execution trace (Codex only) | No | No |
| `herdr-orchestrate` | Coordinate coding tools using Herdr templates and `hc` | Yes | Both |
| `kimi-usage-query` | Check Kimi Code credits, quotas and concurrency | Yes | No |
| `minimax-usage-query` | Check token usage and model allowances | Yes | No |
| `polish-document` | Reconcile sources, revise a draft and verify the result | Yes | Both |
| `rust-style` | Apply Google Rust conventions during implementation and review | Yes | Both |
| `session-exporter` | Save available session history to Markdown | No | CLI only |
| `web-search-ddg` | Search public pages through DuckDuckGo as a fallback | Yes | No |
| `web-search-startpage` | Search public pages through Startpage as a fallback | Yes | No |
| `z-ai-usage-query` | Check model usage, tool usage and quota windows | Yes | No |

## Install

From the PowerShell profile, run:

```powershell
Install-AiSkills
```

The installer fetches this `ai-skills` directory with a shallow sparse Git clone, overwrites the intended skill directories, and updates OpenCode skill permissions. Shared Antigravity skills are copied to both current global locations; CLI-only skills remain isolated to AGY CLI.

For manual installs, copy a skill directory into its intended tool's skill directory, preserving the `SKILL.md` filename:

- Shared (including OpenCode and default Codex): `%USERPROFILE%\.agents\skills\<skill-name>\SKILL.md`
- Claude Code: `%USERPROFILE%\.claude\skills\<skill-name>\SKILL.md`
- Antigravity Windows App/IDE: `%USERPROFILE%\.gemini\config\skills\<skill-name>\SKILL.md`
- Antigravity CLI: `%USERPROFILE%\.gemini\antigravity-cli\skills\<skill-name>\SKILL.md`
- Codex-only skills: `%CODEX_HOME%\skills\<skill-name>\SKILL.md` (defaults to `%USERPROFILE%\.codex\skills`)

Default Codex reads shared and external skills from `%USERPROFILE%\.agents\skills`.
Only `export-chat-codex` needs a dedicated copy. A custom `CODEX_HOME` also receives
`cpp-style`, `rust-style`, `polish-document`, `herdr-orchestrate` and external skills.

Earlier installations may have duplicate folders under `%USERPROFILE%\.codex\skills`.
The installer leaves these copies untouched. Compare them with the shared versions,
preserve local edits and move redundant folders outside both discovery roots.

The installer does not migrate or modify legacy Antigravity skill roots such as `%USERPROFILE%\.gemini\skills` or `%USERPROFILE%\.gemini\antigravity\skills`.

Some skills require credentials. Provide those through local environment variables or the PowerShell profile's `Set-AiApiKeysCS` / `Load-AiApiKeysFromCS` helpers; do not commit secrets to this repository.

Both search helpers use Python 3 with the standard library. Usage queries include
Windows PowerShell and Bash entrypoints. Check each skill for authentication and
platform requirements. Copy the entire directory so scripts and references remain
available.

## Offline checks

Run from the repository root with Python 3 and PyYAML for the catalog checks,
Windows PowerShell with Pester, and Git Bash for the Unix usage fixtures.

```powershell
python -B -m unittest discover -s WindowsPowerShell\tests -p 'test_*skill*.py'
Invoke-Pester -Path .\WindowsPowerShell\tests\*Skills.Tests.ps1,.\WindowsPowerShell\tests\SkillCatalog.Tests.ps1
& "$env:ProgramFiles\Git\bin\bash.exe" WindowsPowerShell/tests/test-usage-skills.sh
```

These checks use local repositories, synthetic responses and simulated platform
commands. They do not verify live provider access or native macOS behavior.
