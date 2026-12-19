# OSC 9;9 hyperlink lets Windows Terminal / VS Code detect and click the working directory
function prompt {
    <#
.SYNOPSIS
    Renders the interactive PowerShell prompt.
.DESCRIPTION
    Overrides PowerShell's built-in prompt function to return the standard
    "PS <location>" prompt prefixed with an OSC 9;9 working-directory escape
    sequence for terminals that support clickable or detectable paths.
.OUTPUTS
    System.String. The prompt text returned to the PowerShell host.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    $loc = $executionContext.SessionState.Path.CurrentLocation
    $out = "PS $loc$('>' * ($nestedPromptLevel + 1)) "
    "$([char]27)]9;9;`"$loc`"$([char]27)\" + $out
}

# Raw content URL used by Update-Profile to self-update; keep in sync with repo path
$_ProfileUpdateUrl = "https://raw.githubusercontent.com/thejjw/thejjw/refs/heads/main/WindowsPowerShell/Microsoft.PowerShell_profile.ps1"

# Pinned nvm release used by ephemeral remote Claude launchers.
$_NvmVersion = "v0.41.0"

# Official uv installer used by ephemeral remote Claude launchers.
$_UvInstallUrl = "https://astral.sh/uv/install.sh"

# Generic browser-like User-Agent for outbound HTTP (used by the Save-* chunked downloader).
# Kept here so it can be updated in one place; bump the Chrome major version periodically to
# stay current (latest stable: https://chromereleases.googleblog.com/).
$_DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36"

# --- Internal configuration groups --------------------------------------
# Hashtables read by their owning functions, kept together so the tunable
# values for every feature are found and edited in one place.

# Internal configuration group for New-RandomDir to keep global namespace clean
$_NrdInternal = @{
    Colors         = @(
        'alabaster', 'alizarin', 'amaranth', 'amber', 'amethyst', 'apricot', 'aqua', 'azure', 'beige',
        'bisque', 'black', 'blue', 'bronze', 'brown', 'burgundy', 'cardinal', 'carmine', 'celadon',
        'cerise', 'cerulean', 'champagne', 'charcoal', 'chartreuse', 'chestnut', 'chocolate', 'citrine', 'claret',
        'cobalt', 'copper', 'coral', 'cream', 'crimson', 'cyan', 'denim', 'ebony', 'ecru',
        'eggplant', 'emerald', 'fawn', 'flax', 'fuchsia', 'garnet', 'gold', 'golden', 'gray',
        'green', 'heather', 'heliotrope', 'indigo', 'ivory', 'jade', 'jet', 'khaki', 'lavender',
        'lemon', 'lilac', 'lime', 'linen', 'magenta', 'mahogany', 'maize', 'malachite', 'marigold',
        'maroon', 'mauve', 'mint', 'moccasin', 'mocha', 'mustard', 'navy', 'ochre', 'olive',
        'onyx', 'orange', 'orchid', 'peach', 'pearl', 'peridot', 'periwinkle', 'persimmon', 'peru',
        'pine', 'pink', 'platinum', 'plum', 'puce', 'pumpkin', 'purple', 'raspberry', 'red',
        'rose', 'ruby', 'russet', 'rust', 'saffron', 'sage', 'salmon', 'sand', 'sapphire',
        'scarlet', 'sepia', 'sienna', 'silver', 'slate', 'snow', 'strawberry', 'tan', 'tangerine',
        'taupe', 'teal', 'thistle', 'tomato', 'topaz', 'turquoise', 'umber', 'vermilion', 'violet',
        'viridian', 'walnut', 'wheat', 'white', 'wine', 'wisteria', 'yellow'
    )
    Adjectives     = @(
        'ancient', 'bold', 'brisk', 'calm', 'clear', 'cool', 'curious', 'deep', 'eager', 'fast',
        'gentle', 'grand', 'hidden', 'icy', 'jolly', 'kind', 'lively', 'lucky', 'misty', 'modern',
        'mossy', 'nimble', 'odd', 'quiet', 'rapid', 'shiny', 'silent', 'small', 'solar', 'steady',
        'stormy', 'swift', 'tiny', 'urban', 'warm', 'wild', 'wise', 'young'
    )
    Nouns          = @(
        'brook', 'cabin', 'cloud', 'comet', 'delta', 'dream', 'falcon', 'field', 'fire', 'forest',
        'garden', 'glade', 'harbor', 'hill', 'lab', 'lake', 'leaf', 'meadow', 'moon', 'mountain',
        'otter', 'owl', 'path', 'peak', 'pine', 'planet', 'pond', 'rabbit', 'river', 'shadow',
        'sky', 'star', 'stone', 'sun', 'thicket', 'trail', 'tree', 'valley', 'wave', 'wind',
        'wolf', 'wood', 'workshop'
    )

    # Canonical agent-guidance template; keep the nrd AGENT_EOF copy in
    # bin/install_j.sh in sync.
    AgentsMarkdown = @'
# AGENTS.md

## Grounding

* Always utilize web search to ground your answers, ensuring all technical
  advice and references are accurate and up-to-date.

## Language

* Reply in the language the user writes in -- an English request gets an English
  answer, a Korean one Korean -- and never switch to another language (on your
  own) unless the user wrote in it or explicitly asked. A model's tendency to
  drift into Chinese on non-Chinese prompts is not a reason to follow it.

## Environment

* Platform: Windows 11.
* Do not assume a specific shell. Different agent harnesses run this file with
  different interpreters (pi/omp variants use a persistent POSIX-style bash even
  on Windows; some other tools use PowerShell). Before writing compound
  commands, check what you are actually running (`$BASH_VERSION` vs
  `$PSVersionTable`) and use that interpreter's native syntax. Forward slashes
  work everywhere; backslashes separate paths only in PowerShell.
* Prefer your harness's dedicated file-read/search/edit/background-process tools
  when provided; fall back to plain commands (`git`, `npm`, `rg`, `fd`)
  otherwise. Never launch interactive TUIs (e.g. fzf) from a non-interactive
  tool call -- they hang without a TTY.
* If invoking `git`, `npm`, `dotnet`, or other cross-platform CLIs, those are
  fine as-is.

## Task Scope and Consent

* Resolve the request literally. A question or lookup ("can you look up ...",
  "how does X work", "what would it take to ...") is answered with findings,
  options, and a proposed diff -- no file writes, no installs, no config
  changes.
* "I want to add/change X" is a statement of intent, not approval to make the
  change. Present the plan, then wait for an explicit go-ahead.
* Get explicit approval before anything that mutates the repo or the machine:
  writing files outside the scope you were handed, installing software or fonts,
  touching the registry, deleting anything, or any network-mutating command.
* Never spend the same turn on a scope question and extra work ("while I was at
  it, I also ...").

## Code Style

* Prefer concise, minimal implementations -- avoid boilerplate and unnecessary
  abstraction.
* Comment every public function/method and any non-obvious logic inline.
* Prefer ASCII in source code. Use non-ASCII characters only when required for
  user-facing text, test fixtures, protocol/data literals, or existing project
  conventions.

## Git Discipline

* If the requested work is inside a cloned Git repository nested under this
  directory, treat that nested repository as the project root. Verify with
  `git rev-parse --show-toplevel`, then stage and commit only within that
  repository; do not stage or commit in any containing parent repository unless
  explicitly directed.
* Commit every logical change as its own commit with a descriptive commit
  message -- self-contained and independently revertable -- so one multi-part
  request (e.g. backend, frontend, test, ...) lands as several commits; never
  bundle unrelated changes.
* Do not stage or commit AI-agent instruction/context Markdown files unless
  explicitly directed. This includes `AGENTS.md` and similar local `.md` files
  used to guide agents.
* This restriction does not apply to normal project documentation such as
  `README.md`, `CHANGELOG.md`, API docs, design docs, or user-facing Markdown
  files when those files are part of the requested change.
* Use Conventional Commits: `feat:`, `fix:`, `refactor:`, `docs:`, `chore:`,
  `test:`, etc.
* Write short, imperative descriptions (e.g. `feat: add input validation`,
  `fix: off-by-one in retry loop`).
* Never append Co-Authored-By trailers to commit messages.
* Ask the user whether they want the work done on a separate branch. If so,
  use purpose-based branch names (e.g. `feat/<description>`,
  `fix/<description>`, `docs/<description>`); never use `agent/`, `ai/`, or
  `codex/` prefixes unless explicitly directed.
  * `opencode` exception: commit fixes for `[oc-advisor-note]` or `oc-advisor`
    review notes on the current branch rather than opening a new one.
* Never run `git push` unless explicitly directed; keep all commits local.

## Dependencies

* Pick the latest version the package manager resolves against existing project
  constraints, including lockfiles and manifest ranges.
* Before finalizing a dependency add/update, check the registry (npm, NuGet,
  PyPI, GitHub, ...) for explicit deprecation signals, such as `deprecated`,
  yanked releases, or archived repositories, on the chosen package and version.
  If any are found, prefer a non-deprecated alternative when practical;
  otherwise warn inline with the package name, signal source, and suggested
  alternative if the registry provides one, then proceed.

## Subagents

* Default to delegating context-heavy work to subagents so the main session
  accumulates conclusions, not raw process. Strong candidates: codebase
  exploration/research, reading or summarizing many files, and independent
  sub-tasks that can run in parallel. The subagent absorbs the noisy tool
  calls and returns only a summary.
* Do not wrap trivial or single tool calls in a subagent. A one-file read or a
  quick `rg`/`fd` search is cheaper run directly than paying the spawn and
  round-trip overhead.
* Keep tightly-coupled work in the main context. Do not delegate edits that
  depend on each other's output, and never have two subagents edit the same
  file -- they share the working directory and will clobber each other.
* Subagents start with a fresh context and the task prompt is the only input
  channel. Pass every needed file path, error message, and decision explicitly;
  they cannot see the main conversation.
* Give each subagent explicit success criteria and a structured return format
  so it reports cleanly instead of exploring open-endedly.
* Where it cuts cost without hurting quality, route exploration/search
  subagents to a smaller/faster model and reserve the main session for
  synthesis and architectural judgment.
'@
}

# Internal configuration for Install-GlobalClaudeMd and related Claude Code setup functions
# DeepSeek Web Search behavior: https://api-docs.deepseek.com/quick_start/agent_integrations/claude_code
$_ClaudeInternal = @{
    GlobalClaudeMd = @"
## MCP Tool Preferences

**When using Z.ai models (glm-*):**
Use Z.ai MCP servers for:
- Web searches
- Web content
- Image analysis
- Text extraction

**When using MiniMax models (MiniMax-*):**
Note: MiniMax-M4 and MiniMax-M3.1 Flash natively support multimodal input (images and video) in addition to MCP.
Use MiniMax MCP server for:
- Web searches (``web_search``)
- Image understanding (``understand_image``)

**When using DeepSeek models (deepseek-*):**
Use Claude Code's built-in Web Search tool for web searches; DeepSeek supports it natively through its API with costs.
deepseek-flash natively supports multimodal image understanding (both OpenAI and Anthropic formats). deepseek-v4-pro is text-only; use MiniMax MCP or Z.ai MCP servers if image analysis is required with legacy pro models.
**When using genuine Anthropic account (Claude Code with native models):**
Use built-in web fetch and web search tools directly -- they will yield the best results.

If an MCP tool is unavailable or underperforming, inform the user and suggest alternatives.
"@
    DownloadBaseUrl = 'https://downloads.claude.ai/claude-code-releases'
}

# Internal configuration for the AI API key credential helpers (Set-AiApiKeysCS,
# Load-AiApiKeysFromCS). Single source of truth: register a provider key once here
# instead of editing a literal list inside each helper.
$_AiKeysInternal = @{
    # Every key shares one resource userName so they form a logical group in Credential
    # Manager and can be enumerated/cleared together.
    UserName = 'api-key'
    # Keys Set-AiApiKeysCS prompts for and Load-AiApiKeysFromCS injects into the session.
    Names    = @(
        'DEEPSEEK_API_KEY'
        'ZAI_API_KEY'
        'MINIMAX_CODE_API_KEY'
        'KIMI_CODE_PLAN_API_KEY'
        'QWEN_TOKEN_PLAN_API_KEY'
        'GEMINI_API_KEY'
        'NVIDIA_API_KEY'
        'OPENROUTER_API_KEY'
        'OPENCODE_GO_API_KEY'
        'AMDRC_API_KEY'
        'QWENCLOUD_PAYG_API_KEY'
        'CORAL_SUBSCRIPTION_KEY'
    )
    # Aliases stored alongside Names but never prompted for on their own: saving Source
    # writes the same secret to Alias. Loaded like any other entry.
    Aliases  = @(
        @{ Alias = 'BAILIAN_TOKEN_PLAN_API_KEY'; Source = 'QWEN_TOKEN_PLAN_API_KEY' }
    )
}

# Internal configuration for Install-AiTools and Invoke-AiUpgrade
$_AiToolsInternal = @{
    PowerShellModules      = @(
        @{
            Name               = 'Pester'
            MinimumVersion     = '6.0'
            Repository         = 'PSGallery'
            Scope              = 'CurrentUser'
            Force              = $true
            SkipPublisherCheck = $true
        }
    )
    WingetPackages         = @(
        'Microsoft.Coreutils',
        'Microsoft.VCRedist.2015+.x64',
        'Microsoft.VCRedist.2015+.x86',
        'Microsoft.IntelligentTerminal',
        'ShiningLight.OpenSSL.Light',
        'TwibrightLabs.Links',
        'OpenJS.NodeJS.LTS',
        'GnuPG.Gpg4win',
        'Oven-sh.Bun',
        '7zip.7zip',
        'FiloSottile.age',
        'GitHub.cli',
        'Notepad++.Notepad++',
        'Lapce.Lapce',
        'Microsoft.Edit',
        'Python.PythonInstallManager',
        'cURL.cURL',
        'aria2.aria2',
        'jqlang.jq',
        'mtkennerly.shawl',
        'BurntSushi.ripgrep.MSVC',
        'junegunn.fzf',
        'sharkdp.fd',
        'JFLarvoire.Ag',
        'chmln.sd',
        'dandavison.delta',
        'sharkdp.bat',
        'eza-community.eza',
        'dalance.procs',
        'MrKaran.Doggo',
        'ducaale.xh',
        'medialab.xan',
        'oschwartz10612.Poppler',
        'uutils.diffutils',
        'EliFulkerson.tcping',
        'FujiApple.Trippy',
        'natesales.q',
        'tstack.lnav',
        'Microsoft.err',
        'wagoodman.dive',
        'astral-sh.uv',
        'pnpm.pnpm',
        'SQLite.SQLite',
        'koalaman.shellcheck',
        'Microsoft.VisualStudioCode',
        'VSCodium.VSCodium',
        'marlocarlo.psmux',
        'marlocarlo.pstop',
        'marlocarlo.psnet',
        'MarcoPontello.TrID'
    )
    MoreAiWingetPackages   = @(
        'SST.OpenCodeDesktop',
        'Google.Antigravity',
        'Google.AntigravityIDE',
        'ZhipuAI.ZCode',
        'MiniMax.MiniMaxCode',
        'Anysphere.Cursor',
        'Finesssee.Win-CodexBar'
    )
    ExtendedWingetPackages = @(
        'JRSoftware.InnoSetup',
        'TortoiseGit.TortoiseGit',
        'Cloudflare.cloudflared',
        'Insecure.Nmap',
        'Buct0r.fullfetch',
        'HTTPie.HTTPie',
        'Orange-OpenSource.Hurl',
        'Gyan.FFmpeg',
        'ImageMagick.ImageMagick',
        'Inkscape.Inkscape',
        'Google.Libwebp',
        'libjxl.libjxl',
        'JohnMacFarlane.Pandoc',
        'tesseract-ocr.tesseract',
        'AquaSecurity.Trivy',
        'Cisco.ClamAV',
        'astral-sh.ruff',
        'Microsoft.Sqlcmd',
        'HeidiSQL.HeidiSQL',
        'TheDocumentFoundation.LibreOffice',
        'OlegShparber.Zeal',
        'Mozilla.SeaMonkey',
        'Microsoft.Sysinternals.Suite'
    )
    DbWingetPackages       = @(
        'Oracle.MySQLShell',
        'Oracle.SQLcl',
        'PostgreSQL.psqlODBC',
        'PostgreSQL.pgAdmin'
    )
    SdkWingetPackages      = @(
        'Microsoft.OpenJDK.25',
        'Rustlang.Rustup',
        'GoLang.Go',
        'StrawberryPerl.StrawberryPerl'
    )
    DockerWingetPackage    = 'Docker.DockerDesktop'
    PodmanWingetPackage    = 'RedHat.Podman'
    GitWingetPackage       = 'Git.Git'
    Urls                   = @{
        AgyCli        = 'https://antigravity.google/cli/install.ps1'
        ClaudeCli     = 'https://claude.ai/install.ps1'
        CodexCli      = 'https://chatgpt.com/codex/install.ps1'
        GrokCli       = 'https://x.ai/cli/install.ps1'
        CcStatusline  = 'https://raw.githubusercontent.com/thejjw/thejjw/main/bin/cc_statusline.sh'
        AgyStatusline = 'https://raw.githubusercontent.com/thejjw/thejjw/main/WindowsPowerShell/util/agy_statusline.ps1'
        OmpTps                 = 'https://raw.githubusercontent.com/thejjw/thejjw/main/omp/extensions/tps.ts'
        OmpJudgeLocalLemonade  = 'https://raw.githubusercontent.com/thejjw/thejjw/main/WindowsPowerShell/util/Set-OmpJudgeLocalLemonade.ps1'
        OmpJudgeLocalLlamaCpp  = 'https://raw.githubusercontent.com/thejjw/thejjw/main/WindowsPowerShell/util/Set-OmpJudgeLocalLlamaCpp.ps1'
        HerdrApp               = 'https://releases.herdr.dev/app/install.ps1'
    }

    # REA reverse-engineering toolchain used by the -REA stage of Install-AiTools.
    # The Ghidra release is resolved from the GitHub releases API at run time; the
    # constants below are the fallback used when the API cannot be reached.
    ReaNpmPackage    = 'rea-agents'
    # Same id as SdkWingetPackages; the OpenJDK MSI is per-machine, so the REA
    # stage skips its installer under -UserScope.
    ReaGhidraJdkWingetPackage = 'Microsoft.OpenJDK.25'
    Ghidra           = @{
        Version      = '12.1.4'
        Url          = 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.1.4_build/ghidra_12.1.4_PUBLIC_20260921.zip'
        Bytes        = 569649598
        Sha256       = 'ddac49f903da9d5bac833e5cc79395098b9c33cfd3279be5f31bd00387d2d4db'
        Root         = 'C:\Tools'
        # Ghidra's own application.properties declares application.java.min=21
        # with no maximum, so any JDK >= 21 satisfies its launcher check.
        JavaMajorMin = 21
    }

    NpmPackages            = @(
        '@earendil-works/pi-coding-agent',
        '@oh-my-pi/pi-coding-agent',
        '@musistudio/claude-code-router',
        'oh-my-free-models',
        '@firecrawl/anydoc',
        'typescript',
        'eslint',
        'prettier',
        'terser'
    )

    # commented out entries:
    # '@mimo-ai/cli',
    MoreAiNpmPackages      = @(
        '@qwen-code/qwen-code',
        '@moonshot-ai/kimi-code',
        '@deepseek-ai/dsh',
        'gloomberb'
    )
    # Keep this registry synchronized with AI CLIs managed by Install-AiTools
    # that ship a native self-update command. Probe defaults to Cmd; set it when
    # a CLI's updater probe differs from the command. VersionArgs, when set, is
    # run against the resolved command just before the updater; its first output
    # line is shown as the currently installed version (codex's updater only
    # prints the resolved new version). npm-installed packages are
    # not listed here -- aiu updates them straight from NpmPackages and
    # MoreAiNpmPackages above.
    UpgradeCommands        = @(
        @{ Label = 'agy';      Cmd = 'agy';      Args = @('update') },
        @{ Label = 'claude';   Cmd = 'claude';   Args = @('update') },
        @{ Label = 'codex';    Cmd = 'codex';    Args = @('update'); VersionArgs = @('--version') },
        @{ Label = 'opencode'; Cmd = 'opencode'; Args = @('upgrade') },
        @{ Label = 'grok';     Cmd = 'grok';     Args = @('update') },
        @{ Label = 'rea';      Cmd = 'rea';      Args = @('update') }
    )

    # npm packages that aiu updates only when already installed, wrapped in hook
    # functions (named, so tests can mock them). They need not appear in the
    # npm lists above. Pre runs only when the package has an update; it returns
    # an object whose Proceed property allows the update (a vetoing hook records
    # why with Add-DeferredNote). Post receives that object as -PreResult and
    # runs after 'npm up -g' even when npm fails.
    NpmUpgradeHooks        = @(
        @{ Package = '@getpaseo/cli'; Pre = 'Invoke-PaseoPreUpgrade'; Post = 'Invoke-PaseoPostUpgrade' }
    )

    # Paseo (paseo.sh) agent daemon. Install-PaseoCli is the default path (npm CLI
    # daemon started at sign-in); Install-PaseoApp swaps it for the desktop app.
    # NpmPackage is deliberately absent from NpmPackages: Install-AiTools would
    # otherwise reinstall the CLI after Install-PaseoApp removed it.
    Paseo                  = @{
        NpmPackage            = '@getpaseo/cli'
        WingetPackage         = 'Paseo.Paseo'
        MinimumNodeVersion    = '22.16.0'
        StartupShortcutName   = 'Paseo daemon.lnk'
        # Apps & Features key of the desktop app: the winget manifest's ProductCode,
        # which electron-builder derives from appId (sh.paseo.desktop), so it is
        # stable across versions and the same for per-user and all-users installs.
        AppProductCode        = 'ca8eee31-e786-591a-8405-a3710823b93a'
        # Fallback match on the entry's DisplayName (NSIS: "Paseo <version>").
        AppDisplayNamePattern = '^Paseo(\s+v?\d[\w.+-]*)?$'
    }
}

# Internal configuration for Install-Fonts.
#
# Each pack is pinned to a specific upstream release. When bumping a version,
# update Url, Bytes, and (if the archive layout changed) Include/Probe together.
#
# Fields:
#   Name     Human-readable pack name; also the token matched by -Name filtering.
#   Url      Direct download URL (GitHub release asset or CDN). Warned on failure.
#   Bytes    Download size measured at authoring time; used for the pre-run size
#            report so the user sees the transfer cost before anything downloads.
#   Fonts    Approx. count of font files this pack installs after Include filtering
#            (from archive inspection); used only for the pre-run summary total.
#   Kind     'Zip' = archive to open with .NET; '7z' = archive to extract with
#            Windows' inbox tar.exe (any archive it reads, so .7z or .tar.xz);
#            'File' = the URL is itself a single font.
#   Include  Regex (case-insensitive) matched against each archive entry's relative
#            path. Only matching entries are extracted+installed. Chosen per pack
#            to install ONE clean set and skip redundant format folders plus
#            __MACOSX/AppleDouble junk. When a pack ships multiple formats the
#            preference is variable -> OTF -> static, EXCEPT where a font's
#            variable build renames its family (e.g. "Pretendard Variable" instead
#            of "Pretendard", verified by reading the name table); those fall back
#            to a static set so a plain family name keeps resolving.
#            Ignored for Kind='File'.
#   Probe    A representative installed font filename. If it already exists in the
#            target Fonts folder, the whole pack is skipped (no download) unless
#            -Force is passed. This is the cheap pre-download idempotency check.
#   Extended $true packs are skipped unless -Extended is passed. This keeps the
#            especially large Source Han CJK downloads, and superseded entries
#            kept only as a fallback (e.g. JetBrainsMono), explicitly opt-in.
#   Note     Optional freeform note shown in -ListOnly output.
$_FontInstallInternal = @{
    # Per-user (no admin) install target and its font-registration registry key.
    UserFontsDir = (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\Fonts')
    UserRegPath  = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Fonts'
    # All-users (-AllUsers, requires admin) install target and its registry key.
    MachineFontsDir = (Join-Path $env:WINDIR 'Fonts')
    MachineRegPath  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Fonts'

    Packs = @(
        [pscustomobject]@{ Name = 'IntelOneMono';        Url = 'https://github.com/intel/intel-one-mono/releases/download/V1.5.0/intel-one-mono-ttf.zip'; Bytes = 576167; Fonts = 8; Kind = 'Zip'; Include = '(?i)^intel-one-mono-ttf/[^/]+\.ttf$'; Probe = 'IntelOneMono-Regular.ttf'; Extended = $false; Note = 'Screen-optimized TTF, 4 weights with matching italics; family "Intel One Mono".' }
        [pscustomobject]@{ Name = 'GoormSansCode';       Url = 'https://statics.goorm.io/fonts/GoormSansCode/v1.0.1/goorm-sans-code-1.0.1.zip'; Bytes = 4528715;   Fonts = 1;  Kind = 'Zip';  Include = '(?i)^goorm sans code 2/Public/[^/]+\.ttf$'; Probe = 'goorm_Sans_Code_400.ttf';                 Extended = $false; Note = 'Coding sans (single weight).' }
        [pscustomobject]@{ Name = 'Jetendard';           Url = 'https://github.com/kuskhan/jetendard/releases/download/v0.1.0/Jetendard-TTF.zip'; Bytes = 37427141; Fonts = 16; Kind = 'Zip';  Include = '(?i)^ttf/[^/]+\.ttf$';                     Probe = 'Jetendard-Regular.ttf';                  Extended = $false; Note = 'Static TTF weights.' }
        [pscustomobject]@{ Name = 'YeomilMono';          Url = 'https://github.com/taevel02/yeomil-mono/releases/download/v1.1.2/YeomilMono-TTF.zip'; Bytes = 3055539; Fonts = 3; Kind = 'Zip';  Include = '(?i)^[^/]+\.ttf$';                         Probe = 'YeomilMono-Regular.ttf';                 Extended = $false; Note = 'Monospace, 3 weights.' }
        [pscustomobject]@{ Name = 'Pretendard';          Url = 'https://github.com/orioncactus/pretendard/releases/download/v1.3.9/Pretendard-1.3.9.zip'; Bytes = 47304526; Fonts = 9; Kind = 'Zip'; Include = '(?i)^public/static/alternative/[^/]+\.ttf$'; Probe = 'Pretendard-Regular.ttf';        Extended = $false; Note = 'Static TTF: its variable build registers as family "Pretendard Variable", so static is used for a clean "Pretendard" family.' }
        [pscustomobject]@{ Name = 'WantedSans';          Url = 'https://github.com/wanteddev/wanted-sans/releases/download/v1.0.3/WantedSans-1.0.3.zip'; Bytes = 21656532; Fonts = 7; Kind = 'Zip'; Include = '(?i)^ttf/[^/]+\.ttf$';                     Probe = 'WantedSans-Regular.ttf';                 Extended = $false; Note = 'Static TTF: variable build registers as "Wanted Sans Variable"; static keeps a clean "Wanted Sans" family.' }
        [pscustomobject]@{ Name = 'Galmuri';             Url = 'https://github.com/quiple/galmuri/releases/download/v2.40.4/Galmuri-v2.40.4.zip'; Bytes = 19938873; Fonts = 20; Kind = 'Zip'; Include = '(?i)^[^/]+\.(ttf|ttc)$';                   Probe = 'Galmuri11.ttf';                          Extended = $false; Note = 'Pixel font family; all root-level ttf/ttc.' }
        [pscustomobject]@{ Name = 'OpenDyslexic';        Url = 'https://github.com/antijingoist/opendyslexic/releases/download/v0.91.12/opendyslexic-0.910.12-rc2-2019.10.17.zip'; Bytes = 3627458; Fonts = 4; Kind = 'Zip'; Include = '(?i)^[^/]+\.otf$';               Probe = 'OpenDyslexic-Regular.otf';               Extended = $false; Note = 'OTF; skips eot/woff web formats.' }
        [pscustomobject]@{ Name = 'FiraCode';            Url = 'https://github.com/tonsky/FiraCode/releases/download/6.2/Fira_Code_v6.2.zip'; Bytes = 2462987; Fonts = 6; Kind = 'Zip'; Include = '(?i)^ttf/[^/]+\.ttf$';                          Probe = 'FiraCode-Regular.ttf';                   Extended = $false; Note = 'Static TTF: the VF defaults to Light weight and legacy apps see "Fira Code Light"; static defaults to Regular with a clean "Fira Code" family.' }
        [pscustomobject]@{ Name = 'SarasaGothicK';       Url = 'https://github.com/be5invis/Sarasa-Gothic/releases/download/v1.0.43/SarasaGothicK-TTF-1.0.43.7z'; Bytes = 63466660; Fonts = 10; Kind = '7z'; Include = '(?i)^SarasaGothicK-[^/]+\.ttf$'; Probe = 'SarasaGothicK-Regular.ttf'; Extended = $false; Note = 'Korean Sarasa Gothic, 5 hinted weights with italics. Requires Windows tar.exe.' }
        [pscustomobject]@{ Name = 'SarasaMonoK';         Url = 'https://github.com/be5invis/Sarasa-Gothic/releases/download/v1.0.43/SarasaMonoK-TTF-1.0.43.7z'; Bytes = 66490261; Fonts = 10; Kind = '7z'; Include = '(?i)^SarasaMonoK-[^/]+\.ttf$'; Probe = 'SarasaMonoK-Regular.ttf'; Extended = $false; Note = 'Korean monospaced Sarasa, 5 hinted weights with italics. Requires Windows tar.exe.' }
        [pscustomobject]@{ Name = 'SourceHanSans';       Url = 'https://github.com/adobe-fonts/source-han-sans/releases/download/2.005R/02_SourceHanSans-VF.zip'; Bytes = 888816761; Fonts = 1; Kind = 'Zip'; Include = '(?i)^Variable/OTC/SourceHanSans-VF\.ttf\.ttc$'; Probe = 'SourceHanSans-VF.ttf.ttc';       Extended = $true;  Note = 'LARGE ~848 MB. Installs only the pan-CJK OTC variable collection.' }
        [pscustomobject]@{ Name = 'SourceHanSerif';      Url = 'https://github.com/adobe-fonts/source-han-serif/releases/download/2.003R/02_SourceHanSerif-VF.zip'; Bytes = 750817685; Fonts = 1; Kind = 'Zip'; Include = '(?i)^Variable/OTC/SourceHanSerif-VF\.ttf\.ttc$'; Probe = 'SourceHanSerif-VF.ttf.ttc';   Extended = $true;  Note = 'LARGE ~716 MB. Installs only the pan-CJK OTC variable collection.' }
        [pscustomobject]@{ Name = 'SourceHanMono';       Url = 'https://github.com/adobe-fonts/source-han-mono/releases/download/1.002/SourceHanMono.ttc'; Bytes = 122117628; Fonts = 1; Kind = 'File'; Include = $null;                              Probe = 'SourceHanMono.ttc';                      Extended = $true;  Note = 'LARGE ~116 MB. Direct .ttc download (no archive).' }
        # Opt-in fallback: the default set installs JetBrainsMonoNerdMono, the same
        # typeface plus the Nerd icon glyphs. Restore Extended = $false below if
        # JetBrainsMonoNerdMono ever ceases to exist upstream.
        [pscustomobject]@{ Name = 'JetBrainsMono';       Url = 'https://github.com/JetBrains/JetBrainsMono/releases/download/v2.304/JetBrainsMono-2.304.zip'; Bytes = 5622857; Fonts = 2; Kind = 'Zip'; Include = '(?i)^fonts/variable/[^/]+\.ttf$';         Probe = 'JetBrainsMono[wght].ttf';                Extended = $true;  Note = 'FALLBACK (opt-in): official variable TTF (upright + italic); registers cleanly as "JetBrains Mono", so variable is kept over the static ttf/ set. Superseded in the default set by JetBrainsMonoNerdMono.' }
        [pscustomobject]@{ Name = 'JetBrainsMonoNerdMono'; Url = 'https://github.com/ryanoasis/nerd-fonts/releases/download/v3.5.1/JetBrainsMono.tar.xz';     Bytes = 7284244; Fonts = 16; Kind = '7z'; Include = '(?i)^JetBrainsMonoNerdFontMono-[^/]+\.ttf$'; Probe = 'JetBrainsMonoNerdFontMono-Regular.ttf'; Extended = $false; Note = 'Nerd Fonts v3.5.1 patched build of JetBrains Mono 2.304 (icons + Powerline glyphs); JetBrains ships no Nerd build, so this comes from the upstream patch project. "Mono" keeps every icon one cell wide so the grid stays aligned; the -NF/-Propo variants and the -NL (no-ligature) set are skipped. The 7.3 MB .tar.xz is used instead of the 134 MB all-variant .zip, which holds the same files.' }
        [pscustomobject]@{ Name = 'IBMPlexMono';         Url = 'https://github.com/IBM/plex/releases/download/%40ibm%2Fplex-mono%402.5.0/ibm-plex-mono.zip'; Bytes = 6940652; Fonts = 16; Kind = 'Zip'; Include = '(?i)^ibm-plex-mono/fonts/complete/otf/[^/]+\.otf$'; Probe = 'IBMPlexMono-Regular.otf';        Extended = $false; Note = 'OTF, all 16 weights incl. italics; skips ttf/woff/woff2.' }
        [pscustomobject]@{ Name = 'IBMPlexSansKR';       Url = 'https://github.com/IBM/plex/releases/download/%40ibm%2Fplex-sans-kr%401.1.0/ibm-plex-sans-kr.zip'; Bytes = 73268731; Fonts = 8; Kind = 'Zip'; Include = '(?i)^ibm-plex-sans-kr/fonts/complete/otf/[^/]+\.otf$'; Probe = 'IBMPlexSansKR-Regular.otf';    Extended = $false; Note = 'LARGE ~73 MB (full zip also bundles ttf/woff/woff2); installs OTF, all 8 Korean weights.' }
        [pscustomobject]@{ Name = 'MonaSans';            Url = 'https://github.com/github/mona-sans/releases/download/v2.0.27/mona-sans-variable-v2.0.27.zip'; Bytes = 2674251; Fonts = 11; Kind = 'Zip'; Include = '(?i)^fonts/variable/[^/]+\.ttf$';          Probe = 'MonaSansVF[opsz,wght].ttf';              Extended = $false; Note = 'Variable-only distribution (multiple width/optical axes).' }
        [pscustomobject]@{ Name = 'SUIT';                Url = 'https://github.com/sun-typeface/SUIT/releases/download/v2.0.5/SUIT-Variable-ttf.zip'; Bytes = 812043; Fonts = 1; Kind = 'Zip'; Include = '(?i)^[^/]+\.ttf$';                            Probe = 'SUIT-Variable.ttf';                      Extended = $false; Note = 'Single variable TTF.' }
        [pscustomobject]@{ Name = 'MonoplexCJKNerd';     Url = 'https://github.com/y-kim/monoplex/releases/download/monoplex-cjk-nerd-font-1.3.0/MonoplexCJKNerdFont_v1.3.0.zip'; Bytes = 147953633; Fonts = 16; Kind = 'Zip'; Include = '(?i)^MonoplexCJKNerdFont/[^/]+\.ttf$';              Probe = 'MonoplexCJKNerdFont-Regular.ttf';          Extended = $false; Note = 'LARGE ~141 MB. Monospace CJK programming font with Nerd Fonts 3.5.1 icons (3,705 PUA + 6,896 Nerd private-use glyphs); family "Monoplex CJK Nerd Font". Hangul + CJK Ext-A + ~21k CJK unified ideographs. 8 weights (Thin..Bold plus Text) with italics. Replaces the v0.0.2 MonoplexKR pack, whose Nerd family predates the Nerd private-use plane.' }
        [pscustomobject]@{ Name = 'MinSans';             Url = 'https://github.com/poposnail61/min-sans/releases/download/v1.4.2/fonts.zip'; Bytes = 31533194; Fonts = 10; Kind = 'Zip'; Include = '(?i)^fonts/static/[^/]+\.otf$';              Probe = 'MinSans-Regular.otf';                    Extended = $false; Note = 'Static OTF: variable build registers as "Min Sans VF"; static keeps a clean "Min Sans" family. Skips __MACOSX.' }
        [pscustomobject]@{ Name = 'Dalmoori';            Url = 'https://github.com/RanolP/dalmoori-font/releases/download/v0.200/dalmoori-font.zip'; Bytes = 775035; Fonts = 1; Kind = 'Zip'; Include = '(?i)^[^/]+\.ttf$';                            Probe = 'dalmoori.ttf';                           Extended = $false; Note = 'Single pixel TTF.' }
        [pscustomobject]@{ Name = 'NanumGothicCoding';   Url = 'https://github.com/naver/nanumfont/releases/download/VER2.5/NanumGothicCoding-2.5.zip'; Bytes = 1707449; Fonts = 2; Kind = 'Zip'; Include = '(?i)^[^/]+\.ttf$';                       Probe = 'NanumGothicCoding.ttf';                  Extended = $false; Note = 'Regular + Bold; skips __MACOSX.' }
        [pscustomobject]@{ Name = 'NanumGothic';         Url = 'https://hangeul.naver.com/hangeul_static/webfont/zips/nanum-gothic.zip'; Bytes = 12905726; Fonts = 4; Kind = 'Zip'; Include = '(?i)^[^/]+\.ttf$';                Probe = 'NanumGothic.ttf';                        Extended = $false; Note = 'TTF, 4 weights (Light/Regular/Bold/ExtraBold). TTF is used because the bundled OTF renames the family to "NanumGothicOTF".' }
        [pscustomobject]@{ Name = 'NanumMyeongjo';       Url = 'https://hangeul.naver.com/hangeul_static/webfont/zips/nanum-myeongjo.zip'; Bytes = 7353677; Fonts = 3; Kind = 'Zip'; Include = '(?i)^[^/]+\.ttf$';               Probe = 'NanumMyeongjo.ttf';                      Extended = $false; Note = 'TTF, 3 weights (Regular/Bold/ExtraBold). TTF keeps a clean "NanumMyeongjo" family (OTF is "NanumMyeongjoOTF").' }
        [pscustomobject]@{ Name = 'NanumBarunGothic';    Url = 'https://hangeul.naver.com/hangeul_static/webfont/zips/nanum-barun-gothic.zip'; Bytes = 15416063; Fonts = 4; Kind = 'Zip'; Include = '(?i)^[^/]+\.ttf$';         Probe = 'NanumBarunGothic.ttf';                   Extended = $false; Note = 'TTF, 4 weights (UltraLight/Light/Regular/Bold). TTF keeps a clean "NanumBarunGothic" family (OTF is "NanumBarunGothicOTF").' }
        [pscustomobject]@{ Name = 'NanumSquare';         Url = 'https://hangeul.naver.com/hangeul_static/webfont/zips/nanum-square.zip'; Bytes = 4203717; Fonts = 8; Kind = 'Zip'; Include = '(?i)^[^/]+\.ttf$';                 Probe = 'NanumSquareR.ttf';                       Extended = $false; Note = 'TTF, 8 files: "NanumSquare" + "NanumSquare_ac" (alphabet-matched) sub-families, 4 weights each. TTF keeps clean names (OTF appends "OTF").' }
        [pscustomobject]@{ Name = 'NanumSquareNeo';      Url = 'https://hangeul.naver.com/hangeul_static/webfont/zips/nanum-square-neo.zip'; Bytes = 9765932; Fonts = 5; Kind = 'Zip'; Include = '(?i)^nanum-square-neo/TTF/[^/]+\.ttf$'; Probe = 'NanumSquareNeo-bRg.ttf';            Extended = $false; Note = 'Static TTF, 5 weights (Light..Heavy). Static TTF is used because both the variable ("NanumSquare Neo variable") and OTF ("NanumSquare Neo OTF") rename the family; static keeps a clean "NanumSquare Neo".' }
        [pscustomobject]@{ Name = 'NanumSquareRound';    Url = 'https://hangeul.naver.com/hangeul_static/webfont/zips/nanum-square-round.zip'; Bytes = 2535434; Fonts = 4; Kind = 'Zip'; Include = '(?i)^[^/]+\.ttf$';          Probe = 'NanumSquareRoundR.ttf';                  Extended = $false; Note = 'TTF, 4 weights (Light/Regular/Bold/ExtraBold). TTF keeps a clean "NanumSquareRound" family (OTF appends "OTF").' }
        [pscustomobject]@{ Name = 'NanumHuman';          Url = 'https://hangeul.naver.com/hangeul_static/webfont/zips/NanumHuman.zip'; Bytes = 6190692; Fonts = 6; Kind = 'Zip'; Include = '(?i)^NanumHuman/[^/]+\.ttf$';           Probe = 'NanumHumanRegular.ttf';                  Extended = $false; Note = 'TTF, 6 weights (ExtraLight..Heavy); skips __MACOSX/woff. Both formats are suffixed upstream, so this registers as "NanumHuman TTF".' }
        [pscustomobject]@{ Name = 'D2Coding';            Url = 'https://github.com/naver/d2-coding-font/releases/download/VER1.4.0/D2Coding-Ver1.4.0-20261003.zip'; Bytes = 21298887; Fonts = 1; Kind = 'Zip'; Include = '(?i)^D2CodingAll/[^/]+\.ttc$';           Probe = 'D2Coding-Ver1.4.0-20261003-all.ttc';     Extended = $false; Note = 'Installs the D2CodingAll .ttc (regular+bold+ligature in one collection).' }
        [pscustomobject]@{ Name = 'KoPubWorld';          Url = 'https://www.kopus.org/wp-content/uploads/2026/04/KOPUBWORLD_OTF_FONTS2026.zip'; Bytes = 20297063; Fonts = 6; Kind = 'Zip'; Include = '(?i)^[^/]+\.otf$';        Probe = 'KoPubWorld Batang_Pro Light.otf';        Extended = $false; Note = 'OTF-only (2026 release). KoPubWorld Batang (serif) + Dotum (sans), 3 weights each (Light/Medium/Bold).' }
        [pscustomobject]@{ Name = 'KoPub';               Url = 'https://www.kopus.org/wp-content/uploads/2022/04/KOPUB2.0_OTF_FONTS.zip'; Bytes = 12640328; Fonts = 6; Kind = 'Zip'; Include = '(?i)^[^/]+\.otf$';             Probe = 'KoPub Batang_Pro Light.otf';             Extended = $false; Note = 'OTF-only (classic KoPub 2.0). KoPub Batang (serif) + Dotum (sans), 3 weights each (Light/Medium/Bold).' }
        # Fixed = default Sans design, Normal width, 4 faces (Regular/Bold + Italics).
        # Intentionally not the Extended/Oblique/Slab/Term/SS/Aile/Etoile variants.
        [pscustomobject]@{ Name = 'IosevkaFixed';         Url = 'https://github.com/be5invis/Iosevka/releases/download/v34.9.1/PkgTTF-IosevkaFixed-34.9.1.zip'; Bytes = 148458241; Fonts = 4; Kind = 'Zip'; Include = '(?i)^IosevkaFixed-(Regular|Bold|Italic|BoldItalic)\.ttf$'; Probe = 'IosevkaFixed-Regular.ttf'; Extended = $false; Note = 'LARGE ~142 MB archive, installs 4. Default Sans Fixed, Normal width only (Regular/Bold + Italics); Fixed has no ligatures, family "Iosevka Fixed". Excludes Extended/Oblique/Slab/Term/SS/Aile/Etoile.' }
        [pscustomobject]@{ Name = 'Camelana';            Url = 'https://github.com/ericfortis/camelana/archive/refs/tags/v2.6.zip'; Bytes = 4246926; Fonts = 4; Kind = 'Zip'; Include = '(?i)^camelana-2\.6/v2_camelana/[^/]+\.ttf$'; Probe = 'Camelana-Regular.ttf'; Extended = $false; Note = 'Proportional coding font (not monospaced) with padded CamelCase capitals and coding ligatures (Regular only); family "Camelana", Regular/Italic/SemiBold/SemiBoldItalic. Upstream publishes no release assets, so this is the source archive of tag v2.6; only v2_camelana/*.ttf is extracted.' }
        [pscustomobject]@{ Name = 'LucioleMono';          Url = 'https://github.com/scriptor-pro/luciole-mono/archive/512adfb2f48a622e1f4bc60232d93486e3c29ceb.zip'; Bytes = 525587; Fonts = 4; Kind = 'Zip'; Include = '(?i)/dist/LucioleMono-(Regular|Bold|Italic|BoldItalic)\.ttf$'; Probe = 'LucioleMono-Regular.ttf'; Extended = $false; Note = 'Accessibility mono: monospaced derivative of Luciole (Laurent Bourcellier & Jonathan Perez, typographies.fr). 4 weights under one clean family "Luciole Mono"; slashed zero, redrawn i/j/l/r. CC-BY 4.0. Upstream ships no release assets, so this is the source archive of commit 512adfb; only dist/*.ttf is extracted.' }
        [pscustomobject]@{ Name = 'JuliaMono';            Url = 'https://raw.githubusercontent.com/cormullion/juliamono/0dfc749503778730d6af79183a17fcde668ae626/juliamono-ttf.zip'; Bytes = 21837318; Fonts = 14; Kind = 'Zip'; Include = '(?i)^[^/]+\.ttf$'; Probe = 'JuliaMono-Regular.ttf'; Extended = $false; Note = 'Monospace for scientific/technical Unicode (Greek, math operators, symbols); 7 weights with italics, family "JuliaMono", v0.63.2. ~3.3 MB per face (~47 MB installed). Upstream publishes no release assets, so this is the repo-tracked juliamono-ttf.zip pinned to commit 0dfc749.' }
    )
}

# Internal configuration for Install-AiSkills
$_AiSkillsInternal = @{
    RepoUrl               = 'https://github.com/thejjw/thejjw.git'
    Branch                = 'main'
    SparsePath            = 'ai-skills'
    OpenCodeClaudeSkills  = @('codebase-docs', 'web-search-ddg', 'web-search-startpage', 'z-ai-usage-query', 'minimax-usage-query', 'deepseek-usage-query', 'kimi-usage-query', 'deep-research', 'polish-document', 'rust-style', 'cpp-style')
    AntigravitySharedSkills  = @('codebase-docs', 'deep-research', 'polish-document', 'rust-style', 'cpp-style')
    AntigravityCliOnlySkills = @('session-exporter', 'agy-usage-query')
    CodexSkills           = @('export-chat-codex', 'polish-document', 'rust-style', 'cpp-style')
    OpenCodeSkillsPath    = '.agents\skills'
    ClaudeSkillsPath      = '.claude\skills'
    AntigravityAppSkillsPath = '.gemini\config\skills'
    AntigravityCliSkillsPath = '.gemini\antigravity-cli\skills'
    CodexSkillsPath       = 'skills'
    # OpenCode reads whichever global config exists (it merges config.json ->
    # opencode.json -> opencode.jsonc, last wins) and oc-advisor's install.mjs
    # prefers an existing opencode.jsonc. Resolve the same way here so the
    # profile and the plugin installer never write two different config files.
    OpenCodeConfigDir     = '.config\opencode'
    OpenCodeConfigNames   = @('opencode.jsonc', 'opencode.json')
    OpenCodeConfigNew     = 'opencode.jsonc'

    # External skill sources installed into EVERY tool's skill directory in
    # addition to the internal lists above. Each source is shallow-cloned to its
    # tip commit at install time; a clone failure warns and skips that source
    # (internal thejjw skills still install). Fields:
    #   Name       Unique label; also its subdirectory under the temp clone root.
    #   RepoUrl    Git remote to clone.
    #   Branch     Branch or tag (--branch accepts both; pin a tag to freeze).
    #   SparsePath Optional repo-relative directory containing the skills. When
    #              set, the clone is blobless+sparse and fetches only that path;
    #              omit when the repo root IS the skill tree.
    #   Skills     Skill directory names to install from the source root. The
    #              same skill name in two sources overwrites on later install,
    #              so keep the lists disjoint.
    ExternalSources       = @(
        @{
            Name       = 'go-skills'
            RepoUrl    = 'https://github.com/spf13/go-skills.git'
            Branch     = 'main'
            Skills     = @('go', 'cobra-viper', 'go-spec-reviewer', 'go-release', 'wails', 'fileflow-pathologize')
        },
        @{
            Name       = 'apollo-skills'
            RepoUrl    = 'https://github.com/apollographql/skills.git'
            Branch     = 'main'
            SparsePath = 'skills'
            Skills     = @('rust-best-practices')
        },
        @{
            Name       = 'taste-skill'
            RepoUrl    = 'https://github.com/Leonxlnx/taste-skill.git'
            Branch     = 'main'
            SparsePath = 'skills'
            Skills     = @('taste-skill')
        }
    )
}

# Internal configuration for Install-OpenCodeSettings (the oc-advisor plugin).
# PluginPath is a git pathspec, so it keeps forward slashes; the remaining
# entries are filesystem paths.
$_OpenCodeInternal = @{
    RepoUrl         = 'https://github.com/thejjw/thejjw.git'
    PluginPath      = 'oc/plugins/oc-advisor'
    InstallerRel    = 'scripts\install.mjs'
    CopyRel         = '.config\opencode\plugins\oc-advisor'
    DefaultRef      = 'main'
    DefaultCloneDir = Join-Path ([System.IO.Path]::GetTempPath()) 'opencode\oc-advisor-clone'
}

# Internal configuration for Install-ClaudeCCRSetup (Claude Code Router).
# Underscore prefix hides it from Get-Variable default scope per PowerShell convention.
# Endpoint URLs, model lists, and router role mappings are the only literals that need to
# change when retuning the cccr profile.
$_CcrInternal = @{
    Host      = '127.0.0.1'
    Port      = 3456
    Log       = $true
    Timeout   = 3000000
    Threshold = 60000
    Router = @{
        default    = 'zai,glm-5.4'                 # Sonnet (daily work)
        background = 'zai,glm-5.3-flash'          # Haiku (background subagents)
        think      = 'zai,glm-5.4'                 # Opus (Plan Mode / reasoning)
        webSearch  = 'gemini,gemini-2.5-flash'     # Google search grounding via Gemini Flash
    }
    Providers = @{
        zai = @{
            base        = 'https://api.z.ai/api/anthropic/v1/messages'
            key         = '$ZAI_API_KEY'
            # Bare ids on purpose: Z.AI rejects a literal [1m] suffix (HTTP 400, code 1211
            # "Unknown Model"); the suffix is only a Claude Code-side marker, as with MiniMax.
            models      = @('glm-5.3-flash', 'glm-5.4', 'glm-4.6v')
            transformer = 'Anthropic'
        }
        minimax = @{
            base        = 'https://api.minimax.io/anthropic/v1/messages'
            key         = '$MINIMAX_CODE_API_KEY'
            # Bare ids on purpose: the Anthropic transformer forwards these strings verbatim, and
            # MiniMax's API silently falls back to legacy MiniMax-M3 for any id it does not know
            # (the [1m] suffix is a Claude Code-side marker and is not understood server-side).
            # MiniMax-M4 and MiniMax-M3.1-Flash always think (thinking:disabled returns 400) and
            # accept output_config.effort low..max, defaulting to max.
            models      = @('MiniMax-M4', 'MiniMax-M3.1-Flash')
            transformer = 'Anthropic'
        }
        deepseek = @{
            base        = 'https://api.deepseek.com/anthropic/v1/messages'
            key         = '$DEEPSEEK_API_KEY'
            models      = @('deepseek-flash[1m]', 'deepseek-v4-pro[1m]')
            transformer = 'Anthropic'
        }
        gemini = @{
            # Gemini's native API. The CCR gemini transformer appends '{model}:generateContent'
            # to the base URL, so the trailing slash is required.
            #
            # Reference:
            #   https://ai.google.dev/gemini-api/docs              -- API docs
            #   https://ai.google.dev/gemini-api/docs/pricing     -- per-model pricing
            #   https://ai.google.dev/gemini-api/docs/rate-limits -- per-tier rate limits
            #   https://aistudio.google.com/rate-limit            -- AI Studio tier limits dashboard
            base        = 'https://generativelanguage.googleapis.com/v1beta/models/'
            key         = '$GEMINI_API_KEY'
            models      = @('gemini-2.5-flash', 'gemini-2.5-flash-lite', 'gemini-3.5-flash', 'gemini-3.1-flash-lite', 'gemini-3.1-pro-preview', 'gemini-3-flash-preview', 'gemini-2.5-pro')
            transformer = 'gemini'
        }
    }
}

# Internal configuration for Add-AppLockerBlock and Remove-AppLockerBlock.
$_AppLockerInternal = @{
    # Written into the Description of every rule this profile creates, so that
    # -List can tell managed rules apart from hand-written ones and -Revert can
    # remove exactly what was created here.
    ManagedMarker = 'Created by Add-AppLockerBlock'
    EveryoneSid   = 'S-1-1-0'
}

# Internal configuration for Disable-Copilot.
$_CopilotInternal = @{
    # Policy values written by Disable-Copilot. Kept as data so a future
    # revert can remove exactly what was created here.
    PolicyValues = @(
        @{ Path = 'HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot'; Name = 'TurnOffWindowsCopilot'; Value = 1 }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot'; Name = 'TurnOffWindowsCopilot'; Value = 1 }
        @{ Path = 'HKCU:\Software\Policies\Microsoft\Windows\WindowsAI'; Name = 'RemoveMicrosoftCopilotApp'; Value = 1 }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'; Name = 'HubsSidebarEnabled'; Value = 0 }
    )
}

# --- $_ProfileHelpers: shared helper object for the whole profile ----------
# General-purpose helpers exposed as methods on $_ProfileHelpers (e.g.
# $_ProfileHelpers.WriteSection('x')). Home for ANY cross-cutting helper.

$_ProfileHelpers = New-Module -AsCustomObject -ScriptBlock {
    # Resolves Windows Update COM API result codes to human-readable labels.
    function ResolveWUResultCode {
        param([int]$Code)
        switch ($Code) {
            0 { 'NotStarted (0)' }
            1 { 'InProgress (1)' }
            2 { 'Succeeded (2)' }
            3 { 'SucceededWithErrors (3)' }
            4 { 'Failed (4)' }
            5 { 'Aborted (5)' }
            default { "Unknown ($Code)" }
        }
    }

    # Resolves Windows Update HResult codes to human-readable error descriptions.
    function ResolveWUHResult {
        param([int]$H)
        $hex = '0x{0:X8}' -f $H
        $known = @{
            '0x00000000' = 'Success'
            '0x80240022' = 'WU_E_ALL_UPDATES_FAILED - every update in the batch failed'
            '0x80240044' = 'WU_E_NO_USERTOKEN - not elevated'
            '0x80070005' = 'E_ACCESSDENIED - needs elevation'
            '0x8024402C' = 'WU_E_PT_WINHTTP_NAME_NOT_RESOLVED - proxy/DNS'
            '0x80240438' = 'Blocked by policy (WSUS/Intune managed)'
            '0x8024001E' = 'WU_E_SERVICE_STOP - wuauserv stopping'
            '0x80072EE2' = 'Timeout reaching server'
        }
        if ($known.ContainsKey($hex)) { "$hex - $($known[$hex])" } else { $hex }
    }

    # Render a TimeSpan as a compact human-readable string.
    function FormatDuration {
        param([TimeSpan]$Value)
        if ($Value.TotalDays -ge 1)  { return ('{0:N1} d ({1:N0} h)' -f $Value.TotalDays,  $Value.TotalHours) }
        if ($Value.TotalHours -ge 1) { return ('{0:N1} h ({1:N0} m)'  -f $Value.TotalHours, $Value.TotalMinutes) }
        return ('{0:N0} m ({1:N0} s)' -f $Value.TotalMinutes, $Value.TotalSeconds)
    }

    # Print a section banner.
    function WriteSection {
        param([string]$Title)
        Write-Host ''
        Write-Host ('== {0} ==' -f $Title) -ForegroundColor Cyan
    }

    # Print the local start time for a usage-query command.
    function WriteUsageTimestamp {
        param([string]$CommandName)
        Write-Host ('[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'), $CommandName) -ForegroundColor DarkGray
    }

    # Convert epoch milliseconds to a local DateTime.
    function FromEpochMs {
        param([long]$Value)
        return [DateTimeOffset]::FromUnixTimeMilliseconds($Value).LocalDateTime
    }

    # Format a token count as a compact human-readable string.
    function FormatTokens {
        param([double]$Value)
        if ($Value -le 0) { return '0' }
        if ($Value -ge 1e9) { return ('{0}B' -f (FormatInvariant ($Value / 1e9) 'N2')) }
        if ($Value -ge 1e6) { return ('{0}M' -f (FormatInvariant ($Value / 1e6) 'N2')) }
        if ($Value -ge 1e3) { return ('{0}K' -f (FormatInvariant ($Value / 1e3) 'N2')) }
        return (FormatInvariant $Value 'N0')
    }

    # Format a cost value as a compact decimal, stripping trailing zeros.
    function FormatPrice {
        param([double]$Value)
        $s = (FormatInvariant $Value 'N6').TrimEnd('0')
        if ($s.EndsWith('.')) { $s = $s.Substring(0, $s.Length - 1) }
        return $s
    }

    # Compute total/avg/peak for a numeric series aligned to xTime.
    function GetSeriesStats {
        param([object[]]$XTime, [object[]]$Series)
        if (-not $Series -or $Series.Count -eq 0) {
            return [pscustomobject]@{ Total = 0; Avg = 0; Peak = 0; PeakHour = $null }
        }
        $total = 0; $peak = 0; $peakIdx = -1
        for ($i = 0; $i -lt $Series.Count; $i++) {
            $v = [int]$Series[$i]
            $total += $v
            if ($v -gt $peak) { $peak = $v; $peakIdx = $i }
        }
        $avg = if ($Series.Count -gt 0) { [double]$total / $Series.Count } else { 0 }
        $peakHour = if ($peakIdx -ge 0 -and $XTime -and $peakIdx -lt $XTime.Count) { [string]$XTime[$peakIdx] } else { $null }
        return [pscustomobject]@{ Total = $total; Avg = $avg; Peak = $peak; PeakHour = $peakHour }
    }

    # Detect spikes: indexes where value > SpikeRatio * avg.
    function GetSpikes {
        param([object[]]$XTime, [object[]]$Series, [double]$Avg, [double]$SpikeRatio = 3.0)
        $out = @()
        if (-not $Series -or $Avg -le 0) { return $out }
        $threshold = $SpikeRatio * $Avg
        for ($i = 0; $i -lt $Series.Count; $i++) {
            $v = [int]$Series[$i]
            if ($v -gt $threshold) {
                $hour = if ($XTime -and $i -lt $XTime.Count) { [string]$XTime[$i] } else { "idx $i" }
                $out += [pscustomobject]@{ Hour = $hour; Value = $v }
            }
        }
        return $out
    }

    # Z.AI's quota endpoint wraps payload under .data; pull that out.
    function UnwrapZaiData {
        param([object]$Response)
        if ($null -eq $Response) { return $null }

        # HTTP 200 + success:false is the documented failure mode for auth and
        # rate limits. Surface it; rendering it as zero usage is misleading.
        $hasCode = $null -ne $Response.PSObject.Properties['code']
        $code    = if ($hasCode) { [string]$Response.code } else { $null }
        $ok      = if ($null -ne $Response.PSObject.Properties['success']) { $Response.success } else { $true }
        if ($ok -eq $false -or ($hasCode -and $code -notin @('200', '0'))) {
            $msg = if ($null -ne $Response.PSObject.Properties['msg']) { [string]$Response.msg } else { 'request rejected' }
            throw "Z.AI API error (code $code): $msg"
        }

        if ($null -ne $Response.PSObject.Properties['data'] -and $null -ne $Response.data) { return $Response.data }
        return $Response
    }

    # Invariant-culture number formatting so tables never render comma decimals
    # on hosts with a localized default culture.
    function FormatInvariant([double]$Value, [string]$Format) {
        return $Value.ToString($Format, [Globalization.CultureInfo]::InvariantCulture)
    }

    # Normalize a reset timestamp from any usage provider: DateTimeOffset /
    # DateTime objects, epoch seconds or milliseconds, or ISO-8601 strings.
    # Parsing is invariant-culture so an offset is never silently dropped.
    function ConvertToResetTime([object]$Value) {
        if ($null -eq $Value) { return $null }
        if ($Value -is [DateTimeOffset]) { return $Value.ToLocalTime() }
        if ($Value -is [DateTime]) { return ([DateTimeOffset]$Value).ToLocalTime() }
        if ($Value -is [long] -or $Value -is [int]) {
            $n = [long]$Value
            # Values above 1e11 are epoch milliseconds; smaller ones are seconds.
            $ms = if ($n -gt 100000000000) { $n } else { $n * 1000 }
            return [DateTimeOffset]::FromUnixTimeMilliseconds($ms).ToLocalTime()
        }
        $parsed = [DateTimeOffset]::MinValue
        $styles = [Globalization.DateTimeStyles]::AssumeUniversal
        if ([DateTimeOffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
            return $parsed.ToLocalTime()
        }
        return $null
    }

    # Human label for a Z.AI quota window from its (unit, number) pair.
    # unit codes observed: 3=hours, 5=months, 6=weeks.
    function GetZaiWindowLabel {
        param([int]$Unit, [int]$Number)
        switch ($Unit) {
            3 { return ('{0}h' -f $Number) }
            5 { return ('{0}mo' -f $Number) }
            6 { return ('{0}w' -f $Number) }
            default { return ('unit{0}' -f $Unit) }
        }
    }

    # Big-endian readers for OpenType tables (all multi-byte fields are BE).
    function _U16 { param([byte[]]$d, [int]$o) return ([int]$d[$o] -shl 8) -bor $d[$o + 1] }
    function _U32 {
        param([byte[]]$d, [int]$o)
        return ([long]([uint32]$d[$o] -shl 24) -bor ([uint32]$d[$o + 1] -shl 16) -bor ([uint32]$d[$o + 2] -shl 8) -bor $d[$o + 3])
    }

    # Read typographic family/subfamily from a font byte[]. Handles single fonts
    # and .ttc/.otc collections (reports the first face). Returns $null on failure.
    function _ReadFontNames {
        param([byte[]]$b)
        if ($b.Length -lt 16) { return $null }
        $base = 0
        # A collection begins with the 'ttcf' tag; jump to the first face's dir.
        if ([System.Text.Encoding]::ASCII.GetString($b, 0, 4) -eq 'ttcf') { $base = [int](_U32 $b 12) }
        if (($base + 12) -gt $b.Length) { return $null }
        $num = _U16 $b ($base + 4)
        $nameOff = -1
        for ($i = 0; $i -lt $num; $i++) {
            $o = $base + 12 + $i * 16
            if (($o + 12) -gt $b.Length) { break }
            if ([System.Text.Encoding]::ASCII.GetString($b, $o, 4) -eq 'name') { $nameOff = [int](_U32 $b ($o + 8)); break }
        }
        if ($nameOff -lt 0 -or ($nameOff + 6) -gt $b.Length) { return $null }
        $count = _U16 $b ($nameOff + 2)
        $strOff = $nameOff + (_U16 $b ($nameOff + 4))
        $vals = @{}       # nameID -> value
        $score = @{}      # nameID -> priority of the value currently kept
        for ($i = 0; $i -lt $count; $i++) {
            $r = $nameOff + 6 + $i * 12
            if (($r + 12) -gt $b.Length) { break }
            $plat = _U16 $b $r; $lang = _U16 $b ($r + 4); $nameID = _U16 $b ($r + 6); $len = _U16 $b ($r + 8); $off = _U16 $b ($r + 10)
            if ($nameID -notin 1, 2, 16, 17) { continue }
            $s = $strOff + $off
            if (($s + $len) -gt $b.Length) { continue }
            if ($plat -eq 3 -or $plat -eq 0) { $v = [System.Text.Encoding]::BigEndianUnicode.GetString($b, $s, $len) }
            elseif ($plat -eq 1) { $v = [System.Text.Encoding]::ASCII.GetString($b, $s, $len) }
            else { continue }
            # Prefer Windows English (plat 3 / lang 0x0409), then any Windows
            # record, then Unicode, then Mac -- so a multilingual font shows its
            # English family name rather than whichever localized record is last.
            $pri = if ($plat -eq 3 -and $lang -eq 0x0409) { 4 } elseif ($plat -eq 3) { 3 } elseif ($plat -eq 0) { 2 } else { 1 }
            if (-not $vals.ContainsKey($nameID) -or $pri -gt $score[$nameID]) { $vals[$nameID] = $v; $score[$nameID] = $pri }
        }
        $fam = if ($vals.ContainsKey(16)) { $vals[16] } elseif ($vals.ContainsKey(1)) { $vals[1] } else { '(no family)' }
        $sub = if ($vals.ContainsKey(17)) { $vals[17] } elseif ($vals.ContainsKey(2)) { $vals[2] } else { '' }
        return [pscustomobject]@{ Family = $fam; Sub = $sub }
    }

    # Inspect a font archive (zip) for Install-Fonts catalog authoring. Prints
    # every entry with its size and, for font files (.ttf/.otf/.ttc/.otc), the
    # registered family/subfamily read from the OpenType 'name' table.
    function ShowFontArchive {
        param($Path, $Include, $NoNames)

        if ([string]::IsNullOrWhiteSpace($Path)) { Write-Error 'ShowFontArchive: -Path is required.'; return }
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

        $temp = $null
        if ($Path -match '^https?://') {
            $temp = Join-Path ([System.IO.Path]::GetTempPath()) ('fontarch_' + [System.Guid]::NewGuid().ToString('N') + '.zip')
            Write-Host ("Downloading {0}" -f $Path) -ForegroundColor DarkGray
            $swf = Get-Command Save-WebFile -ErrorAction SilentlyContinue
            try {
                if ($swf) {
                    & $swf -Uri $Path -OutFile $temp -Force -Quiet -ErrorAction Stop | Out-Null
                } else {
                    $pp = $ProgressPreference; $ProgressPreference = 'SilentlyContinue'
                    try { Invoke-WebRequest -Uri $Path -OutFile $temp -UseBasicParsing } finally { $ProgressPreference = $pp }
                }
            } catch { Write-Error ("Download failed: {0}" -f $_.Exception.Message); return }
            $zipPath = $temp
        } else {
            $zipPath = [System.IO.Path]::GetFullPath($Path)
            if (-not (Test-Path -LiteralPath $zipPath)) { Write-Error "Archive not found: $zipPath"; return }
        }

        $fontExt = '.ttf', '.otf', '.ttc', '.otc'
        $leaf = ($Path -split '[\\/]')[-1]
        try {
            $archLen = (Get-Item -LiteralPath $zipPath).Length
            $zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
            try {
                $entries = @($zip.Entries | Where-Object { $_.Name })
                Write-Host ''
                Write-Host ("== {0}" -f $leaf) -ForegroundColor Cyan
                Write-Host ("   archive: {0:N0} bytes, {1} file entr{2}" -f $archLen, $entries.Count, $(if ($entries.Count -eq 1) { 'y' } else { 'ies' })) -ForegroundColor DarkGray

                $tally = @{}
                foreach ($e in $entries) { $x = [System.IO.Path]::GetExtension($e.Name).ToLowerInvariant(); if (-not $x) { $x = '(none)' }; $tally[$x] = 1 + ($tally[$x]) }
                Write-Host ("   formats: {0}" -f (($tally.GetEnumerator() | Sort-Object Name | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }) -join '  ')) -ForegroundColor DarkGray

                $shown = $entries
                if ($Include) {
                    $shown = @($entries | Where-Object { $_.FullName -match $Include })
                    Write-Host ("   Include '{0}' -> {1} of {2} entries match" -f $Include, $shown.Count, $entries.Count) -ForegroundColor Yellow
                }

                Write-Host ''
                foreach ($e in ($shown | Sort-Object FullName)) {
                    $isFont = ([System.IO.Path]::GetExtension($e.Name).ToLowerInvariant() -in $fontExt)
                    $nameInfo = ''
                    if ($isFont -and -not $NoNames) {
                        try {
                            $ms = New-Object System.IO.MemoryStream
                            $s = $e.Open(); $s.CopyTo($ms); $s.Close()
                            $n = _ReadFontNames $ms.ToArray()
                            $ms.Dispose()
                            if ($n) { $nameInfo = ('  family="{0}"{1}' -f $n.Family, $(if ($n.Sub) { ' sub="' + $n.Sub + '"' } else { '' })) }
                            else { $nameInfo = '  (name read failed)' }
                        } catch { $nameInfo = '  (name read failed)' }
                    }
                    Write-Host ("  {0,10:N0}  {1}{2}" -f $e.Length, $e.FullName, $nameInfo)
                }
                Write-Host ''
            } finally { $zip.Dispose() }
        } finally {
            if ($temp -and (Test-Path -LiteralPath $temp)) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
        }
    }

    # Extracts selected files from a 7z archive with Windows' inbox tar.exe.
    # Throws a terminating error when the environment or archive is unsupported.
    function Expand7ZipArchive {
        param(
            [Parameter(Mandatory = $true)][string]$Path,
            [Parameter(Mandatory = $true)][string]$DestinationPath,
            [string]$Include
        )

        $archive = Get-Item -LiteralPath $Path -ErrorAction Stop
        if ($archive.PSIsContainer) { throw "7z archive path must be a file: $Path" }

        $tar = Get-Command tar.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $tar) {
            throw '7z extraction is unavailable: Windows tar.exe was not found. Install a current Windows archive-tools component and try again.'
        }

        $listing = @(& $tar.Source -tf $archive.FullName 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw ('Could not list 7z archive: {0}' -f (($listing | ForEach-Object { [string]$_ }) -join ' '))
        }

        $entries = @($listing | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
        foreach ($entry in $entries) {
            $normalized = $entry.Replace('\', '/')
            if ($normalized -match '^(?:/|[A-Za-z]:)' -or $normalized -match '(^|/)\.\.(/|$)') {
                throw "Refusing unsafe 7z archive entry: $entry"
            }
        }

        $selected = @($entries | Where-Object {
            -not $_.EndsWith('/') -and ([string]::IsNullOrWhiteSpace($Include) -or $_ -match $Include)
        })
        if ($selected.Count -eq 0) { throw "No 7z archive entries matched Include '$Include'." }

        $destination = [System.IO.Path]::GetFullPath($DestinationPath)
        $destinationPrefix = $destination.TrimEnd('\') + '\'
        [System.IO.Directory]::CreateDirectory($destination) | Out-Null
        $extractOutput = @(& $tar.Source -xf $archive.FullName -C $destination -- @selected 2>&1)
        if ($LASTEXITCODE -ne 0) {
            throw ('Could not extract 7z archive: {0}' -f (($extractOutput | ForEach-Object { [string]$_ }) -join ' '))
        }

        $result = @()
        foreach ($entry in $selected) {
            $relative = $entry.Replace('/', '\')
            $extractedPath = [System.IO.Path]::GetFullPath((Join-Path $destination $relative))
            if (-not $extractedPath.StartsWith($destinationPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Refusing extracted path outside destination: $entry"
            }
            $item = Get-Item -LiteralPath $extractedPath -Force -ErrorAction Stop
            if ($item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                throw "Refusing non-file 7z archive entry: $entry"
            }
            $result += $item.FullName
        }
        return $result
    }

    # Resolve only the tools needed for this operation before making changes.
    function ResolveSshClientTools($Names) {
        $tools = @{}
        foreach ($name in $Names) {
            $folder = if ($name -eq 'fsutil') { 'System32' } else { 'System32\OpenSSH' }
            $path = Join-Path $env:SystemRoot "$folder\$name.exe"
            if (![IO.File]::Exists($path)) { throw "Missing required executable: $path" }
            $tools[$name] = $path
        }
        $tools
    }

    # Windows PowerShell 5.1 drops empty native arguments, including ssh-keygen -P "".
    function InvokeSshTool([string]$File, [string[]]$Arguments, [string]$InputText, [switch]$Interactive) {
        $proc = [Diagnostics.Process]::new()
        $si = $proc.StartInfo
        $si.FileName = $File
        $si.UseShellExecute = $false
        $si.Arguments = @($Arguments | ForEach-Object {
            '"' + ($_ -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1') + '"'
        }) -join ' '
        $si.RedirectStandardOutput = $true
        $si.RedirectStandardError = !$Interactive
        $si.RedirectStandardInput = !$Interactive
        $si.CreateNoWindow = !$Interactive
        if (!$Interactive) { $si.EnvironmentVariables['SSH_ASKPASS_REQUIRE'] = 'never' }
        try {
            [void]$proc.Start()
            $outTask = $proc.StandardOutput.ReadToEndAsync()
            if ($Interactive) {
                $proc.WaitForExit()
                $err = ''
            } else {
                $errTask = $proc.StandardError.ReadToEndAsync()
                if ($InputText) { $proc.StandardInput.WriteLine($InputText) }
                $proc.StandardInput.Close()
                if (!$proc.WaitForExit(15000)) {
                    try { $proc.Kill() } catch {}
                    $timedOutErr = if ($errTask.Wait(1000)) { $errTask.Result.Trim() } else { '' }
                    throw "$File failed (timeout). $timedOutErr"
                }
                $err = $errTask.Result.Trim()
            }
            if ($proc.ExitCode) { throw "$File failed ($($proc.ExitCode)): $err" }
            $outTask.Result.TrimEnd()
        } finally { $proc.Dispose() }
    }

    # Capture exact text without normalizing line endings or silently replacing invalid bytes.
    function ReadSshText($Path) {
        if (![IO.File]::Exists($Path)) { return '' }
        $text = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($Path))
        if ($text.Contains([char]0) -or ($text.Length -and $text[0] -eq [char]0xfeff)) {
            throw "Expected ASCII or BOM-free UTF-8 in $Path"
        }
        $text
    }

    # DACL auto-inherit flags (AI/AR) are inheritance provenance, not effective permissions.
    function GetSshNormalizedSddl($Sddl) {
        if (!$Sddl) { return $Sddl }
        $dacl = $Sddl.IndexOf('D:')
        if ($dacl -lt 0) { return $Sddl }
        $tail = $Sddl.Substring($dacl+2)
        $stop = $tail.Length
        foreach ($marker in '(', 'S:') {
            $idx = $tail.IndexOf($marker)
            if ($idx -ge 0 -and $idx -lt $stop) { $stop = $idx }
        }
        $flags = $tail.Substring(0,$stop) -replace '(AI|AR)',''
        $Sddl.Substring(0,$dacl+2) + $flags + $tail.Substring($stop)
    }

    # Return a SHA256 digest of canonical metadata and directives to detect manual edits.
    function GetSshTextDigest([string]$Text) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-', '') }
        finally { $sha.Dispose() }
    }

    # Restrict paths to ordinary items, including when a broken link exists.
    function AssertSshPath($Path) {
        # Windows PowerShell 5.1 Get-Item cannot see dangling links; GetAttributes does not follow them.
        try { $attributes = [IO.File]::GetAttributes($Path) }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { return }
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing linked path: $Path"
        }
    }

    # Query the installed client instead of hardcoding version-dependent defaults.
    function GetSshDefaults($Tools) {
        $output = InvokeSshTool $Tools.ssh @('-T','-G','-F','none','check.invalid')
        foreach ($line in $output -split '\r?\n') {
            if ($line -match '^identityfile (.+)$') {
                $path = $Matches[1]
                if ($path -cnotmatch '^~/\.ssh/id_[a-z0-9_]+$') { throw "Unexpected default: $line" }
                $path
            }
        }
    }

    # Keep user patterns case-sensitive. A literal '*' covers the entire dimension.
    function GetSshPatterns([string[]]$Values, [switch]$UserPattern) {
        $pattern = if ($UserPattern) { '\A[A-Za-z0-9._@*?-]+\z' } else { '\A[A-Za-z0-9._:*?-]+\z' }
        if (!$Values.Count) { throw 'At least one SSH pattern is required.' }
        $unique = @()
        foreach ($v in $Values) {
            if ($v -cnotmatch $pattern) { throw "Invalid SSH pattern: $v" }
            if ($unique -cnotcontains $v) { $unique += $v }
        }
        if ($unique -contains '*') { return '*' }
        $unique
    }

    # A checksum covers the whole body, including filters and explicit default paths.
    function ConvertToSshIdentityBlock($Rule, $NL, [switch]$Defer, $Fallbacks) {
        $body = @(
            "# Name: $($Rule.Name)"
            "# KeyId: $($Rule.KeyId)"
            "# Fingerprint: $($Rule.Fingerprint)"
            "# Type: $($Rule.KeyType)"
            "Match final originalhost $($Rule.HostName -join ',') user $($Rule.UserName -join ',')"
            "    IdentityFile ~/.ssh/import-$($Rule.KeyId).pem"
            # Keep the source defaults checksummed even when they run after later keys.
            $prefix=if ($Defer) { '# ' } else { '' }
            foreach ($d in $Rule.Defaults) { "$prefix    IdentityFile $d" }
            if ($Fallbacks) {
                '# Deferred defaults'
                foreach ($earlier in $Fallbacks) {
                    # An identical catch-all already supplies these paths for every target.
                    if ((TestSshGlobalRule $Rule) -and ($Rule.Defaults -join ',') -ceq ($earlier.Defaults -join ',')) { continue }
                    "Match final originalhost $($earlier.HostName -join ',') user $($earlier.UserName -join ',')"
                    foreach ($d in $earlier.Defaults) { "    IdentityFile $d" }
                }
            }
        ) -join "`n"
        $digest = GetSshTextDigest $body
        @("# BEGIN thejjw SshIdentity v1 $($Rule.RuleId) $digest", $body.Replace("`n",$NL),
          "# END thejjw SshIdentity $($Rule.RuleId)") -join $NL
    }

    # Re-rendered blocks use one line ending. Mixed-EOL files must not be rewritten for that alone.
    function TestSshConfigChanged($Candidate, $Snapshot) {
        !$Candidate.Replace("`r`n","`n").Equals($Snapshot.Replace("`r`n","`n"),[StringComparison]::Ordinal)
    }

    # Parse only the two generated grammars. Offsets refer to the unmodified original text.
    function ReadSshIdentityConfig($Root, $Text) {
        $lines = [regex]::Matches($Text, '(?m)^[^\r\n]+(?=\r?$)')
        $seen = @{}
        $owned = @{}
        $pending = @()
        $splitGroup = $false
        $inline = @{}
        $rules = @()
        $foreign = @()
        $unsafe = $false
        $header = '^Match final originalhost ([A-Za-z0-9._:*?,-]+) user ([A-Za-z0-9._@*?,-]+)$'
        $keyLine = '^    IdentityFile ~/\.ssh/import-([0-9A-F]{64})\.pem$'
        $marker = '^# BEGIN thejjw SshIdentity v1 ([a-f0-9-]{36}) ([A-F0-9]{64})$'
        for ($i=0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i].Value
            $legacy = $false
            $defer = $false
            $fallbacks = @()
            $id = $null
            $name = $null
            $fp = $null
            $type = $null
            $offset = $lines[$i].Index
            $next = $i+1
            if ($line -cmatch $marker) {
                $id = $Matches[1]
                $sum = $Matches[2]
                $end = $next
                while ($end -lt $lines.Count -and $lines[$end].Value -cne "# END thejjw SshIdentity $id") { $end++ }
                if ($end -ge $lines.Count -or $end -lt $i+7 -or $seen[$id] -or
                    $id -cnotmatch '^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$') { $unsafe=$true; continue }
                $seen[$id]=$true
                $body=$lines[$next..($end-1)].Value -join "`n"
                if ((GetSshTextDigest $body) -cne $sum) { $unsafe=$true; continue }
                $name=$lines[$next].Value -creplace '^# Name: ',''
                $key=$lines[$i+2].Value -creplace '^# KeyId: ',''
                $fp=$lines[$i+3].Value -creplace '^# Fingerprint: ',''
                $type=$lines[$i+4].Value -creplace '^# Type: ',''
                if ($fp -cnotmatch '^SHA256:[a-zA-Z0-9+/]{43}$' -or $type -cnotmatch '^[a-zA-Z0-9@._-]+$' -or
                    $lines[$i+5].Value -cnotmatch $header) { $unsafe=$true; continue }
                $hosts=$Matches[1].Split(',')
                $users=$Matches[2].Split(',')
                if ($lines[$i+6].Value -cnotmatch $keyLine -or $Matches[1] -cne $key) { $unsafe=$true; continue }
                $defaults=@()
                # Tracked separately so specific guidance is shown only when this is the sole problem.
                if ($pending.Count -and !(TestSshRuleGap $Text $rules[-1] $offset)) { $splitGroup=$true }
                for ($j=$i+7; $j -lt $end; $j++) {
                    # The renderer below validates every repeated Match and default, in order.
                    if ($lines[$j].Value -ceq '# Deferred defaults') {
                        $fallbacks=$pending
                        $pending=@()
                        break
                    }
                    if ($lines[$j].Value -cnotmatch '^(# )?    IdentityFile (~/\.ssh/id_[a-z0-9_]+)$') { $unsafe=$true; break }
                    $defer=[bool]$Matches[1]
                    $defaults += $Matches[2]
                }
            } elseif ($line -cmatch $header -and $next -lt $lines.Count -and $lines[$next].Value -cmatch $keyLine) {
                $key=$Matches[1]
                $legacy=$true
                $name='legacy-'+$key.Substring(0,12)
                $null=$line -cmatch $header
                $hosts=$Matches[1].Split(',')
                $users=$Matches[2].Split(',')
                $end=$next
                $defaults=@()
                while ($end+1 -lt $lines.Count -and $lines[$end+1].Value -cmatch '^    IdentityFile (~/\.ssh/id_[a-z0-9_]+) # Import-SshPem$') {
                    $defaults += $Matches[1]
                    $end++
                }
                # Untagged legacy pairs are indistinguishable from manual rules.
                if (!$defaults.Count) { continue }
            } else {
                if ($line -match '^\s*#\s*(?:BEGIN|END) thejjw SshIdentity') { $unsafe=$true }
                if ($line -match '^\s*IdentityFile[\s=]+(.+)$') {
                    $foreign += [pscustomobject]@{ IdentityFile=$Matches[1]; Status='Unmanaged'; Managed=$false; Offset=$offset }
                }
                continue
            }
            $length=$lines[$end].Index+$lines[$end].Length-$offset
            $path=Join-Path $Root "import-$key.pem"
            $owned[$key]=$true
            $status=if ($legacy) {'Legacy'} elseif (![IO.File]::Exists($path)) {'MissingKey'} else {'Ready'}
            $r=[pscustomobject]@{
                PSTypeName='thejjw.SshIdentity'; Name=$name; RuleId=$id; Fingerprint=$fp; KeyType=$type
                KeyId=$key; HostName=$hosts; UserName=$users; IdentityFile=$path; Defaults=$defaults
                Managed=(!$legacy); Status=$status; Offset=$offset; Length=$length
            }
            # Comments do not terminate Match. A following bare directive depends on this rule.
            $tail=$Text.Substring($offset+$length)
            if ($tail -notmatch '\A(?:[ \t]*(?:#[^\r\n]*)?\r?\n)*[ \t]*(?:(?:Host|Match)[\s=]|(?:#[^\r\n]*)?\z)') { $unsafe=$true; $r.Status='Modified' }
            $raw=$Text.Substring($offset,$length).Replace("`r`n","`n")
            if (!$legacy -and ![string]::Equals($raw,(ConvertToSshIdentityBlock $r "`n" -Defer:$defer -Fallbacks $fallbacks),[StringComparison]::Ordinal)) { $unsafe=$true }
            if ($defer) { $pending+=$r }
            if ($defer -or $fallbacks.Count) { $inline[$offset]=$r }
            if ($legacy -and $pending.Count) { $unsafe=$true }
            if ($legacy -and $raw.Split("`n").Length -ne 2+$defaults.Count) { $unsafe=$true }
            $rules += $r
            $i=$end
        }
        if ($pending.Count) { $unsafe=$true }
        $reason = $null
        if ($unsafe -or $splitGroup) {
            $reason = if (!$unsafe) {
                'Manual directives separate managed SSH rules that share default identities. Move the entire manual section, including its Host or Match header, before or after the linked group. Before retrying, check identity order with Get-SshIdentity -Effective -HostName myserver (replace myserver with your SSH alias).'
            } else { 'Modified SSH block or dependent manual directives. Review config before editing.' }
            $unsafe = $true
            $rules += [pscustomobject]@{Status='Modified'; Managed=$false; Name='Review SSH configuration'; Reason=$reason}
        }
        $orphans=@()
        if ([IO.Directory]::Exists($Root)) {
            foreach ($file in [IO.Directory]::EnumerateFiles($Root,'import-*.pem')) {
                if ([IO.Path]::GetFileName($file) -cmatch '^import-([A-F0-9]{64})\.pem$' -and !$owned[$Matches[1]]) {
                    $orphans += [pscustomobject]@{Status='Orphaned'; IdentityFile=$file; KeyId=$Matches[1]; Managed=$false}
                }
            }
        }
        @{ Rules=$rules; Unsafe=$unsafe; Reason=$reason; Foreign=$foreign; Orphans=$orphans; Inline=$inline }
    }

    # Inventory reads metadata only unless verification or OpenSSH resolution is explicitly requested.
    function GetSshInventory($Root, $Options) {
        $ErrorActionPreference='Stop'
        $config=Join-Path $Root 'config'
        if ($Options.Effective) {
            $tools=ResolveSshClientTools 'ssh'
            $arguments=@('-T','-G')
            if ($Options.UserName) { $arguments+=@('-l',$Options.UserName) }
            $arguments+=@('--',$Options.HostName)
            $result=InvokeSshTool $tools.ssh $arguments
            $order=0
            foreach ($line in $result -split '\r?\n') {
                if ($line -match '^identityfile (.+)$') {
                    [pscustomobject]@{Order=(++$order); IdentityFile=$Matches[1]; Status='Effective'}
                }
            }
            return
        }
        $state=ReadSshIdentityConfig $Root (ReadSshText $config)
        if ($Options.Verify) { $defaults=@(GetSshDefaults (ResolveSshClientTools 'ssh')) }
        $rows=$state.Rules+$state.Orphans
        if ($Options.IncludeUnmanaged) { $rows+=$state.Foreign }
        foreach ($row in $rows) {
            if ($Options.Name -and $row.Name -notlike $Options.Name) { continue }
            if ($Options.RuleId -and $row.RuleId -notlike "$($Options.RuleId)*") { continue }
            if ($Options.HostName -and !@($row.HostName | Where-Object {$_ -and $Options.HostName -like $_}).Count) { continue }
            if ($Options.UserName -and !@($row.UserName | Where-Object {$_ -and $Options.UserName -clike $_}).Count) { continue }
            if ($Options.Verify -and $row.KeyId) {
                AssertSshPath $row.IdentityFile
                if (![IO.File]::Exists($row.IdentityFile)) { $row.Status='MissingKey' }
                elseif ((Get-FileHash -LiteralPath $row.IdentityFile).Hash -ne $row.KeyId) { $row.Status='IntegrityMismatch' }
                elseif ($row.Defaults.Count -and ($row.Defaults -join ',') -cne ($defaults -join ',')) { $row.Status='DefaultsStale' }
            }
            $row
        }
    }

    # Only generated files in the SSH directory may be reused or removed.
    function AssertSshCopy($Root, $KeyId, $Tools, [switch]$Deleting) {
        if ($KeyId -cnotmatch '\A[A-F0-9]{64}\z') { throw 'Invalid SSH key ID.' }
        $path = Join-Path $Root "import-$KeyId.pem"
        AssertSshPath $path
        if (!(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-FileHash -LiteralPath $path).Hash -cne $KeyId) {
            throw "Missing or changed key: $path"
        }
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = Get-Acl -LiteralPath $path
        $grants = @($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
        if (!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
            $grants.Count -ne 1 -or $grants[0].IdentityReference -ne $sid -or $grants[0].AccessControlType -ne 'Allow') {
            throw "Expected a private owner-only key: $path"
        }
        if ($Deleting) {
            $links = InvokeSshTool $Tools.fsutil @('hardlink','list',$path)
            if (!$links -or $links -match '[\r\n]') { throw "Cannot verify single link: $path" }
        }
    }

    # Create with a private ACL before writing any secret bytes. Never overwrite an existing file.
    function InstallSshIdentityFile($Source, $Root, $KeyId, $Tools) {
        $path = Join-Path $Root "import-$KeyId.pem"
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = [Security.AccessControl.FileSecurity]::new()
        $acl.SetAccessRuleProtection($true,$false)
        $acl.SetOwner($sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'))
        $stream = [IO.FileStream]::new($path,'CreateNew','Write','None',4096,'None',$acl)
        try {
            try {
                $inputFile = $Source.OpenRead()
                try { $inputFile.CopyTo($stream) } finally { $inputFile.Dispose() }
            } finally { $stream.Dispose() }
            AssertSshCopy $Root $KeyId $Tools
        } catch {
            [IO.File]::Delete($path)
            throw
        }
    }

    # Derive the fingerprint from the actual private key, never an adjacent .pub file.
    function GetSshKeyDetails($Path, $Tools, $Interactive) {
        $keygen = $Tools['ssh-keygen']
        if ($Interactive) {
            if ([Console]::IsInputRedirected -or ![Environment]::UserInteractive) { throw 'Use an interactive terminal for passphrase entry.' }
            $public = InvokeSshTool $keygen @('-y','-f',$Path) -Interactive
        } else {
            try { $public = InvokeSshTool $keygen @('-y','-P','','-f',$Path) }
            catch { throw "Cannot load key. For encrypted keys use -Interactive in a terminal. $_" }
        }
        $parts = $public -split ' ',3
        $detail = InvokeSshTool $keygen @('-E','sha256','-lf','-') "$($parts[0]) $($parts[1])"
        if ($detail -cnotmatch '^\d+ (SHA256:[a-zA-Z0-9+/]{43}) ') { throw 'Unexpected SSH fingerprint.' }
        @{Fingerprint=$Matches[1]; KeyType=$parts[0]}
    }

    # Replace only the original snapshot. Callers distinguish pre-commit cleanup from post-commit errors.
    function WriteSshIdentityConfig($Context, $Candidate) {
        $file = $Context.Config
        $tmp = Join-Path $Context.Root ([guid]::NewGuid().ToString('N'))
        if ((ReadSshIdentityConfig $Context.Root $Candidate).Unsafe) { throw 'Invalid managed SSH block or dependent manual directives.' }
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $bytes = [Text.UTF8Encoding]::new($false,$true).GetBytes($Candidate)
        # Keep the candidate owner-only while writing and evaluating it.
        $newAcl = [Security.AccessControl.FileSecurity]::new()
        $newAcl.SetAccessRuleProtection($true,$false)
        $newAcl.SetOwner($sid)
        $newAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'))
        $stream = [IO.FileStream]::new($tmp,'CreateNew','Write','None',4096,'None',$newAcl)
        try {
            try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
            $null = InvokeSshTool $Context.Tools.ssh @('-T','-G','-F',$tmp,'check.invalid')
            AssertSshPath $file
            if ($Context.Exists -ne [IO.File]::Exists($file) -or
                ![string]::Equals($Context.Snapshot,(ReadSshText $file),[StringComparison]::Ordinal)) {
                throw 'SSH configuration changed during the operation. Retry after reviewing it.'
            }
            $fileOwner = $null
            if ($Context.Exists) {
                $acl = Get-Acl -LiteralPath $file
                if ((GetSshNormalizedSddl $acl.Sddl) -cne (GetSshNormalizedSddl $Context.Acl)) { throw 'SSH configuration permissions changed.' }
                $fileOwner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
                # Mark only Access as modified. Reusing an unmodified FileSecurity object is a no-op.
                $access = [Security.AccessControl.AccessControlSections]::Access
                $dacl = [Security.AccessControl.FileSecurity]::new()
                $dacl.SetSecurityDescriptorBinaryForm($acl.GetSecurityDescriptorBinaryForm(),$access)
                # ReplaceFile can grant the previous owner an extra ACE when owners differ.
                # Elevated callers can retain Administrators ownership after private staging.
                $caller = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
                if ($fileOwner.IsWellKnown([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid) -and
                    $caller.IsInRole($fileOwner)) { $dacl.SetOwner($fileOwner) }
                [IO.File]::SetAccessControl($tmp,$dacl)
                $staged = [IO.File]::GetAccessControl($tmp,$access)
                if ((GetSshNormalizedSddl $staged.GetSecurityDescriptorSddlForm($access)) -cne
                    (GetSshNormalizedSddl $acl.GetSecurityDescriptorSddlForm($access))) {
                    throw "Could not preserve permissions on '$file'. Windows may have recalculated inherited permissions after a move. The original config is unchanged. Review the file and parent folder ACLs. If the current grants are intended, convert inherited permissions to explicit entries on the file before retrying."
                }
                $Context.Backup = "$file.$([guid]::NewGuid().ToString('N')).bak"
                try { [IO.File]::Replace($tmp,$file,$Context.Backup) }
                catch {
                    # Win32 error 1177 can leave only the backup at its new name.
                    $failure=$_
                    if (![IO.File]::Exists($file) -and [IO.File]::Exists($Context.Backup)) {
                        try { [IO.File]::Move($Context.Backup,$file) }
                        catch { throw "Config replacement and recovery failed. Recover from $($Context.Backup). $_" }
                    }
                    throw $failure
                }
            } else { [IO.File]::Move($tmp,$file) }
            $Context.Committed = $true
            $afterAcl = Get-Acl -LiteralPath $file
            $aclMismatch = $false
            if ($Context.Exists) {
                $afterNorm = GetSshNormalizedSddl $afterAcl.Sddl
                $beforeNorm = GetSshNormalizedSddl $Context.Acl
                $afterDacl = if ($afterNorm.IndexOf('D:') -ge 0) { $afterNorm.Substring($afterNorm.IndexOf('D:')) } else { '' }
                $beforeDacl = if ($beforeNorm.IndexOf('D:') -ge 0) { $beforeNorm.Substring($beforeNorm.IndexOf('D:')) } else { '' }
                $afterOwner = $afterAcl.GetOwner([Security.Principal.SecurityIdentifier])
                # Allow a non-elevated replace to reclaim ownership from a foreign owner to the current user while keeping the DACL identical.
                $ownerOk = ($afterOwner -eq $fileOwner) -or ($fileOwner -ne $sid -and $afterOwner -eq $sid)
                $aclMismatch = !$ownerOk -or ($afterDacl -cne $beforeDacl)
            } else {
                $grants = @($afterAcl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
                $aclMismatch = !$afterAcl.AreAccessRulesProtected -or
                    $afterAcl.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid -or
                    $grants.Count -ne 1 -or $grants[0].IdentityReference -ne $sid -or $grants[0].AccessControlType -ne 'Allow'
            }
            if (![string]::Equals((ReadSshText $file),$Candidate,[StringComparison]::Ordinal) -or $aclMismatch) {
                throw "SSH configuration committed but verification failed. Backup: $($Context.Backup)"
            }
        } finally { if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) } }
    }

    # Exact set containment and universal coverage only, never infer relationships between globs.
    function TestSshIdentityCoverage($Outer, $Inner) {
        foreach ($field in 'HostName','UserName') {
            if ($Outer.$field -contains '*') { continue }
            foreach ($pattern in $Inner.$field) {
                if ($Outer.$field -cnotcontains $pattern) { return $false }
            }
        }
        $true
    }

    # Apply replacements back to front so offsets and all unrelated bytes remain intact.
    function UpdateSshBlocks($Context, $Replacements) {
        $candidate = $Context.Text
        foreach ($r in $Context.State.Rules | Sort-Object Offset -Descending) {
            if ($Replacements.ContainsKey($r.Offset)) {
                $length=$r.Length
                if (!$Replacements[$r.Offset]) {
                    # Consume only the deleted block's own line terminator.
                    $length+=[regex]::Match($Context.Text.Substring($r.Offset+$length),'^\r?\n').Length
                }
                $candidate = $candidate.Remove($r.Offset,$length).Insert($r.Offset,$Replacements[$r.Offset])
            }
        }
        $candidate
    }

    # Keep adjacent managed keys ahead of their defaults. Never cross a manual directive
    # or rewrite a legacy rule. Scoped fallbacks repeat the original Match exactly.
    function FormatSshIdentityOrder($Context, $Text) {
        $state=ReadSshIdentityConfig $Context.Root $Text
        if ($state.Unsafe) { throw 'Invalid managed SSH configuration.' }
        $rules=$state.Rules
        $replace=@{}
        for ($i=0; $i -lt $rules.Count; $i++) {
            if (!$rules[$i].Managed) { continue }
            $start=$i
            while ($i+1 -lt $rules.Count -and $rules[$i+1].Managed -and
                (TestSshRuleGap $Text $rules[$i] $rules[$i+1].Offset)) { $i++ }
            if ($start -eq $i) { continue }
            $group=$rules[$start..$i]
            # Stable partition preserves relative priority within each class.
            $ordered=@($group | Where-Object { !(TestSshGlobalRule $_) }) +
                     @($group | Where-Object { TestSshGlobalRule $_ })
            $deferred=@()
            for ($j=0; $j -lt $group.Count; $j++) {
                $r=$ordered[$j]
                $slot=$group[$j].Offset
                if ($j -eq $group.Count-1) {
                    $replace[$slot]=ConvertToSshIdentityBlock $r $Context.NL -Fallbacks $deferred
                } else {
                    $replace[$slot]=ConvertToSshIdentityBlock $r $Context.NL -Defer
                    if ($r.Defaults.Count) { $deferred+=$r }
                }
            }
        }
        UpdateSshBlocks @{Text=$Text; State=$state} $replace
    }

    # Collect the snapshot and reject ambiguous ownership before ShouldProcess or any write.
    function NewSshChange($Root, $Action, $Options) {
        $ErrorActionPreference='Stop'
        $needs=@('ssh')
        if ($Action -eq 'Import') { $needs+='ssh-keygen' }
        if ($Options.DeleteKey) { $needs+='fsutil' }
        $tools=ResolveSshClientTools $needs
        $config=Join-Path $Root 'config'
        AssertSshPath $Root
        AssertSshPath $config
        $text=ReadSshText $config
        $state=ReadSshIdentityConfig $Root $text
        if ($state.Unsafe) { throw $state.Reason }
        $ctx=@{
            Root=$Root; Config=$config; Text=$text; State=$state; Tools=$tools; Options=$Options
            Exists=[IO.File]::Exists($config); Action=$Action; Committed=$false; Backup=$null
            NL=if ($text.Contains("`n") -and !$text.Contains("`r`n")) { "`n" } else { "`r`n" }
        }
        # Edit self-contained rules. Rebuild fallbacks from the final scopes before committing.
        $ctx.Snapshot=$text
        if ($state.Inline.Count) {
            $inline=@{}
            foreach ($r in $state.Inline.Values) { $inline[$r.Offset]=ConvertToSshIdentityBlock $r $ctx.NL }
            $text=UpdateSshBlocks $ctx $inline
            $ctx.Text=$text
            $state=ReadSshIdentityConfig $Root $text
            $ctx.State=$state
        }
        if ($ctx.Exists) { $ctx.Acl=(Get-Acl -LiteralPath $config).Sddl }
        $system=ReadSshText (Join-Path $env:ProgramData 'ssh\ssh_config')
        $ctx.System=$system
        $manual=$text
        foreach ($r in $state.Rules | Sort-Object Offset -Descending) {
            $manual=$manual.Remove($r.Offset,$r.Length)
        }
        $ctx.Custom=($manual+"`n"+$system) -match '(?im)^\s*(?:IdentityFile|Include)[\s=]'
        if ($manual -match '(?im)^\s*Include[\s=]' -and !$Options.AllowCustomConfig) {
            throw 'Include directive found in ~/.ssh/config outside managed blocks. Included files are evaluated by OpenSSH during validation and may run Match exec commands. Review the included files, then retry with -AllowCustomConfig to accept that risk.'
        }
        if ($manual -match '(?im)^\s*Match[\s=].*\bexec\b') {
            throw 'Automatic validation could execute Match exec. Review this configuration manually.'
        }
        foreach ($field in 'HostName','UserName') {
            if ($Options.ContainsKey($field)) { $ctx[$field]=@(GetSshPatterns $Options[$field] -UserPattern:($field -eq 'UserName')) }
            elseif ($Action -eq 'Import') { $ctx[$field]=@('*') }
        }
        if ($Action -eq 'Import') {
            $src=Get-Item -LiteralPath $Options.Path
            if ($src -isnot [IO.FileInfo] -or !$src.Length) {
                throw 'Expected a PEM or OpenSSH private key.'
            }
            # Reject BOM/UTF-16/NUL encodings upfront instead of letting ssh-keygen fail with a misleading passphrase error.
            $srcText=ReadSshText $src.FullName
            if (($srcText -split '\r?\n',2)[0] -cnotmatch '^-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----$') {
                throw 'Expected a PEM or OpenSSH private key.'
            }
            $ctx.Source=$src
            $ctx.KeyId=(Get-FileHash -LiteralPath $src.FullName).Hash
            $ctx.Name=if ($Options.Name) { $Options.Name } else { $src.BaseName }
            if ($ctx.Custom -and !$Options.AllowCustomConfig) {
                throw 'Manual (unmanaged) IdentityFile or Include found in ~/.ssh/config or the system ssh_config, outside managed blocks. OpenSSH merges these directives, so this import cannot assume implicit default identities (~/.ssh/id_*): with a custom config no implicit defaults are added to the new rule, and included files may run commands during validation. Review the manual directives with Get-SshIdentity -IncludeUnmanaged, then retry with -AllowCustomConfig to accept that (no implicit defaults added; included config is still evaluated during validation).'
            }
            if ($ctx.Custom) { Write-Warning 'Custom config accepted (-AllowCustomConfig): no implicit defaults (~/.ssh/id_*) added to the new rule. Included config may run commands during SSH evaluation.' }
            $legacy=@($state.Rules | Where-Object { $_.Status -eq 'Legacy' -and $_.KeyId -eq $ctx.KeyId })
            $ctx.Description="Import $($ctx.Name) for hosts $($ctx.HostName -join ',') and users $($ctx.UserName -join ',')"
            if ($legacy.Count) { $ctx.Description+="; migrate $($legacy.Count) legacy rules and consolidate safe duplicates" }
        } else {
            if ($Options.RuleId) {
                $seenIds=@{}
                $selected=@(foreach ($prefix in $Options.RuleId) {
                    $found=@($state.Rules | Where-Object {
                        $_.Managed -and $_.RuleId.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)
                    })
                    if ($found.Count -ne 1) { throw "Expected exactly one managed rule for '$prefix'." }
                    if (!$seenIds[$found[0].RuleId]) {
                        $seenIds[$found[0].RuleId]=$true
                        $found[0]
                    }
                })
            } else {
                $selected=@($state.Rules | Where-Object { $_.Managed -and $_.Name -eq $Options.Name })
            }
            if (!$selected.Count) { throw 'No matching managed SSH rule.' }
            if ($selected.Count -gt 1 -and $Action -eq 'Set' -and !$Options.NewName) {
                throw 'Ambiguous selection. Supply a unique RuleId.'
            }
            $ctx.Selected=$selected
            $ctx.KeyId=$selected[0].KeyId
            $ctx.Name=$selected[0].Name
            foreach ($r in $selected) { if ($r.KeyId -cne $ctx.KeyId) { throw 'Ambiguous identity name.' } }
            if ($Options.NewName) {
                $ctx.Name=$Options.NewName
                $ctx.Selected=@($state.Rules | Where-Object { $_.Managed -and $_.KeyId -ceq $ctx.KeyId })
            }
            $ctx.Description="$Action $($ctx.Selected.Count) rule(s) for $($selected[0].Name)"
            if ($Options.NewName) { $ctx.Description+="; rename to $($ctx.Name)" }
            if ($ctx.HostName) { $ctx.Description+="; hosts $($ctx.HostName -join ',')" }
            if ($ctx.UserName) { $ctx.Description+="; users $($ctx.UserName -join ',')" }
            if ($Options.DeleteKey) { $ctx.Description+="; delete import-$($ctx.KeyId).pem" }
        }
        if ($ctx.Name -notmatch '\A[\p{L}\p{M}\p{N}_. ()-]+\z' -or $ctx.Name.Trim() -cne $ctx.Name) {
            throw 'Specify an identity name containing letters, numbers, spaces, dots, parentheses, underscores or hyphens.'
        }
        $ctx
    }

    # A global rule matches every original host and remote user.
    function TestSshGlobalRule($Rule) {
        $Rule.HostName -contains '*' -and $Rule.UserName -contains '*'
    }

    # Ignore whitespace and full-line comments for adjacency without dropping their text.
    function TestSshRuleGap($Text, $Rule, $Right) {
        $end=$Rule.Offset+$Rule.Length
        $Text.Substring($end,$Right-$end) -notmatch '(?m)^[ \t]*[^# \t\r\n]'
    }

    # Consolidate at the same gap where a new rule would be inserted.
    function MergeSshImport($Context, $Details, $Defaults) {
        $rules=$Context.State.Rules
        $nl=$Context.NL
        $key=$Context.KeyId
        $recovered=$Context.RecoveredKeyId
        $same=@($rules | Where-Object { $_.KeyId -ceq $key -or ($recovered -and $_.Managed -and $_.KeyId -ceq $recovered) })
        $replace=@{}
        $covered=$false
        foreach ($r in $same) {
            if ($r.Status -eq 'Legacy') {
                $r.RuleId=[guid]::NewGuid().ToString()
                $r.Name=$Context.Name
                $r.Fingerprint=$Details.Fingerprint
                $r.KeyType=$Details.KeyType
                $replace[$r.Offset]=ConvertToSshIdentityBlock $r $nl
            } elseif ($recovered -and $r.KeyId -ceq $recovered) {
                $r.KeyId=$key
                $replace[$r.Offset]=ConvertToSshIdentityBlock $r $nl
            }
            if (TestSshIdentityCoverage $r $Context) { $covered=$true }
        }
        $new=[pscustomobject]@{
            Name=$Context.Name; RuleId=[guid]::NewGuid().ToString(); Fingerprint=$Details.Fingerprint
            KeyType=$Details.KeyType; KeyId=$key; HostName=$Context.HostName; UserName=$Context.UserName
            Defaults=$Defaults
        }
        # Find the insertion gap first. Neither ordering nor coverage crosses manual directives.
        $index=$rules.Count
        $right=$Context.Text.Length
        if (!(TestSshGlobalRule $Context)) {
            while ($index -gt 0) {
                $r=$rules[$index-1]
                if (!(TestSshGlobalRule $r) -or !(TestSshRuleGap $Context.Text $r $right)) { break }
                $index--
                $right=$r.Offset
            }
        }
        $tail=@()
        for ($i=$index-1; $i -ge 0; $i--) {
            $r=$rules[$i]
            if ($r.KeyId -cne $key -or ($r.Defaults -join ',') -cne ($Defaults -join ',') -or
                !(TestSshRuleGap $Context.Text $r $right) -or !(TestSshIdentityCoverage $Context $r)) { break }
            $tail+=$r
            $right=$r.Offset
        }
        if ($tail.Count -and (!$covered -or ($tail.Count -gt 1 -and @($tail | Where-Object {TestSshIdentityCoverage $_ $Context}).Count))) {
            foreach ($r in $tail) { $replace[$r.Offset]='' }
            $new.RuleId=$tail[-1].RuleId
            $replace[$tail[-1].Offset]=ConvertToSshIdentityBlock $new $nl
            $Context.Action='Consolidated'
        } elseif (!$covered) {
            $Context.Action='Created'
            if ($index -lt $rules.Count) {
                $anchor=$rules[$index]
                $anchorText=if ($replace.ContainsKey($anchor.Offset)) { $replace[$anchor.Offset] } else { $Context.Text.Substring($anchor.Offset,$anchor.Length) }
                $replace[$anchor.Offset]=(ConvertToSshIdentityBlock $new $nl)+$nl+$anchorText
                return UpdateSshBlocks $Context $replace
            }
            $prefix=UpdateSshBlocks $Context $replace
            if ($prefix.Length -and !$prefix.EndsWith("`n")) { $prefix+=$nl }
            return $prefix+(ConvertToSshIdentityBlock $new $nl)+$nl
        } else { $Context.Action=if ($recovered) {'Recovered'} elseif ($replace.Count) {'Migrated'} else {'Reused'} }
        UpdateSshBlocks $Context $replace
    }

    # Resolve cryptographic duplicates only after the private key has passed validation.
    function ImportSshCopy($Context) {
        $ErrorActionPreference='Stop'
        $root=$Context.Root
        $tools=$Context.Tools
        $hash=$Context.KeyId
        $path=Join-Path $root "import-$hash.pem"
        $created=$false
        [void][IO.Directory]::CreateDirectory($root)
        try {
            # File.Exists is false for a dangling link that CreateNew could follow.
            AssertSshPath $path
            if ([IO.File]::Exists($path)) { AssertSshCopy $root $hash $tools }
            else {
                InstallSshIdentityFile $Context.Source $root $hash $tools
                $created=$true
            }
            $details=GetSshKeyDetails $path $tools $Context.Options.Interactive
            $Context.RecoveredKeyId=$null
            foreach ($r in $Context.State.Rules) {
                if ($r.Managed -and $r.Fingerprint -ceq $details.Fingerprint) {
                    if ($Context.Options.Name -and $r.Name -ne $Context.Name) { throw 'Use Set-SshIdentity -NewName to rename this identity.' }
                    $Context.Name=$r.Name
                    $recordedPath=Join-Path $root "import-$($r.KeyId).pem"
                    if ([IO.File]::Exists($recordedPath)) {
                        $Context.KeyId=$r.KeyId
                    } elseif ($r.KeyId -cne $hash) {
                        # MissingKey recovery: keep the newly installed backup and rewrite recorded rules to its hash.
                        $Context.RecoveredKeyId=$r.KeyId
                    }
                }
            }
            foreach ($r in $Context.State.Rules) {
                if ($r.Name -eq $Context.Name -and $r.KeyId -cne $Context.KeyId -and $r.KeyId -cne $Context.RecoveredKeyId) { throw 'Identity name already used by another key.' }
                if ($r.Managed -and $r.KeyId -ceq $Context.KeyId -and $r.Fingerprint -cne $details.Fingerprint) {
                    throw 'Recorded fingerprint differs from the key.'
                }
            }
            AssertSshCopy $root $Context.KeyId $tools
            $defaults=@()
            if (!$Context.Custom) { $defaults=@(GetSshDefaults $tools) }
            $candidate=MergeSshImport $Context $details $defaults
            $candidate=FormatSshIdentityOrder $Context $candidate
            if (TestSshConfigChanged $candidate $Context.Snapshot) {
                WriteSshIdentityConfig $Context $candidate
            }
            # A byte-identical backup can restore the file while reusing all existing rules.
            $action = if ($created -and $hash -ceq $Context.KeyId -and $Context.Action -eq 'Reused') {
                'Recovered'
            } elseif ($Context.Action -eq 'Reused' -and $Context.Committed) {
                'Normalized'
            } else { $Context.Action }
            [pscustomobject]@{Action=$action; Name=$Context.Name; Fingerprint=$details.Fingerprint
                KeyId=$Context.KeyId; IdentityFile=(Join-Path $root "import-$($Context.KeyId).pem")
                Config=$Context.Config; Backup=$Context.Backup}
        } finally {
            if ($created -and ($hash -cne $Context.KeyId -or (!$Context.Committed -and $Context.Action -ne 'Reused'))) {
                # Cleanup must not mask the original error or report a committed change as failed.
                try {
                    AssertSshCopy $root $hash $tools
                    [IO.File]::Delete($path)
                } catch { Write-Warning "Unused key copy was kept for review: $path. $_" }
            }
        }
    }

    # Refuse deletion if even a literal unmanaged reference or an include might rely on this file.
    function AssertSshDeletion($Context, $Candidate) {
        $key=$Context.KeyId
        $system=ReadSshText (Join-Path $env:ProgramData 'ssh\ssh_config')
        if ($Context.Custom -or $system -cne $Context.System -or ($Candidate+"`n"+$system) -match [regex]::Escape("import-$key.pem")) {
            throw 'The installed key may still be referenced. Remove only the rule or review the other configuration.'
        }
        AssertSshCopy $Context.Root $key $Context.Tools -Deleting
    }

    # Commit configuration first; a failed final unlink leaves a recoverable orphan.
    function EditSshRules($Context) {
        $ErrorActionPreference='Stop'
        $replace=@{}
        $options=$Context.Options
        if ($options.NewName) {
            foreach ($other in $Context.State.Rules) {
                if ($other.KeyId -cne $Context.KeyId -and $other.Name -eq $Context.Name) { throw 'Identity name already in use.' }
            }
        }
        if ($Context.Action -eq 'Set' -and !$options.NewName) {
            if (!$Context.HostName -and !$Context.UserName) { throw 'Specify HostName, UserName or NewName.' }
            if ($Context.Custom -and !$options.AllowCustomConfig) { throw 'Manual (unmanaged) IdentityFile or Include found in ~/.ssh/config or the system ssh_config, outside managed blocks. Changing this rule without acknowledging it could change which identities OpenSSH merges, and included files may run commands during validation. Review with Get-SshIdentity -IncludeUnmanaged, then retry with -AllowCustomConfig to accept that risk.' }
            AssertSshCopy $Context.Root $Context.KeyId $Context.Tools
        }
        foreach ($rule in $Context.Selected) {
            if ($Context.Action -eq 'Remove') { $replace[$rule.Offset]=''; continue }
            $rule.Name=$Context.Name
            if ($Context.HostName) { $rule.HostName=$Context.HostName }
            if ($Context.UserName) { $rule.UserName=$Context.UserName }
            $replace[$rule.Offset]=ConvertToSshIdentityBlock $rule $Context.NL
        }
        $candidate=FormatSshIdentityOrder $Context (UpdateSshBlocks $Context $replace)
        if ($options.DeleteKey) { AssertSshDeletion $Context $candidate }
        if (TestSshConfigChanged $candidate $Context.Snapshot) {
            WriteSshIdentityConfig $Context $candidate
        }
        if ($options.DeleteKey) {
            try {
                if (![string]::Equals($candidate,(ReadSshText $Context.Config),[StringComparison]::Ordinal)) { throw 'Config changed.' }
                AssertSshDeletion $Context $candidate
                [IO.File]::Delete($Context.Selected[0].IdentityFile)
            } catch { throw "Rules removed but key deletion failed. Backup: $($Context.Backup). $_" }
        }
        [pscustomobject]@{Action=$Context.Action; Name=$Context.Name; KeyId=$Context.KeyId
            RuleId=$Context.Selected.RuleId; Config=$Context.Config; Backup=$Context.Backup; KeyDeleted=[bool]$options.DeleteKey}
    }

    # Removes a temporary SSH identity directory created by NewTemporarySshIdentity.
    function RemoveTemporarySshIdentity {
        param([Parameter(Mandatory = $true)]$Identity)

        $directory = [string]$Identity.Directory
        if ([string]::IsNullOrWhiteSpace($directory) -or -not (Test-Path -LiteralPath $directory)) { return }

        $resolved = Get-Item -LiteralPath $directory -Force -ErrorAction Stop
        $tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath()).TrimEnd('\')
        if ($resolved.Parent.FullName.TrimEnd('\') -ne $tempRoot -or $resolved.Name -notlike 'claude-ssh-*') {
            throw "Refusing to remove unexpected SSH identity directory: $directory"
        }
        Remove-Item -LiteralPath $resolved.FullName -Recurse -Force -ErrorAction Stop
    }

    # Creates a temporary SSH identity protected for the current user.
    function NewTemporarySshIdentity {
        param([Parameter(Mandatory = $true)][string]$KeyFile)

        $source = Get-Item -LiteralPath (Resolve-Path -LiteralPath $KeyFile -ErrorAction Stop).Path -Force
        if ($source.PSIsContainer) { throw "SSH key path must be a file: $KeyFile" }

        $tempDirectory = Join-Path ([System.IO.Path]::GetTempPath()) ('claude-ssh-' + [guid]::NewGuid().ToString('N'))
        $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $sid = $identity.User
        [System.IO.Directory]::CreateDirectory($tempDirectory) | Out-Null

        try {
            # Secure the empty directory before any private-key material is written.
            $directorySecurity = New-Object System.Security.AccessControl.DirectorySecurity
            $directorySecurity.SetOwner($sid)
            $directorySecurity.SetAccessRuleProtection($true, $false)
            $directoryRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $sid,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $directorySecurity.AddAccessRule($directoryRule)
            [System.IO.Directory]::SetAccessControl($tempDirectory, $directorySecurity)

            $target = Join-Path $tempDirectory 'identity'
            $header = Get-Content -LiteralPath $source.FullName -TotalCount 1 -ErrorAction Stop
            $format = if ($header -match '^PuTTY-User-Key-File-[23]:') { 'PPK' } else { 'OpenSSH' }
            Copy-Item -LiteralPath $source.FullName -Destination $target -Force -ErrorAction Stop

            $fileSecurity = New-Object System.Security.AccessControl.FileSecurity
            $fileSecurity.SetOwner($sid)
            $fileSecurity.SetAccessRuleProtection($true, $false)
            $fileRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $sid,
                [System.Security.AccessControl.FileSystemRights]::FullControl,
                [System.Security.AccessControl.AccessControlType]::Allow
            )
            $fileSecurity.AddAccessRule($fileRule)
            [System.IO.File]::SetAccessControl($target, $fileSecurity)

            $acl = Get-Acl -LiteralPath $target
            $ownerAccount = New-Object System.Security.Principal.NTAccount -ArgumentList $acl.Owner
            $ownerSid = $ownerAccount.Translate(
                [System.Security.Principal.SecurityIdentifier]
            )
            $unexpectedAllow = @($acl.Access | Where-Object {
                $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
                $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) -ne $sid
            })
            if (-not $acl.AreAccessRulesProtected -or $ownerSid -ne $sid -or $unexpectedAllow.Count -gt 0) {
                throw 'Failed to restrict the temporary SSH key to the current user.'
            }

            [pscustomobject]@{ Path = $target; Directory = $tempDirectory; Format = $format }
        } catch {
            RemoveTemporarySshIdentity ([pscustomobject]@{ Directory = $tempDirectory })
            throw
        }
    }

    # Strips JSONC extras (comments and trailing commas) so a hand-edited
    # opencode.jsonc can still be parsed by ConvertFrom-Json, which is strict on
    # Windows PowerShell 5.1 (System.Web.Script.Serialization rejects both).
    # Returns the normalized text plus flags describing what was removed, so the
    # caller can keep a backup when user comments would otherwise be lost.
    function GetJsoncText {
        param([string]$Text)

        if ([string]::IsNullOrEmpty($Text)) {
            return [pscustomobject]@{ Text = $Text; CommentsRemoved = $false; TrailingCommasRemoved = $false }
        }

        $commentsRemoved = $false
        $commasRemoved = $false

        # Pass 1: drop // line comments and /* block comments. Newlines inside a
        # removed block comment are kept so a later parse error still reports a
        # sane line number. Quoted strings are copied verbatim, escapes included.
        $stripped = [System.Text.StringBuilder]::new()
        $i = 0
        $length = $Text.Length
        $inString = $false
        while ($i -lt $length) {
            $ch = $Text[$i]
            if ($inString) {
                [void]$stripped.Append($ch)
                if ($ch -eq '\') {
                    if ($i + 1 -lt $length) { [void]$stripped.Append($Text[$i + 1]); $i++ }
                }
                elseif ($ch -eq '"') { $inString = $false }
                $i++
                continue
            }
            if ($ch -eq '"') { $inString = $true; [void]$stripped.Append($ch); $i++; continue }
            if ($ch -eq '/' -and $i + 1 -lt $length -and $Text[$i + 1] -eq '/') {
                $commentsRemoved = $true
                $i += 2
                while ($i -lt $length -and $Text[$i] -ne "`r" -and $Text[$i] -ne "`n") { $i++ }
                continue
            }
            if ($ch -eq '/' -and $i + 1 -lt $length -and $Text[$i + 1] -eq '*') {
                $commentsRemoved = $true
                $i += 2
                while ($i -lt $length -and -not ($Text[$i] -eq '*' -and $i + 1 -lt $length -and $Text[$i + 1] -eq '/')) {
                    if ($Text[$i] -eq "`r" -or $Text[$i] -eq "`n") { [void]$stripped.Append($Text[$i]) }
                    $i++
                }
                if ($i -lt $length) { $i += 2 }
                continue
            }
            [void]$stripped.Append($ch)
            $i++
        }

        # Pass 2: drop a comma whose next significant character is } or ], so
        # trailing commas (legal in JSONC, rejected by ConvertFrom-Json) survive.
        $commentFree = $stripped.ToString()
        $normalized = [System.Text.StringBuilder]::new()
        $i = 0
        $length = $commentFree.Length
        $inString = $false
        while ($i -lt $length) {
            $ch = $commentFree[$i]
            if ($inString) {
                [void]$normalized.Append($ch)
                if ($ch -eq '\') {
                    if ($i + 1 -lt $length) { [void]$normalized.Append($commentFree[$i + 1]); $i++ }
                }
                elseif ($ch -eq '"') { $inString = $false }
                $i++
                continue
            }
            if ($ch -eq '"') { $inString = $true; [void]$normalized.Append($ch); $i++; continue }
            if ($ch -eq ',') {
                $j = $i + 1
                while ($j -lt $length -and [char]::IsWhiteSpace($commentFree[$j])) { $j++ }
                if ($j -lt $length -and ($commentFree[$j] -eq '}' -or $commentFree[$j] -eq ']')) {
                    $commasRemoved = $true
                    $i++
                    continue
                }
            }
            [void]$normalized.Append($ch)
            $i++
        }

        return [pscustomobject]@{
            Text                  = $normalized.ToString()
            CommentsRemoved       = $commentsRemoved
            TrailingCommasRemoved = $commasRemoved
        }
    }

    # --- AppLocker policy helpers -------------------------------------------
    # Pure XML manipulation of an AppLocker policy document. These helpers never
    # touch the live policy; the public helpers own reading and writing it.

    # Returns the rule collection element of the given type (for example 'Exe'),
    # or $null when the document does not define one.
    function GetAppLockerRuleCollection {
        param(
            [Parameter(Mandatory = $true)][xml]$Document,
            [Parameter(Mandatory = $true)][string]$Type
        )

        $collections = @($Document.DocumentElement.ChildNodes |
            Where-Object {
                $_.NodeType -eq [System.Xml.XmlNodeType]::Element -and
                $_.GetAttribute('Type') -eq $Type
            })
        if ($collections.Count -eq 0) { return $null }

        # XmlElement is enumerable, so the comma stops PowerShell unrolling it.
        return ,$collections[0]
    }

    # Returns the rule elements (FilePathRule, FilePublisherRule, FileHashRule)
    # defined in an AppLocker rule collection.
    function GetAppLockerRules {
        param(
            [Parameter(Mandatory = $true)]$Collection
        )

        $rules = @($Collection.ChildNodes |
            Where-Object { $_.NodeType -eq [System.Xml.XmlNodeType]::Element })
        return ,$rules
    }

    # Returns the path condition of an AppLocker FilePathRule, or $null when the
    # rule does not use a path condition.
    function GetAppLockerRulePath {
        param(
            [Parameter(Mandatory = $true)]$Rule
        )

        $condition = @($Rule.Conditions.FilePathCondition)[0]
        if (-not $condition) { return $null }
        return [string]$condition.GetAttribute('Path')
    }

    # Builds a FilePathRule element inside the given AppLocker policy document.
    function NewAppLockerFilePathRule {
        param(
            [Parameter(Mandatory = $true)][xml]$Document,
            [Parameter(Mandatory = $true)][string]$Name,
            [Parameter(Mandatory = $true)][string]$Description,
            [Parameter(Mandatory = $true)][string]$Action,
            [Parameter(Mandatory = $true)][string]$UserOrGroupSid,
            [Parameter(Mandatory = $true)][string]$Path
        )

        $rule = $Document.CreateElement('FilePathRule')
        $rule.SetAttribute('Id', [guid]::NewGuid().ToString())
        $rule.SetAttribute('Name', $Name)
        $rule.SetAttribute('Description', $Description)
        $rule.SetAttribute('UserOrGroupSid', $UserOrGroupSid)
        $rule.SetAttribute('Action', $Action)

        $conditions = $Document.CreateElement('Conditions')
        $condition = $Document.CreateElement('FilePathCondition')
        $condition.SetAttribute('Path', $Path)
        [void]$conditions.AppendChild($condition)
        [void]$rule.AppendChild($conditions)

        return ,$rule
    }

    # Builds a FilePublisherRule element inside the given AppLocker policy
    # document. Used for the packaged-apps baseline that keeps Store apps
    # runnable while executable rules are enforced.
    function NewAppLockerFilePublisherRule {
        param(
            [Parameter(Mandatory = $true)][xml]$Document,
            [Parameter(Mandatory = $true)][string]$Name,
            [Parameter(Mandatory = $true)][string]$Description,
            [Parameter(Mandatory = $true)][string]$Action,
            [Parameter(Mandatory = $true)][string]$UserOrGroupSid,
            [string]$PublisherName = '*',
            [string]$ProductName = '*',
            [string]$BinaryName = '*'
        )

        $rule = $Document.CreateElement('FilePublisherRule')
        $rule.SetAttribute('Id', [guid]::NewGuid().ToString())
        $rule.SetAttribute('Name', $Name)
        $rule.SetAttribute('Description', $Description)
        $rule.SetAttribute('UserOrGroupSid', $UserOrGroupSid)
        $rule.SetAttribute('Action', $Action)

        $conditions = $Document.CreateElement('Conditions')
        $condition = $Document.CreateElement('FilePublisherCondition')
        $condition.SetAttribute('PublisherName', $PublisherName)
        $condition.SetAttribute('ProductName', $ProductName)
        $condition.SetAttribute('BinaryName', $BinaryName)
        $versionRange = $Document.CreateElement('BinaryVersionRange')
        $versionRange.SetAttribute('LowSection', '*')
        $versionRange.SetAttribute('HighSection', '*')
        [void]$condition.AppendChild($versionRange)
        [void]$conditions.AppendChild($condition)
        [void]$rule.AppendChild($conditions)

        return ,$rule
    }

    # Builds a rule collection element of the given type inside the given
    # AppLocker policy document.
    function NewAppLockerRuleCollection {
        param(
            [Parameter(Mandatory = $true)][xml]$Document,
            [Parameter(Mandatory = $true)][string]$Type,
            [Parameter(Mandatory = $true)][string]$EnforcementMode
        )

        $collection = $Document.CreateElement('RuleCollection')
        $collection.SetAttribute('Type', $Type)
        $collection.SetAttribute('EnforcementMode', $EnforcementMode)

        return ,$collection
    }

    # Normalizes a hash to the form AppLocker's Data attribute expects.
    # Get-AppLockerFileInformation reports "<algorithm> 0x<hex>", but the
    # algorithm belongs in the Type attribute and the Data attribute holds
    # only the hex value.
    function ConvertToAppLockerHashValue {
        param(
            [Parameter(Mandatory = $true)][string]$Hash
        )

        $value = $Hash.Trim()
        if ($value -match '^(?i:SHA1|SHA256|SHA384|SHA512)\s+(.+)$') { $value = $Matches[1] }
        return $value
    }

    # Builds a FileHashRule element inside the given AppLocker policy document.
    # The hash must be AppLocker's own Authenticode PE image hash (the one
    # Get-AppLockerFileInformation reports), not the flat file hash from
    # Get-FileHash; the flat hash never matches.
    function NewAppLockerFileHashRule {
        param(
            [Parameter(Mandatory = $true)][xml]$Document,
            [Parameter(Mandatory = $true)][string]$Name,
            [Parameter(Mandatory = $true)][string]$Description,
            [Parameter(Mandatory = $true)][string]$UserOrGroupSid,
            [Parameter(Mandatory = $true)][string]$Hash,
            [string]$SourceFileName = '',
            [int64]$SourceFileLength = 0
        )

        $rule = $Document.CreateElement('FileHashRule')
        $rule.SetAttribute('Id', [guid]::NewGuid().ToString())
        $rule.SetAttribute('Name', $Name)
        $rule.SetAttribute('Description', $Description)
        $rule.SetAttribute('UserOrGroupSid', $UserOrGroupSid)
        $rule.SetAttribute('Action', 'Deny')

        $conditions = $Document.CreateElement('Conditions')
        $condition = $Document.CreateElement('FileHashCondition')
        $fileHash = $Document.CreateElement('FileHash')
        $fileHash.SetAttribute('Type', 'SHA256')
        $fileHash.SetAttribute('Data', (ConvertToAppLockerHashValue -Hash $Hash))
        $fileHash.SetAttribute('SourceFileName', $SourceFileName)
        $fileHash.SetAttribute('SourceFileLength', [string]$SourceFileLength)
        [void]$condition.AppendChild($fileHash)
        [void]$conditions.AppendChild($condition)
        [void]$rule.AppendChild($conditions)

        return ,$rule
    }

    # Describes the condition of an AppLocker rule, whatever its kind.
    # The returned object carries the mode that produced the rule plus the
    # fields that identify what the rule matches.
    function GetAppLockerRuleInfo {
        param(
            [Parameter(Mandatory = $true)]$Rule
        )

        $action = $Rule.GetAttribute('Action')
        $description = $Rule.GetAttribute('Description')
        $info = [pscustomobject]@{
            RuleId      = $Rule.GetAttribute('Id')
            Name        = $Rule.GetAttribute('Name')
            Description = $description
            Action      = $action
            Mode        = 'Unknown'
            Target      = ''
            Path        = $null
            Hash        = $null
            Publisher   = $null
            ProductName = $null
            BinaryName  = $null
        }

        if ($Rule.LocalName -eq 'FilePathRule') {
            $info.Mode = 'Path'
            $info.Path = GetAppLockerRulePath -Rule $Rule
            $info.Target = $info.Path
        }
        elseif ($Rule.LocalName -eq 'FileHashRule') {
            $info.Mode = 'Hash'
            $fileHash = @($Rule.Conditions.FileHashCondition.FileHash)[0]
            if ($fileHash) {
                $info.Hash = $fileHash.GetAttribute('Data')
                $sourceName = $fileHash.GetAttribute('SourceFileName')
                $info.Target = if ($sourceName) { $sourceName } else { $info.Hash }
            }
        }
        elseif ($Rule.LocalName -eq 'FilePublisherRule') {
            $info.Mode = 'Publisher'
            $publisher = @($Rule.Conditions.FilePublisherCondition)[0]
            if ($publisher) {
                $info.Publisher = $publisher.GetAttribute('PublisherName')
                $info.ProductName = $publisher.GetAttribute('ProductName')
                $info.BinaryName = $publisher.GetAttribute('BinaryName')
                $info.Target = $info.BinaryName
            }
        }

        return $info
    }

    # Returns the rules of the effective policy that the local policy does
    # not have, which are the ones a Group Policy contributes.
    #
    # The effective policy is a snapshot that only catches up with the local
    # policy after a Group Policy refresh, so a rule this profile created and
    # that has since been removed from the local policy can still be in the
    # snapshot. Those rules carry the managed marker, so they are left out.
    function GetAppLockerDomainRules {
        param(
            [Parameter(Mandatory = $true)]$Rules,
            [string[]] $LocalRuleIds = @(),
            [string] $ManagedMarker = ''
        )

        $domain = @($Rules | Where-Object {
            $LocalRuleIds -notcontains $_.GetAttribute('Id') -and
            $_.GetAttribute('Description') -notlike "*$ManagedMarker*"
        })
        return ,$domain
    }

    # Describes the executable filename blocks declared by a set of AppLocker
    # rules. Folder rules (paths ending in a wildcard) are not filename blocks
    # and are left out.
    function GetAppLockerBlockReport {
        param(
            [Parameter(Mandatory = $true)]$Rules,
            [string] $ManagedMarker = '',
            [string[]] $LocalRuleIds = @()
        )

        $rows = @()
        foreach ($rule in @($Rules)) {
            if (-not $rule) { continue }
            if ($rule.GetAttribute('Action') -ne 'Deny') { continue }
            $info = GetAppLockerRuleInfo -Rule $rule

            # Only file-name rules count; a trailing wildcard targets a folder.
            if ($info.Mode -eq 'Path') {
                $leaf = ($info.Path -split '[\\/]')[-1]
                if (-not $leaf -or $leaf.Contains('*') -or $leaf.Contains('?')) { continue }
                $fileName = $leaf
            }
            else {
                $fileName = $info.Target
            }
            if (-not $fileName) { continue }

            $rows += [pscustomobject]@{
                RuleId      = $info.RuleId
                Name        = $info.Name
                Description = $info.Description
                Action      = $info.Action
                Mode        = $info.Mode
                FileName    = $fileName
                Target      = $info.Target
                Path        = $info.Path
                Hash        = $info.Hash
                Publisher   = $info.Publisher
                Managed     = [bool]($ManagedMarker -and ($info.Description -like "*$ManagedMarker*"))
                Scope       = $(if ($LocalRuleIds -contains $info.RuleId) { 'Local' } else { 'GroupPolicy' })
            }
        }

        return ,$rows
    }

        function GetAiUsageJsonProperty {
        <#
    .SYNOPSIS
        Reads a named property from a deserialized JSON object.
    .DESCRIPTION
        Returns the property value, or $null when the object is missing or has no
        such property. Every usage endpoint nests its payload under a different
        set of optional envelopes, so every lookup has to tolerate an absent
        property.
    .PARAMETER InputObject
        The deserialized JSON object to read from.
    .PARAMETER Name
        The property name to look up.
    #>
        [CmdletBinding()]
        param(
            [object]$InputObject,
            [string]$Name
        )

        if ($null -eq $InputObject) { return $null }
        $property = $InputObject.PSObject.Properties[$Name]
        if ($null -eq $property) { return $null }
        return $property.Value
    }

    function GetAiUsageJwtClaims {
        <#
    .SYNOPSIS
        Decodes the claim set of a JSON Web Token.
    .DESCRIPTION
        Returns the decoded payload object, or $null when the token is missing,
        malformed, or not a JWT. The signature is not verified: the tokens are
        only read to learn the account id and plan that the backend already
        reports, never to make a trust decision.
    .PARAMETER Token
        The encoded JWT.
    #>
        [CmdletBinding()]
        param([string]$Token)

        if ([string]::IsNullOrWhiteSpace($Token)) { return $null }
        $parts = $Token.Split('.')
        if ($parts.Count -lt 2) { return $null }
        $payload = $parts[1].Replace('-', '+').Replace('_', '/')
        switch ($payload.Length % 4) {
            2 { $payload += '==' }
            3 { $payload += '=' }
        }
        try {
            $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload))
            return $json | ConvertFrom-Json
        } catch {
            return $null
        }
    }

    function GetAiUsageWindowLabel {
        <#
    .SYNOPSIS
        Names a quota window from its length in seconds.
    .DESCRIPTION
        Turns a window duration into the same naming style the other usage
        functions use, for example '5 Hour Credits' or '7 Day Credits'.
    .PARAMETER Seconds
        The window length in seconds.
    #>
        [CmdletBinding()]
        param([object]$Seconds)

        $parsed = 0
        if (-not [int]::TryParse([string]$Seconds, [ref]$parsed) -or $parsed -le 0) { return 'Credits' }
        if ($parsed -ge 86400) { return ('{0} Day Credits' -f [Math]::Round($parsed / 86400)) }
        if ($parsed -ge 3600) { return ('{0} Hour Credits' -f [Math]::Round($parsed / 3600)) }
        return ('{0} Minute Credits' -f [Math]::Round($parsed / 60))
    }

    function NewAiUsageHttpSession {
        <#
    .SYNOPSIS
        Creates an HTTP session for an AI usage query.
    .DESCRIPTION
        Returns the client, the handler, and the certificate callback that was in
        place, so the caller can restore the previous callback afterwards.

        TLS 1.2 is enabled because .NET Framework's HttpClient still negotiates
        TLS 1.0 by default, and both providers reject that.

        Unless -Strict is given, server certificates are accepted without
        validation. Corporate networks sometimes re-sign TLS traffic with an
        inspection proxy whose certificate the local store does not trust, and
        the usage query then fails before it reaches the provider. The callback is
        a compiled static method because a PowerShell scriptblock delegate fails
        on the worker thread that performs the handshake ("There is no Runspace
        available to run scripts in this thread").
    .PARAMETER TimeoutSec
        HTTP timeout in seconds.
    .PARAMETER Strict
        Keeps the default certificate validation, so an untrusted certificate
        fails the request instead of being accepted.
    #>
        [CmdletBinding()]
        param(
            [int]$TimeoutSec = 15,
            [switch]$Strict
        )

        Add-Type -AssemblyName System.Net.Http

        try {
            [Net.ServicePointManager]::SecurityProtocol =
                [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]12288
        } catch {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        }

        $previousCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
        if (-not $Strict) {
            if (-not ([System.Management.Automation.PSTypeName]'AiUsageTls').Type) {
                $code = @"
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

public class AiUsageTls {
    public static bool AcceptAny(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors) {
        return true;
    }
    public static void Relax() {
        ServicePointManager.ServerCertificateValidationCallback = AcceptAny;
    }
}
"@
                Add-Type -TypeDefinition $code -ErrorAction SilentlyContinue
            }
            [AiUsageTls]::Relax()
        }

        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.AllowAutoRedirect = $false
        $handler.UseCookies = $false
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)

        return [pscustomobject]@{
            Client                   = $client
            Handler                  = $handler
            PreviousCertificateCheck = $previousCallback
        }
    }

    function CloseAiUsageHttpSession {
        <#
    .SYNOPSIS
        Disposes an HTTP session created by NewAiUsageHttpSession.
    .DESCRIPTION
        Disposes the client and the handler, and restores the certificate
        validation callback that was in place before the session was created.
    .PARAMETER Session
        The session object returned by NewAiUsageHttpSession.
    #>
        [CmdletBinding()]
        param([object]$Session)

        if (-not $Session) { return }
        if ($Session.Client) { $Session.Client.Dispose() }
        if ($Session.Handler) { $Session.Handler.Dispose() }
        [Net.ServicePointManager]::ServerCertificateValidationCallback = $Session.PreviousCertificateCheck
    }

    function ConvertFromCodexUsagePayload {
        <#
    .SYNOPSIS
        Maps a ChatGPT rate-limit payload onto normalized quota windows.
    .DESCRIPTION
        Reads the windows the ChatGPT backend reports for a Codex subscription and
        returns them together with the plan, the credit balance, and the workspace
        spend limit.

        The window a response slot belongs to is decided by its
        limit_window_seconds, never by its position: a Team plan reports the
        weekly window in primary_window and leaves secondary_window null, and
        OpenAI has both added and removed the short window without notice.

        The percentages are used percent, so higher is worse.
    .PARAMETER Payload
        The deserialized body of a /backend-api/wham/usage response.
    .EXAMPLE
        ConvertFromCodexUsagePayload -Payload $response
    #>
        [CmdletBinding()]
        param(
            [Parameter(Mandatory = $true)]
            [object]$Payload
        )

        function ConvertTo-UsedPercent([object]$Value) {
            if ($null -eq $Value) { return $null }
            $parsed = 0.0
            if (-not [double]::TryParse(
                [string]$Value,
                [Globalization.NumberStyles]::Float,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$parsed
            ) -or $parsed -lt 0) {
                return $null
            }
            # 100.0, not 100: the Int32 overload of Min would truncate the value.
            return [Math]::Min(100.0, $parsed)
        }

        function ConvertTo-ResetTime([object]$Value) {
            if ($null -eq $Value) { return $null }
            $parsed = 0.0
            if (-not [double]::TryParse(
                [string]$Value,
                [Globalization.NumberStyles]::Float,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$parsed
            ) -or $parsed -le 0) {
                return $null
            }
            # The backend reports epoch seconds; some responses use milliseconds.
            $milliseconds = if ($parsed -lt 1000000000000) { $parsed * 1000 } else { $parsed }
            try {
                return [DateTimeOffset]::FromUnixTimeMilliseconds([long]$milliseconds)
            } catch {
                return $null
            }
        }

        $windows = New-Object System.Collections.Generic.List[object]
        $rateLimit = GetAiUsageJsonProperty $Payload 'rate_limit'
        foreach ($slot in @('primary_window', 'secondary_window')) {
            $window = GetAiUsageJsonProperty $rateLimit $slot
            if (-not $window) { continue }
            $used = ConvertTo-UsedPercent (GetAiUsageJsonProperty $window 'used_percent')
            if ($null -eq $used) { continue }
            $windows.Add([pscustomobject]@{
                Window      = GetAiUsageWindowLabel (GetAiUsageJsonProperty $window 'limit_window_seconds')
                UsedPercent = $used
                ResetAt     = ConvertTo-ResetTime (GetAiUsageJsonProperty $window 'reset_at')
            })
        }

        # Additional metered buckets (for example codex-spark) carry their own
        # windows and are reported after the plan's own windows.
        foreach ($extra in @(GetAiUsageJsonProperty $Payload 'additional_rate_limits')) {
            if (-not $extra) { continue }
            $extraLimit = GetAiUsageJsonProperty $extra 'rate_limit'
            foreach ($slot in @('primary_window', 'secondary_window')) {
                $window = GetAiUsageJsonProperty $extraLimit $slot
                if (-not $window) { continue }
                $used = ConvertTo-UsedPercent (GetAiUsageJsonProperty $window 'used_percent')
                if ($null -eq $used) { continue }
                $name = [string](GetAiUsageJsonProperty $extra 'limit_name')
                if (-not $name) { $name = [string](GetAiUsageJsonProperty $extra 'metered_feature') }
                if (-not $name) { $name = 'Additional' }
                $windows.Add([pscustomobject]@{
                    Window      = ('{0} ({1})' -f (GetAiUsageWindowLabel (GetAiUsageJsonProperty $window 'limit_window_seconds')), $name)
                    UsedPercent = $used
                    ResetAt     = ConvertTo-ResetTime (GetAiUsageJsonProperty $window 'reset_at')
                })
            }
        }

        $credits = GetAiUsageJsonProperty $Payload 'credits'
        $spendControl = GetAiUsageJsonProperty $Payload 'spend_control'
        $individualLimit = GetAiUsageJsonProperty $spendControl 'individual_limit'

        $plan = [string](GetAiUsageJsonProperty $Payload 'plan_type')
        $balance = $null
        if ($credits) {
            $balance = GetAiUsageJsonProperty $credits 'balance'
        }

        $spendLimit = $null
        if ($individualLimit) {
            $spendLimit = [pscustomobject]@{
                UsedPercent      = ConvertTo-UsedPercent (GetAiUsageJsonProperty $individualLimit 'used_percent')
                RemainingPercent = ConvertTo-UsedPercent (GetAiUsageJsonProperty $individualLimit 'remaining_percent')
                Limit            = [string](GetAiUsageJsonProperty $individualLimit 'limit')
                Used             = [string](GetAiUsageJsonProperty $individualLimit 'used')
                ResetAt          = ConvertTo-ResetTime (GetAiUsageJsonProperty $individualLimit 'reset_at')
            }
        }

        # The plan windows and the additional metered buckets can describe the
        # same window, so a window is only reported once.
        $seen = @{}
        $unique = New-Object System.Collections.Generic.List[object]
        foreach ($window in $windows) {
            if ($seen.ContainsKey($window.Window)) { continue }
            $seen[$window.Window] = $true
            $unique.Add($window)
        }

        return [pscustomobject]@{
            Raw       = $Payload
            Plan      = $plan
            Windows   = [object[]]$unique
            Credits   = $credits
            Balance   = $balance
            SpendLimit = $spendLimit
            LimitReached = [bool](GetAiUsageJsonProperty $rateLimit 'limit_reached')
        }
    }

    function ConvertFromClaudeUsagePayload {
        <#
    .SYNOPSIS
        Maps an Anthropic OAuth usage payload onto normalized quota windows.
    .DESCRIPTION
        Reads the credit windows the Token Plan console reports and returns them
        together with the extra-usage block.

        Two response shapes are in the wild for the same endpoint: flat
        five_hour and seven_day objects, and a limits array whose entries carry a
        kind (session, weekly_all, weekly_scoped). Both are accepted, and the
        per-model weekly buckets are reported under the model they belong to.

        The utilization values are used percent, so higher is worse.
    .PARAMETER Payload
        The deserialized body of an /api/oauth/usage response.
    .EXAMPLE
        ConvertFromClaudeUsagePayload -Payload $response
    #>
        [CmdletBinding()]
        param(
            [Parameter(Mandatory = $true)]
            [object]$Payload
        )

        function ConvertTo-UsedPercent([object]$Value) {
            if ($null -eq $Value) { return $null }
            $parsed = 0.0
            if (-not [double]::TryParse(
                [string]$Value,
                [Globalization.NumberStyles]::Float,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$parsed
            ) -or $parsed -lt 0) {
                return $null
            }
            # 100.0, not 100: the Int32 overload of Min would truncate the value.
            return [Math]::Min(100.0, $parsed)
        }

        function ConvertTo-ResetTime([object]$Value) {
            if ($null -eq $Value) { return $null }
            if ($Value -is [DateTimeOffset]) { return $Value }
            if ($Value -is [datetime]) { return [DateTimeOffset]::new($Value) }
            $text = [string]$Value
            if (-not $text) { return $null }
            try {
                return [DateTimeOffset]::Parse($text, [Globalization.CultureInfo]::InvariantCulture)
            } catch {
                return $null
            }
        }

        # The console sometimes wraps the windows in a rate_limits envelope.
        $container = GetAiUsageJsonProperty $Payload 'rate_limits'
        if (-not $container) { $container = $Payload }

        $windows = New-Object System.Collections.Generic.List[object]
        $limits = @(GetAiUsageJsonProperty $container 'limits' | Where-Object { $_ })

        if ($limits.Count -gt 0) {
            # The limits array is the richer shape: it carries the reset deadline
            # and the model-scoped weekly windows. The console returns it next to
            # the flat five_hour and seven_day objects, which describe the same
            # windows, so the array is used on its own and a window is never
            # reported twice.
            foreach ($entry in $limits) {
                $used = ConvertTo-UsedPercent (GetAiUsageJsonProperty $entry 'percent')
                if ($null -eq $used) { $used = ConvertTo-UsedPercent (GetAiUsageJsonProperty $entry 'utilization') }
                if ($null -eq $used) { continue }
                $kind = [string](GetAiUsageJsonProperty $entry 'kind')
                $label = switch ($kind) {
                    'session' { '5 Hour Credits' }
                    'weekly_all' { '7 Day Credits' }
                    'weekly_scoped' {
                        $scope = GetAiUsageJsonProperty $entry 'scope'
                        $model = GetAiUsageJsonProperty $scope 'model'
                        $name = [string](GetAiUsageJsonProperty $model 'display_name')
                        if (-not $name) { $name = [string](GetAiUsageJsonProperty $model 'id') }
                        if ($name) { '7 Day Credits ({0})' -f $name } else { '7 Day Credits' }
                    }
                    default { if ($kind) { $kind } else { 'Credits' } }
                }
                $windows.Add([pscustomobject]@{
                    Window      = $label
                    UsedPercent = $used
                    ResetAt     = ConvertTo-ResetTime (GetAiUsageJsonProperty $entry 'resets_at')
                })
            }
        } else {
            # Flat shape: five_hour, seven_day, and the legacy per-model buckets.
            foreach ($pair in @(
                @('five_hour', '5 Hour Credits'),
                @('seven_day', '7 Day Credits'),
                @('seven_day_opus', '7 Day Credits (Opus)'),
                @('seven_day_sonnet', '7 Day Credits (Sonnet)')
            )) {
                $entry = GetAiUsageJsonProperty $container $pair[0]
                if (-not $entry) { continue }
                $used = ConvertTo-UsedPercent (GetAiUsageJsonProperty $entry 'utilization')
                if ($null -eq $used) { $used = ConvertTo-UsedPercent (GetAiUsageJsonProperty $entry 'used_percentage') }
                if ($null -eq $used) { continue }
                $reset = GetAiUsageJsonProperty $entry 'resets_at'
                if ($null -eq $reset) { $reset = GetAiUsageJsonProperty $entry 'resets_at_epoch' }
                $windows.Add([pscustomobject]@{
                    Window      = $pair[1]
                    UsedPercent = $used
                    ResetAt     = ConvertTo-ResetTime $reset
                })
            }
        }

        $extraUsage = GetAiUsageJsonProperty $container 'extra_usage'
        if (-not $extraUsage) { $extraUsage = GetAiUsageJsonProperty $Payload 'extra_usage' }
        $extraPercent = $null
        if ($extraUsage -and (GetAiUsageJsonProperty $extraUsage 'is_enabled')) {
            # A plan without extra usage reports a limit and a utilization of
            # zero, so the block is only meaningful when the plan enabled it.
            $extraPercent = ConvertTo-UsedPercent (GetAiUsageJsonProperty $extraUsage 'utilization')
        }

        return [pscustomobject]@{
            Raw        = $Payload
            Windows    = [object[]]$windows
            ExtraUsage = $extraUsage
            ExtraPercent = $extraPercent
        }
    }

    function ConvertFromQwenCloudUsagePayload {
        <#
    .SYNOPSIS
        Maps a QwenCloud gateway payload onto normalized quota windows.
    .DESCRIPTION
        Unwraps the console gateway envelopes (Data, DataV2.data, data) and reads
        the credit buckets the Token Plan console reports: the five-hour and
        seven-day windows, plus the monthly bucket that monthly-only plans expose
        on their own. Returns the raw payload together with the normalized limits.
        Throws a tagged error when the payload reports a failed request or carries
        no quota field this profile knows about.
    .PARAMETER Payload
        The deserialized response body of the Token Plan quota request.
    .EXAMPLE
        ConvertFromQwenCloudUsagePayload -Payload $response
    .NOTES
        The window list follows the oh-my-pi implementation (packages/ai/src/usage/
        alibaba-token-plan.ts); the console reports only the buckets a given plan
        uses, so a plan without a five-hour or seven-day window is normal.
    #>
        [CmdletBinding()]
        param(
            [Parameter(Mandatory = $true)]
            [object]$Payload
        )

        # The console reports a used fraction, but also accepts whole percentages,
        # so a value above 1 is a percentage rather than a fraction of one.
        function ConvertTo-UsedPercent([object]$Value) {
            if ($null -eq $Value) { return $null }
            $parsed = 0.0
            if (-not [double]::TryParse(
                [string]$Value,
                [Globalization.NumberStyles]::Float,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$parsed
            ) -or $parsed -lt 0) {
                return $null
            }
            $percent = if ($parsed -le 1) { $parsed * 100 } else { $parsed }
            # 100.0, not 100: the Int32 overload of Min would truncate a
            # fractional percentage to a whole number.
            return [Math]::Min(100.0, $percent)
        }

        # Reset deadlines arrive as epoch milliseconds, or as seconds on some
        # responses; both are normalized to a local-time DateTimeOffset.
        function ConvertTo-ResetTime([object]$Value) {
            if ($null -eq $Value) { return $null }
            $parsed = 0.0
            if (-not [double]::TryParse(
                [string]$Value,
                [Globalization.NumberStyles]::Float,
                [Globalization.CultureInfo]::InvariantCulture,
                [ref]$parsed
            ) -or $parsed -le 0) {
                return $null
            }
            $milliseconds = if ($parsed -lt 1000000000000) { $parsed * 1000 } else { $parsed }
            try {
                return [DateTimeOffset]::FromUnixTimeMilliseconds([long]$milliseconds)
            } catch {
                return $null
            }
        }

        $successResponse = GetAiUsageJsonProperty $Payload 'successResponse'
        $responseData = GetAiUsageJsonProperty $Payload 'data'
        if ($successResponse -eq $false -or $null -eq $responseData) {
            $failureShape = $Payload | ConvertTo-Json -Depth 6 -Compress
            if ($failureShape -match '(?i)ConsoleNeedLogin|NeedLogin|not.?logged.?in|login.{0,24}expired|unauthorized|forbidden') {
                throw '[QwenAuth] QwenCloud requires a fresh console login.'
            }
            throw '[QwenResponse] QwenCloud usage lookup returned an unsuccessful response.'
        }

        # The gateway can reject a request with success=false while still replying
        # HTTP 200. Surface its error code instead of reporting a missing field.
        if ((GetAiUsageJsonProperty $responseData 'success') -eq $false) {
            $errorCode = [string](GetAiUsageJsonProperty $responseData 'errorCode')
            if (-not $errorCode) { $errorCode = 'unknown' }
            throw "[QwenResponse] QwenCloud usage request was rejected (errorCode: $errorCode)."
        }

        $stringData = GetAiUsageJsonProperty $responseData 'Data'
        if ($stringData -is [string]) {
            try { $responseData = $stringData | ConvertFrom-Json } catch {}
        }
        $dataV2 = GetAiUsageJsonProperty $responseData 'DataV2'
        $dataV2Data = GetAiUsageJsonProperty $dataV2 'data'
        if ($null -ne $dataV2Data) { $responseData = $dataV2Data }
        $nestedData = GetAiUsageJsonProperty $responseData 'data'
        if ($null -ne $nestedData) { $responseData = $nestedData }

        $limits = New-Object System.Collections.Generic.List[object]
        $fiveHourUsed = ConvertTo-UsedPercent (GetAiUsageJsonProperty $responseData 'per5HourPercentage')
        $sevenDayUsed = ConvertTo-UsedPercent (GetAiUsageJsonProperty $responseData 'per1WeekPercentage')
        $monthlyUsed = ConvertTo-UsedPercent (GetAiUsageJsonProperty $responseData 'per1MonthPercentage')
        if ($null -ne $fiveHourUsed) {
            $limits.Add([pscustomobject]@{
                Window      = '5 Hour Credits'
                UsedPercent = $fiveHourUsed
                ResetAt     = ConvertTo-ResetTime (GetAiUsageJsonProperty $responseData 'per5HourResetTime')
            })
        }
        if ($null -ne $sevenDayUsed) {
            $limits.Add([pscustomobject]@{
                Window      = '7 Day Credits'
                UsedPercent = $sevenDayUsed
                ResetAt     = ConvertTo-ResetTime (GetAiUsageJsonProperty $responseData 'per1WeekResetTime')
            })
        }
        # Monthly-only plans report just this bucket. The console never states the
        # monthly span, so the window carries a reset deadline without a duration.
        if ($null -ne $monthlyUsed) {
            $limits.Add([pscustomobject]@{
                Window      = 'Monthly Credits'
                UsedPercent = $monthlyUsed
                ResetAt     = ConvertTo-ResetTime (GetAiUsageJsonProperty $responseData 'per1MonthResetTime')
            })
        }
        if ($limits.Count -eq 0) {
            # Name the fields that were present: the console has changed its
            # response shape before, and the field names are what identifies it.
            $available = @($responseData.PSObject.Properties.Name | Sort-Object)
            $fieldList = if ($available.Count -gt 0) { $available -join ', ' } else { '(none)' }
            throw ('[QwenResponse] QwenCloud returned no recognized quota fields (available fields: {0}).' -f $fieldList)
        }

        return [pscustomobject]@{
            Raw    = $Payload
            Limits = [object[]]$limits
        }
    }

    function GetAiApiKey {
        <#
        .SYNOPSIS
            Retrieves an API key, prioritizing current process environment, then Windows Credential Manager,
            and finally legacy User environment variables.

        .NOTES
            Author: jjw(@thejjw)
            Last Edit: 2026-05
    #>
        param(
            [Parameter(Mandatory = $true)]
            [string]$Name
        )
        # 1. Process environment (allows temporary session overrides)
        $v = [Environment]::GetEnvironmentVariable($Name, 'Process')
        if ($v) { return $v }

        # 2. Windows Credential Manager (DPAPI-backed, survives reboots, no plaintext in registry)
        [void][Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType=WindowsRuntime]
        $vault = New-Object Windows.Security.Credentials.PasswordVault
        try {
            $cred = $vault.Retrieve($Name, $_AiKeysInternal.UserName)
            $cred.RetrievePassword()
            return $cred.Password
        }
        catch {
            # 3. Fallback: legacy plaintext env vars for keys stored before Credential Manager migration
            return [Environment]::GetEnvironmentVariable($Name, 'User')
        }
    }

    function SaveProcessEnvVars {
        <#
    .SYNOPSIS
        Snapshot process-scope environment variables so they can be restored later.

    .DESCRIPTION
        Returns an ordered hashtable mapping each name to its current process-scope
        value (or $null when unset). Pass the result to RestoreProcessEnvVars in a
        finally block to undo any temporary overrides cleanly.

    .PARAMETER Names
        The environment variable names to capture.
    #>
        param([Parameter(Mandatory)][string[]]$Names)

        $saved = [ordered]@{}
        foreach ($n in $Names) {
            $saved[$n] = [Environment]::GetEnvironmentVariable($n, 'Process')
        }
        return $saved
    }

    function RestoreProcessEnvVars {
        <#
    .SYNOPSIS
        Restore environment variables captured by SaveProcessEnvVars.

    .DESCRIPTION
        Re-applies each saved value, or removes the variable entirely when it was
        unset at snapshot time, leaving the process environment as it was found.

    .PARAMETER Saved
        The hashtable produced by SaveProcessEnvVars.
    #>
        param([Parameter(Mandatory)][System.Collections.IDictionary]$Saved)

        foreach ($n in $Saved.Keys) {
            if ($null -eq $Saved[$n]) {
                Remove-Item "Env:\$n" -ErrorAction SilentlyContinue
            } else {
                [Environment]::SetEnvironmentVariable($n, $Saved[$n], 'Process')
            }
        }
    }

    function NewSafeFileNameFromCertificateName {
        <#
    .SYNOPSIS
    Creates a filesystem-safe filename from a certificate subject or other string.

    .DESCRIPTION
    Removes or replaces characters that are invalid in filenames, extracts CN from subject strings,
    and ensures the result is not empty.

    .PARAMETER InputString
    The string to convert to a safe filename.

    .PARAMETER DefaultName
    Default name to use if the input results in an empty string.

    .EXAMPLE
    NewSafeFileNameFromCertificateName -InputString "CN=*.example.com, O=Example Corp" -DefaultName "cert"
    # Returns: example.com

    .NOTES
    Author: jjw(@thejjw)
    Last Edit: Aug 2025
    #>
        [CmdletBinding()]
        [OutputType([string])]
        param(
            [Parameter(Mandatory = $true)]
            [string] $InputString,

            [string] $DefaultName = "cert"
        )

        # Extract CN if it's a certificate subject
        $cleaned = $InputString -replace 'CN=', '' -replace ',.*', ''

        # Replace invalid filesystem characters
        $safeName = ($cleaned -replace '[^\w\.-]+', '_').Trim('_')

        # Return default if empty
        if ([string]::IsNullOrWhiteSpace($safeName)) {
            return $DefaultName
        }

        return $safeName
    }

    function GetCertutilPath {
        <#
    .SYNOPSIS
    Locates the certutil.exe executable on the system.

    .DESCRIPTION
    Searches common paths for certutil.exe and returns the full path if found.

    .EXAMPLE
    $certutilPath = GetCertutilPath

    .NOTES
    Author: jjw(@thejjw)
    Last Edit: Aug 2025
    #>
        [CmdletBinding()]
        [OutputType([string])]
        param()

        $commonPaths = @(
            "${env:SystemRoot}\System32\certutil.exe",
            "${env:SystemRoot}\SysWOW64\certutil.exe",
            "${env:windir}\Sysnative\certutil.exe"
        )

        foreach ($path in $commonPaths) {
            if (Test-Path $path) {
                return $path
            }
        }

        # Try to find it in PATH
        $pathResult = Get-Command certutil.exe -ErrorAction SilentlyContinue
        if ($pathResult) {
            return $pathResult.Source
        }

        throw "certutil.exe not found on this system"
    }

    function GetAppLockerRuleIdList {
        <#
    .SYNOPSIS
        Lists the rule ids of an AppLocker rule collection.

    .DESCRIPTION
        Returns the Id attribute of every rule element in the collection, so the
        local rules can be told apart from the ones a Group Policy contributes.

    .PARAMETER Collection
        The rule collection element, or $null.

    .OUTPUTS
        System.String[] of rule ids.

    .NOTES
        Author: jjw(@thejjw)
        Last Edit: 2026-10
    #>
        [CmdletBinding()]
        param(
            $Collection
        )

        # The leading comma keeps an empty result an array instead of nothing, so
        # callers always get a string array back.
        if (-not $Collection) { return , @() }
        return , @($_ProfileHelpers.GetAppLockerRules($Collection) |
            ForEach-Object { $_.GetAttribute('Id') })
    }

    # Export list lives inside the module so it never depends on a caller-scope
    # variable: the module stays loadable when only this assignment is evaluated
    # (the Pester suites do that) and nothing leaks into the global session.
    # Unlisted functions (e.g. _U16, _ReadFontNames) stay private.
    Export-ModuleMember -Function @(
        'GetAiApiKey',
        'SaveProcessEnvVars',
        'RestoreProcessEnvVars',
        'NewSafeFileNameFromCertificateName',
        'GetCertutilPath',
        'GetAppLockerRuleIdList',
        'GetAiUsageJsonProperty',
        'GetAiUsageJwtClaims',
        'GetAiUsageWindowLabel',
        'NewAiUsageHttpSession',
        'CloseAiUsageHttpSession',
        'ConvertFromCodexUsagePayload',
        'ConvertFromClaudeUsagePayload',
        'ConvertFromQwenCloudUsagePayload',
        'ResolveWUResultCode',
        'ResolveWUHResult',
        'FormatDuration',
        'WriteSection',
        'WriteUsageTimestamp',
        'FromEpochMs',
        'FormatTokens',
        'FormatPrice',
        'GetSeriesStats',
        'GetSpikes',
        'UnwrapZaiData',
        'ConvertToResetTime',
        'GetZaiWindowLabel',
        'FormatInvariant',
        'GetJsoncText',
        'ShowFontArchive',
        'Expand7ZipArchive',
        'EditSshRules',
        'NewSshChange',
        'ImportSshCopy',
        'GetSshInventory',
        'NewTemporarySshIdentity',
        'RemoveTemporarySshIdentity',
        'GetAppLockerRuleCollection',
        'GetAppLockerRules',
        'GetAppLockerRulePath',
        'GetAppLockerDomainRules',
        'NewAppLockerFilePathRule',
        'NewAppLockerFilePublisherRule',
        'NewAppLockerFileHashRule',
        'NewAppLockerRuleCollection',
        'GetAppLockerRuleInfo',
        'ConvertToAppLockerHashValue',
        'GetAppLockerBlockReport'
    )
}

function Invoke-WebRequest2 {
    <#
.SYNOPSIS
    Invokes a web request with response compression enabled by default.
.DESCRIPTION
    Wraps Invoke-WebRequest and adds an Accept-Encoding header that prefers gzip
    over deflate unless the caller already supplied Accept-Encoding.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [uri] $Uri,

        [Microsoft.PowerShell.Commands.WebRequestMethod] $Method,

        [System.Collections.IDictionary] $Headers,

        [object] $Body,

        [string] $ContentType,

        [string] $InFile,

        [string] $OutFile,

        [int] $TimeoutSec,

        [string] $UserAgent,

        [switch] $UseBasicParsing,

        [switch] $PassThru
    )

    $requestHeaders = @{}
    if ($Headers) {
        foreach ($key in $Headers.Keys) {
            $requestHeaders[$key] = $Headers[$key]
        }
    }

    if (-not ($requestHeaders.Keys | Where-Object { $_ -ieq 'Accept-Encoding' })) {
        $requestHeaders['Accept-Encoding'] = 'gzip, deflate;q=0.5'
    }

    $invokeParams = @{ Uri = $Uri; Headers = $requestHeaders }
    foreach ($key in @('Method', 'Body', 'ContentType', 'InFile', 'OutFile', 'TimeoutSec', 'UserAgent', 'UseBasicParsing', 'PassThru')) {
        if ($PSBoundParameters.ContainsKey($key)) {
            $invokeParams[$key] = $PSBoundParameters[$key]
        }
    }

    Invoke-WebRequest @invokeParams
}

function New-RandomPassword {
    <#
.SYNOPSIS
    Generates a random password using System.Web.Security.Membership.
.DESCRIPTION
    Wraps the built-in [System.Web.Security.Membership]::GeneratePassword() method
    to generate cryptographically strong random passwords with customizable length
    and special character requirements. Uses RNGCryptoServiceProvider for high entropy.
.PARAMETER Length
    The total number of characters in the generated password (default: 16).
.PARAMETER MinimumSpecialCharacters
    The minimum number of special characters to include in the password (default: 3).
.EXAMPLE
    PS C:\> New-RandomPassword
    Generates a 16-character password with at least 3 special characters.
.EXAMPLE
    PS C:\> New-RandomPassword -Length 20 -MinimumSpecialCharacters 5
    Generates a 20-character password with at least 5 special characters.
.OUTPUTS
    System.String. A randomly generated password.
.LINK
    https://learn.microsoft.com/en-us/dotnet/api/system.web.security.membership.generatepassword
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-04

    Requires Windows PowerShell or PowerShell with .NET Framework installed.
    Characters include: uppercase, lowercase, digits, and special characters (!@#$%^&*()_-+=[{]};:<>|./?).
#>
    param(
        [int]$Length = 16,
        [int]$MinimumSpecialCharacters = 3
    )

    # System.Web is only available on .NET Framework (WinPS); pwsh on non-Windows lacks it
    try {
        Add-Type -AssemblyName System.Web -ErrorAction Stop
    }
    catch {
        Write-Error "Failed to load System.Web assembly. Ensure .NET Framework is installed." -ErrorAction Stop
        return
    }

    try {
        $password = [System.Web.Security.Membership]::GeneratePassword($Length, $MinimumSpecialCharacters)
        return $password
    }
    catch {
        Write-Error "Failed to generate password: $_" -ErrorAction Stop
    }
}

function Clear-WorkingSet {
    <#
.SYNOPSIS
    function that executes EmptyWorkingSet() Win32 API call  (port from c# program)
.DESCRIPTION
    function that executes EmptyWorkingSet() Win32 API call  (port from c# program)
.EXAMPLE
    PS C:\> Clear-WorkingSet chrome firefox
    Calls EmptyWorkingSet() for process 'chrome' and 'firefox'
.INPUTS
    Array of process name string, or * for all processes
.OUTPUTS
    result string that tells how many processes it has executed EmptyWorkingSet() API call for
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2021-05

    result is dependent on process host permission (i.e. admin powershell will have more power than user powershell)
    In case of error running its host script, try: 
    Set-ExecutionPolicy Bypass -Scope Process -Force; . .\Clear-WorkingSetFunc.ps1
#>
    param (
        # list of TargetProcess
        [Parameter(Mandatory = $true)]
        [string[]]
        $TargetProcesses
    )

    # Compile C# shim once into the session via Add-Type so repeated calls avoid recompilation
    if ($null -eq $Global:hasEWSType) {
        $code = @"
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace ewsConsole
{
    public class Program
    {
        [DllImport("psapi")]
        public static extern bool EmptyWorkingSet(long hProcess);

        public static void Main(string[] args)
        {
            if (args.Length < 1)
            {
                Console.WriteLine("Usage: ewsConsole processname. Press Enter to exit.");
                Console.ReadLine();
            }
            else if (args.Length == 1 && args[0] == "*")
            {
                Process[] plist = Process.GetProcesses();
                try
                {
                    List<int> pid = new List<int>();
                    foreach (Process p in plist)
                    {
                        try
                        {
                            EmptyWorkingSet(p.Handle.ToInt64());
                            pid.Add(p.Id);
                        }
                        catch
                        {
                            continue;
                        }
                    }
                    Console.WriteLine("Processed EmptyWorkingSet() for all running processes(n={0}/{1})", pid.Count, plist.Length);
                }
                catch (Exception e)
                {
                    Console.WriteLine(e);
                }
            }
            else
            {
                foreach (string s in args)
                {
                    String title = s;
                    Process[] plist = Process.GetProcessesByName(title);
                    try
                    {
                        List<int> pid = new List<int>();
                        foreach (Process p in plist)
                        {
                            EmptyWorkingSet(p.Handle.ToInt64());
                            pid.Add(p.Id);
                        }
                        if(pid.Count == 0) Console.WriteLine("Processed EmptyWorkingSet() for 0 processes of {0} (check process name again?)", title);
                        else Console.WriteLine("Processed EmptyWorkingSet() for {0} processes of {1}", pid.Count, title);
                    }
                    catch (Exception e)
                    {
                        Console.WriteLine(e);
                    }
                }
            }

        }
    }
}
"@;
        Add-Type -TypeDefinition $code;
        $Global:hasEWSType = $true;
    }

    # Invoke the compiled C# entry point; it writes results directly to stdout
    [ewsConsole.Program]::Main($TargetProcesses);
}

function Get-ISOWeek {
    <#
.SYNOPSIS
    Returns the ISO 8601 week number for a date.
.DESCRIPTION
    Calculates the ISO week number using Monday as the first day of the week
    and the first four-day week as week 1. Defaults to the current date.
.PARAMETER Date
    The date whose ISO week number should be returned.
.EXAMPLE
    PS C:\> Get-ISOWeek

    Returns the ISO week number for the current date.
.EXAMPLE
    PS C:\> Get-ISOWeek '2026-08-10'
    33
.OUTPUTS
    System.Int32. A week number from 1 through 53.
#>
    param(
        [datetime]$Date = (Get-Date)
    )

    $calendar = [System.Globalization.CultureInfo]::InvariantCulture.Calendar
    $dayOfWeek = $calendar.GetDayOfWeek($Date)

    # Shift early weekdays into Thursday so year-boundary dates use the ISO week-year.
    if ($dayOfWeek -ge [DayOfWeek]::Monday -and $dayOfWeek -le [DayOfWeek]::Wednesday) {
        $Date = $Date.AddDays(3)
    }

    return $calendar.GetWeekOfYear(
        $Date,
        [System.Globalization.CalendarWeekRule]::FirstFourDayWeek,
        [DayOfWeek]::Monday
    )
}

function Invoke-And {
    <#
.SYNOPSIS
    Runs script blocks in sequence, stopping at the first failure, like bash's &&.
.DESCRIPTION
    Emulates bash's && chaining for Windows PowerShell 5.1, which has no &&/||
    operators. Each block runs only when every earlier block succeeded. A
    block succeeds when it wrote no errors to $Error while it ran and the
    final native exit code visible after it is 0.

    It reads $Error instead of $?: invoking a script block resets $? in the
    caller even when the block's last statement failed with a non-terminating
    error, so only the $Error stream reliably reports what the block wrote.

    Commands joined inside a single block run relative to each other like
    with ';': a failing cmdlet does not stop a native exe later in the same
    block. PowerShell keeps one session-wide $LASTEXITCODE, so the helper
    only sees the exit code of the last native command that ran in the
    block: an earlier native failure there is overwritten by any later
    native command ({ cmd /c exit 3; cmd /c exit 0 } succeeds), while
    ordinary output does not overwrite it, so a failing exe followed only
    by output still fails the chain. To short-circuit reliably, run one
    native operation per block: then { cmd /c exit 3 } { cmd /c exit 0 }.
    Checking $LASTEXITCODE after the whole chain cannot recover a native
    failure that a later native command in the same block overwrote --
    anything the block wrote to $Error, however, always fails the chain.

    A terminating error in a block is reported as exit code 1 and rethrown,
    so the error record still reaches the caller.
.PARAMETER Blocks
    One or more script blocks to run in order.
.EXAMPLE
    PS C:\> then { git add -A } { git commit -m "fix" } { git push }

    git commit runs only if git add succeeded, and git push only if commit
    succeeded. The failing exit code (or 0) is emitted and $LASTEXITCODE is
    set to match, so the caller can branch on it.
.EXAMPLE
    PS C:\> $result = then { cmd /c exit 3 } { 'skipped' }

    Returns 3 without running the second block; $LASTEXITCODE is 3.
.OUTPUTS
    The success-stream output of each block that ran, followed by a final
    System.Int32 on normal completion: 0 when every block succeeded,
    otherwise the failing exit code (1 for a terminating error, which is
    rethrown instead of returned).
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-11
#>
    [CmdletBinding()]
    param(
        # ValueFromRemainingArguments is required so "then { a } { b }" binds
        # both blocks: with plain [scriptblock[]] only the first binds.
        [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
        [scriptblock[]]$Blocks
    )

    # Validation attributes do not run when an optional parameter is omitted,
    # so a bare "then" needs an explicit runtime guard instead of prompting.
    if ($null -eq $Blocks -or @($Blocks).Count -eq 0) {
        throw 'Invoke-And: at least one script block is required.'
    }

    foreach ($block in $Blocks) {
        # Reset the global so a stale exit code from an unrelated earlier
        # command cannot make this block look failed.
        $global:LASTEXITCODE = 0
        # An invoked script block resets $? in the caller even after it wrote
        # non-terminating errors, so the $Error delta is the reliable per-block
        # failure signal. $Error[0]'s identity also covers the case where
        # $Error is already at its MaximumErrorCount cap and cannot grow.
        $errorCount = $Error.Count
        $firstError = if ($errorCount) { $Error[0] } else { $null }
        try {
            & $block
        } catch {
            # Terminating error: report failure and rethrow to keep the
            # original error record visible to the caller.
            $global:LASTEXITCODE = 1
            throw
        }
        $blockErrored = ($Error.Count -ne $errorCount) -or
            (($errorCount -gt 0) -and
                -not [object]::ReferenceEquals($Error[0], $firstError))
        if (-not $blockErrored -and 0 -eq $global:LASTEXITCODE) { continue }

        # Failing code: propagate a native executable's nonzero exit code, or
        # 1 when only cmdlets wrote errors.
        $failing = if ($global:LASTEXITCODE) { $global:LASTEXITCODE } else { 1 }
        $global:LASTEXITCODE = $failing
        return $failing
    }

    # All blocks passed: normalize the global so callers can branch on it.
    $global:LASTEXITCODE = 0
    return 0
}

Set-Alias -Name then -Value Invoke-And

function Get-AAA {
    <#
.SYNOPSIS
    function that outputs string of adjective-adjective-animal format
.DESCRIPTION
    function that outputs string of adjective-adjective-animal format.
    Depends on availability of https://raw.githubusercontent.com resources.
    Tested under Windows Powershell
    Caution: NOT FOR PRODUCTION USE.
    In case of error running its host script, try: 
    Set-ExecutionPolicy Bypass -Scope Process -Force; . .\Get-AAAFunc.ps1
.EXAMPLE
    PS C:\> Get-AAA
    snoopy-spiffy-squeaker
.EXAMPLE
    PS C:\> Get-AAA 2
    or
    PS C:\> Get-AAA -Repeat 2
    powderblue-flat-alpinegoat
    academic-relieved-rainbowtrout
.INPUTS
    -Repeat <number> dictates how many AAA format Get-AAA will output (default 1)
.OUTPUTS
    string of adjective-adjective-animal format
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2021-07

    Tip: you can add the function declaration to $PROFILE then call it on future shell sessions with ease
    (note that script execution policy should allow local script execution at least, i.e. RemoteSigned)
#>
    param (
        $Repeat = 1
    )

    # Fetch word lists once per session; subsequent calls reuse the cached $Global:getAAA
    try {
        if ($null -eq $Global:getAAA) {
            $Global:getAAA = @{
                ganm = (Invoke-WebRequest2 https://raw.githubusercontent.com/thejjw/thejjw/main/animals -UseBasicParsing -ErrorAction Stop | Select-Object -ExpandProperty Content).Trim() -split "`n"
                gadj = (Invoke-WebRequest2 https://raw.githubusercontent.com/thejjw/thejjw/main/adjectives -UseBasicParsing -ErrorAction Stop | Select-Object -ExpandProperty Content).Trim() -split "`n"
            }
        }
    } catch {
        Write-Error "Failed to retrieve words for Get-AAA: $_"
        return
    }
    
    # HashSet guarantees two distinct adjectives per iteration without a retry loop
    $result = [System.Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $Repeat; $i++) {
        $adjs = New-Object System.Collections.Generic.HashSet[string]
        while ($adjs.Count -ne 2) {
            $adjs.Add($Global:getAAA.gadj.Get((Get-Random) % $Global:getAAA.gadj.Count)) | Out-Null
        }
        
        $adjsarr = [System.Collections.Generic.List[string]]::new()
        foreach ($adj in $adjs) {
            $adjsarr.Add(([string]$adj).Trim())
        }
        $adjsarr.Add($Global:getAAA.ganm.Get((Get-Random) % $Global:getAAA.ganm.Count))
        $result.Add(($adjsarr -join "-"))
    }
    return $result.ToArray()
}

function Get-MyIP {
    <#
.SYNOPSIS
    Uses Google DNS to return external IP
.EXAMPLE
    PS C:\> Get-MyIP
    100.100.100.100
    Returns external IP observed from Google nameserver(ns1.google.com)
.INPUTS
    none
.OUTPUTS
    Output (if any)
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07

    Tested with Windows Powershell. Should work with pwsh.
#>
    # Google's TXT record for this hostname reflects the querier's public IP
    return (Resolve-DnsName -Name o-o.myaddr.l.google.com -Server ns1.google.com -Type TXT | Select-Object -ExpandProperty Strings);
}

function Test-InternetSpeed {
    <#
.SYNOPSIS
    Tests internet download and upload throughput against Cloudflare.
.DESCRIPTION
    Performs one streaming download and one in-memory upload against Cloudflare's
    speed test endpoints. Displays progress and returns a structured result with
    decimal megabits-per-second measurements and per-direction failure details.
.PARAMETER DownloadUrl
    URL used for the download test. The default requests a 50 MB payload.
.PARAMETER UploadUrl
    URL used for the upload test.
.PARAMETER UploadSizeMB
    Size of the generated upload payload in megabytes. The default is 25 MB.
.PARAMETER Force
    Bypasses the data-usage confirmation prompt. Intended for automation and
    non-interactive sessions.
.EXAMPLE
    PS C:\> Test-InternetSpeed
    Shows the estimated 75 MB payload usage, then prompts before testing.
.EXAMPLE
    PS C:\> Test-InternetSpeed -DownloadUrl 'https://speed.cloudflare.com/__down?bytes=1000000' -UploadSizeMB 1 -Force
    Runs a low-bandwidth smoke test with 1 MB download and upload payloads.
.OUTPUTS
    PSCustomObject containing success state, speed, byte count, duration, and
    error details for each direction.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07

    Compatible with Windows PowerShell 5.1 and PowerShell.
    Reference: https://github.com/cloudflare/speedtest
#>
    [CmdletBinding()]
    param(
        [uri] $DownloadUrl = 'https://speed.cloudflare.com/__down?bytes=50000000',
        [uri] $UploadUrl = 'https://speed.cloudflare.com/__up',
        [ValidateRange(1, 1024)]
        [int] $UploadSizeMB = 25,
        [switch] $Force
    )

    $uploadBytesCount = [long]$UploadSizeMB * 1000000
    [long]$downloadBytesEstimate = 0
    $downloadSizeKnown = (
        $DownloadUrl.Query -match '(?:^\?|&)bytes=(\d+)(?:&|$)' -and
        [long]::TryParse($Matches[1], [ref]$downloadBytesEstimate)
    )

    if ($downloadSizeKnown) {
        $totalMegabytes = ($downloadBytesEstimate + $uploadBytesCount) / 1000000
        $dataUsageMessage = (
            'This test will transfer approximately {0:N2} MB of payload data ' +
            '({1:N2} MB download + {2:N2} MB upload). Protocol overhead may ' +
            'increase actual network usage slightly.'
        ) -f $totalMegabytes, ($downloadBytesEstimate / 1000000), ($uploadBytesCount / 1000000)
    } else {
        $dataUsageMessage = (
            'This test will upload {0:N2} MB of payload data. The download size ' +
            'cannot be determined from the supplied URL, and protocol overhead ' +
            'may increase actual network usage slightly.'
        ) -f ($uploadBytesCount / 1000000)
    }

    if (-not $Force -and -not $PSCmdlet.ShouldContinue(
        "$dataUsageMessage`nProceed with the internet speed test?",
        'Confirm internet speed test'
    )) {
        Write-Host 'Internet speed test cancelled. No test data was transferred.' -ForegroundColor Yellow
        return
    }

    Add-Type -AssemblyName System.Net.Http

    $downloadSucceeded = $false
    $downloadMbps = $null
    $downloadBytes = $null
    $downloadSeconds = $null
    $downloadError = $null
    $uploadSucceeded = $false
    $uploadMbps = $null
    $uploadBytes = $null
    $uploadSeconds = $null
    $uploadError = $null

    $httpClient = [System.Net.Http.HttpClient]::new()
    $stopwatch = [System.Diagnostics.Stopwatch]::new()

    try {
        Write-Host '1. Testing Download Speed...' -ForegroundColor Cyan

        $response = $null
        $stream = $null
        try {
            $stopwatch.Restart()
            $response = $httpClient.GetAsync(
                $DownloadUrl,
                [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead
            ).GetAwaiter().GetResult()
            $response.EnsureSuccessStatusCode() | Out-Null
            $stream = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()

            $buffer = [byte[]]::new(8192)
            $totalBytesDownloaded = 0L
            while (($bytesRead = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                $totalBytesDownloaded += $bytesRead
            }
            $stopwatch.Stop()

            $downloadSeconds = $stopwatch.Elapsed.TotalSeconds
            $downloadBytes = $totalBytesDownloaded
            if ($downloadSeconds -gt 0) {
                $downloadMbps = ($downloadBytes * 8) / (1000000 * $downloadSeconds)
            }
            $downloadSucceeded = $true

            Write-Host ('Downloaded : {0:N2} MB in {1:N2}s' -f ($downloadBytes / 1000000), $downloadSeconds)
            Write-Host ('Download   : {0:N2} Mbps' -f $downloadMbps) -ForegroundColor Green
        } catch {
            $stopwatch.Stop()
            $downloadError = $_.Exception.Message
            Write-Error -Message "Download test failed: $downloadError" -ErrorAction Continue
        } finally {
            if ($null -ne $stream) {
                $stream.Dispose()
            }
            if ($null -ne $response) {
                $response.Dispose()
            }
        }

        Write-Host "`n2. Testing Upload Speed..." -ForegroundColor Cyan

        $response = $null
        $content = $null
        try {
            # Generate the requested random payload in memory immediately before upload.
            $payloadBytes = [byte[]]::new([int]$uploadBytesCount)
            [System.Random]::new().NextBytes($payloadBytes)
            $content = [System.Net.Http.ByteArrayContent]::new($payloadBytes)

            $stopwatch.Restart()
            $response = $httpClient.PostAsync($UploadUrl, $content).GetAwaiter().GetResult()
            $response.EnsureSuccessStatusCode() | Out-Null
            $stopwatch.Stop()

            $uploadSeconds = $stopwatch.Elapsed.TotalSeconds
            $uploadBytes = $uploadBytesCount
            if ($uploadSeconds -gt 0) {
                $uploadMbps = ($uploadBytes * 8) / (1000000 * $uploadSeconds)
            }
            $uploadSucceeded = $true

            Write-Host ('Uploaded   : {0:N2} MB in {1:N2}s' -f ($uploadBytes / 1000000), $uploadSeconds)
            Write-Host ('Upload     : {0:N2} Mbps' -f $uploadMbps) -ForegroundColor Green
        } catch {
            $stopwatch.Stop()
            $uploadError = $_.Exception.Message
            Write-Error -Message "Upload test failed: $uploadError" -ErrorAction Continue
        } finally {
            if ($null -ne $content) {
                $content.Dispose()
            }
            if ($null -ne $response) {
                $response.Dispose()
            }
        }
    } finally {
        $httpClient.Dispose()
    }

    Write-Host "`n===============================" -ForegroundColor Yellow
    if ($downloadSucceeded) {
        Write-Host ('FINAL DOWNLOAD : {0:N2} Mbps' -f $downloadMbps) -ForegroundColor Green
    } else {
        Write-Host 'FINAL DOWNLOAD : Failed' -ForegroundColor Red
    }
    if ($uploadSucceeded) {
        Write-Host ('FINAL UPLOAD   : {0:N2} Mbps' -f $uploadMbps) -ForegroundColor Green
    } else {
        Write-Host 'FINAL UPLOAD   : Failed' -ForegroundColor Red
    }
    Write-Host '===============================' -ForegroundColor Yellow

    return [pscustomobject]@{
        DownloadSucceeded = $downloadSucceeded
        DownloadMbps      = $downloadMbps
        DownloadBytes     = $downloadBytes
        DownloadSeconds   = $downloadSeconds
        DownloadError     = $downloadError
        UploadSucceeded   = $uploadSucceeded
        UploadMbps        = $uploadMbps
        UploadBytes       = $uploadBytes
        UploadSeconds     = $uploadSeconds
        UploadError       = $uploadError
    }
}

function Get-WhoisInfo {
    <#
.SYNOPSIS
    Returns WHOIS information for given domain or ip
.EXAMPLE
    PS C:\> Get-WhoisInfo 39.116.73.30
    query       : 39.116.73.30
    queryType   : IPv4
    countryCode : KR
    korean      : @{ISP=; user=}
    english     : @{ISP=; user=}
    
    More information can be accessed via properties like .korean.ISP .korean.user
.INPUTS
    Domain or ip address
.OUTPUTS
    WHOIS information queried from whois.kisa.or.kr
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2021-06

    Tested with Windows Powershell. Should work with pwsh.
#>
    param (
        # ip or domain to query for
        [Parameter(Mandatory = $true)]
        [string]
        $DomainOrIp,
        # key if not already set
        [Parameter(Mandatory = $false)]
        [string]
        $WhoisKisaApiKey = $Global:WhoisKisaApiKey
    )

    if ($null -eq $WhoisKisaApiKey) {
        Write-Host 'Whois API key from KISA (whois.kisa.or.kr) not set. Please configure either -WhoisKisaApiKey parameter or $Global:WhoisKisaApiKey. Exiting...';
        return;
    }
    $DomainOrIp = $DomainOrIp.Trim();
    Set-Variable -Name queryurl -Value "http://whois.kisa.or.kr/openapi/whois.jsp?query=$DomainOrIp&key=$WhoisKisaApiKey&answer=json" -Option Constant;
    return (Invoke-WebRequest2 -Uri $queryurl -UseBasicParsing | Select-Object -ExpandProperty Content | ConvertFrom-Json | Select-Object -ExpandProperty whois);
}

function Get-NewPassword {
    <#
.SYNOPSIS
    Generates a random password with customizable options.
.DESCRIPTION
    Generates a password of specified length and character classes (upper, lower, digit, special).
    Ensures no more than a specified number of consecutive identical characters.
    Optionally enforces at least one character from each enabled class and uses Fisher-Yates shuffle.
.EXAMPLE
    PS C:\> Get-NewPassword -Length 20 -IncludeSpecial $true -MaxConsecutive 2
    Generates a 20-character password with special characters and at most 2 consecutive identical characters.
.EXAMPLE
    PS C:\> Get-NewPassword -Length 16 -MoreSecure
    Generates a 16-character password with all enabled classes present and Fisher-Yates shuffle.
.PARAMETER Length
    Length of the password to generate (default: 16).
.PARAMETER MaxConsecutive
    Maximum allowed consecutive identical characters (default: 2).
.PARAMETER IncludeUpper
    Include uppercase letters (default: $true).
.PARAMETER IncludeLower
    Include lowercase letters (default: $true).
.PARAMETER IncludeDigit
    Include digits (default: $true).
.PARAMETER IncludeSpecial
    Include special characters (default: $true).
.PARAMETER MoreSecure
    If set, ensures at least one character from each enabled class and uses Fisher-Yates shuffle.
.OUTPUTS
    System.String. The generated password.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06
    Pure PowerShell implementation, no external dependencies.
#>
    param(
        [int]$Length = 16,
        [int]$MaxConsecutive = 2,
        [bool]$IncludeUpper = $true,
        [bool]$IncludeLower = $true,
        [bool]$IncludeDigit = $true,
        [bool]$IncludeSpecial = $true,
        [switch]$MoreSecure
    )
    $upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    $lower = "abcdefghijklmnopqrstuvwxyz"
    $digits = "0123456789"
    $special = "!@#$%^&*()-_=+[]{};:,.<>/?"

    $charPool = ""
    $required = @()
    if ($IncludeUpper) { $charPool += $upper; $required += $upper }
    if ($IncludeLower) { $charPool += $lower; $required += $lower }
    if ($IncludeDigit) { $charPool += $digits; $required += $digits }
    if ($IncludeSpecial) { $charPool += $special; $required += $special }

    if ($charPool.Length -eq 0) {
        throw "No character classes selected for password generation."
    }
    if ($MoreSecure -and ($required.Count -gt $Length)) {
        throw "Password length too short for all required classes."
    }

    # Inner functions capture $charPool and $MaxConsecutive from the outer scope
    function Get-RandomChar {
        param($set)
        if ($null -eq $set) { $set = $charPool }
        return $set[(Get-Random -Minimum 0 -Maximum $set.Length)]
    }

    function Test-PasswordCandidate($candidate) {
        $lastChar = ''
        $count = 1
        foreach ($char in $candidate.ToCharArray()) {
            if ($char -eq $lastChar) {
                $count++
                if ($count -gt $MaxConsecutive) {
                    return $false
                }
            }
            else {
                $count = 1
                $lastChar = $char
            }
        }
        return $true
    }

    # Generate-and-validate loop: build a candidate, reject if it violates MaxConsecutive.
    # Rejection rate is negligible for reasonable lengths and pool sizes.
    do {
        $passwordChars = @()
        if ($MoreSecure) {
            # Seed one character from each enabled class to guarantee coverage
            foreach ($class in $required) {
                $passwordChars += Get-RandomChar $class
            }
            for ($i = $passwordChars.Count; $i -lt $Length; $i++) {
                $passwordChars += Get-RandomChar $charPool
            }
            # Fisher-Yates shuffle
            for ($i = $passwordChars.Count - 1; $i -gt 0; $i--) {
                $j = Get-Random -Minimum 0 -Maximum ($i + 1)
                $tmp = $passwordChars[$i]
                $passwordChars[$i] = $passwordChars[$j]
                $passwordChars[$j] = $tmp
            }
        }
        else {
            $passwordChars = for ($i = 0; $i -lt $Length; $i++) {
                Get-RandomChar $charPool
            }
            # Sort-Object { Get-Random } is a quick-and-dirty shuffle (not perfectly
            # uniform like Fisher-Yates, but acceptable for the non-MoreSecure path)
            $passwordChars = $passwordChars | Sort-Object { Get-Random }
        }
        $password = -join $passwordChars
    } while (-not (Test-PasswordCandidate $password))

    return $password
}

function Get-NewPasswordNode {
    <#
.SYNOPSIS
    Generates random password using Node.js (Firefox logic)
.DESCRIPTION
    Utilizes node.js CLI to invoke password generator logic used by Firefox.
    Will NOT run without node.js runtime installed
.EXAMPLE
    PS C:\> Get-NewPasswordNode
    uafF7MdSYftgh4N
    Generates password of default length(15)
.EXAMPLE    
    PS C:\> Get-NewPasswordNode 8
    or
    PS C:\> Get-NewPasswordNode -Length 8
    3rBBHBcw
    Generates password of length 8
.INPUTS
    Length parameter to specify a length of the generated password (defaults to 15)
.OUTPUTS
    Password string of specified Length
.NOTES
    Firefox Password Generator logic is taken and modified from:
        https://github.com/mozilla/gecko-dev/blob/4ca7c3542cc16420efd6f7e7931241ab102484f6/toolkit/components/passwordmgr/PasswordGenerator.jsm
    upstream version is at:
        (as of 2025.6) https://github.com/mozilla/gecko-dev/blob/master/toolkit/components/passwordmgr/shared/PasswordGenerator.sys.mjs
        (previously) https://github.com/mozilla/gecko-dev/blob/master/toolkit/components/passwordmgr/PasswordGenerator.jsm
    nonexistent window.crypto workaround for node.js is borrowed from:
        https://gist.github.com/Chrischuck/aa6447c4f9b540113f85108e0681f773
    Author: jjw(@thejjw)
    Last Edit: 2021-07

    Tested with Windows Powershell. Should work with pwsh. Requires Node.js runtime installed (tested with 14.17).
#>
    param (
        $Length = 15
    )

    # Delegates to Node.js because the Firefox password generator uses Web Crypto APIs
    if (Get-Command node.exe -ErrorAction SilentlyContinue) {
        $code = @"
/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at http://mozilla.org/MPL/2.0/. */

 "use strict";

/**
 * This file is a port of a subset of Chromium's implementation from
 * https://cs.chromium.org/chromium/src/components/password_manager/core/browser/generation/password_generator.cc?l=93&rcl=a896a3ac4ea731b5ab3d2ab5bd76a139885d5c4f
 * which is Copyright 2018 The Chromium Authors. All rights reserved.
 */
 
// === Patch for Node.js v19+ compatibility ===
// Use built-in Web Crypto if available; otherwise polyfill it.
const nodeCrypto = require("crypto");
if (typeof globalThis.crypto === "undefined") {
  // Older Node (pre-v19)
  globalThis.crypto = {
    getRandomValues: (buffer) => nodeCrypto.randomFillSync(buffer),
  };
} else if (!globalThis.crypto.getRandomValues) {
  // Some environments expose crypto without getRandomValues
  globalThis.crypto.getRandomValues = (buffer) => nodeCrypto.randomFillSync(buffer);
}

const EXPORTED_SYMBOLS = ["PasswordGenerator"];

const DEFAULT_PASSWORD_LENGTH = 15;
const MAX_UINT8 = Math.pow(2, 8) - 1;
const MAX_UINT32 = Math.pow(2, 32) - 1;

// Some characters are removed due to visual similarity:
const LOWER_CASE_ALPHA = "abcdefghijkmnpqrstuvwxyz"; // no 'l' or 'o'
const UPPER_CASE_ALPHA = "ABCDEFGHJKLMNPQRSTUVWXYZ"; // no 'I' or 'O'
const DIGITS = "23456789"; // no '1' or '0'
const SPECIAL_CHARACTERS = " -~!@#$%^&*_+=`|(){}[:;\"'<>,.?]";
const ALPHANUMERIC_CHARACTERS = LOWER_CASE_ALPHA + UPPER_CASE_ALPHA + DIGITS;
const ALL_CHARACTERS = ALPHANUMERIC_CHARACTERS + SPECIAL_CHARACTERS;

const REQUIRED_CHARACTER_CLASSES = [LOWER_CASE_ALPHA, UPPER_CASE_ALPHA, DIGITS];

// Consts for different password rules
const REQUIRED = "required";
const MAX_LENGTH = "maxlength";
const MIN_LENGTH = "minlength";
const MAX_CONSECUTIVE = "max-consecutive";
const UPPER = "upper";
const LOWER = "lower";
const DIGIT = "digit";
const SPECIAL = "special";

// Default password rules
const DEFAULT_RULES = new Map();
DEFAULT_RULES.set(MIN_LENGTH, REQUIRED_CHARACTER_CLASSES.length);
DEFAULT_RULES.set(MAX_LENGTH, MAX_UINT8);
DEFAULT_RULES.set(REQUIRED, [UPPER, LOWER, DIGIT]);

this.PasswordGenerator = {
    /**
     * @param {Object} options
     * @param {number} options.length - length of the generated password if there are no rules that override the length
     * @param {Map} options.rules - map of password rules
     * @returns {string} password that was generated
     * @throws Error if `length` is invalid
     * @copyright 2018 The Chromium Authors. All rights reserved.
     * @see https://cs.chromium.org/chromium/src/components/password_manager/core/browser/generation/password_generator.cc?l=93&rcl=a896a3ac4ea731b5ab3d2ab5bd76a139885d5c4f
     */
    generatePassword({
        length = DEFAULT_PASSWORD_LENGTH,
        rules = DEFAULT_RULES,
    }) {
        rules = new Map([...DEFAULT_RULES, ...rules]);
        if (rules.get(MIN_LENGTH) > length) {
            length = rules.get(MIN_LENGTH);
        }
        if (rules.get(MAX_LENGTH) < length) {
            length = rules.get(MAX_LENGTH);
        }

        let password = "";
        let requiredClasses = [];
        let allRequiredCharacters = "";

        // Generate one character of each required class and/or required character list from the rules
        this._addRequiredClassesAndCharacters(rules, requiredClasses);

        // Generate one of each required class
        for (const charClassString of requiredClasses) {
            password +=
                charClassString[this._randomUInt8Index(charClassString.length)];
            allRequiredCharacters += charClassString;
        }

        // Now fill the rest of the password with random characters.
        while (password.length < length) {
            password +=
                allRequiredCharacters[
                this._randomUInt8Index(allRequiredCharacters.length)
                ];
        }

        // So far the password contains the minimally required characters at the
        // the beginning. Therefore, we create a random permutation.
        password = this._shuffleString(password);

        // Make sure the password passes the "max-consecutive" rule, if the rule exists
        if (rules.has(MAX_CONSECUTIVE)) {
            // Ensures that a password isn't shuffled an infinite number of times.
            const DEFAULT_NUMBER_OF_SHUFFLES = 15;
            let shuffleCount = 0;
            let consecutiveFlag = this._checkConsecutiveCharacters(
                password,
                rules.get(MAX_CONSECUTIVE)
            );
            while (!consecutiveFlag) {
                password = this._shuffleString(password);
                consecutiveFlag = this._checkConsecutiveCharacters(
                    password,
                    rules.get(MAX_CONSECUTIVE)
                );
                ++shuffleCount;
                if (shuffleCount === DEFAULT_NUMBER_OF_SHUFFLES) {
                    consecutiveFlag = true;
                }
            }
        }

        return password;
    },

    /**
     * Adds special characters and/or other required characters to the requiredCharacters array.
     * @param {Map} rules
     * @param {string[]} requiredClasses
     */
    _addRequiredClassesAndCharacters(rules, requiredClasses) {
        for (const charClass of rules.get(REQUIRED)) {
            if (charClass === UPPER) {
                requiredClasses.push(UPPER_CASE_ALPHA);
            } else if (charClass === LOWER) {
                requiredClasses.push(LOWER_CASE_ALPHA);
            } else if (charClass === DIGIT) {
                requiredClasses.push(DIGITS);
            } else if (charClass === SPECIAL) {
                requiredClasses.push(SPECIAL_CHARACTERS);
            } else {
                requiredClasses.push(charClass);
            }
        }
    },

    /**
     * @param range to generate the number in
     * @returns a random number in range [0, range).
     * @copyright 2018 The Chromium Authors. All rights reserved.
     * @see https://cs.chromium.org/chromium/src/base/rand_util.cc?l=58&rcl=648a59893e4ed5303b5c381b03ce0c75e4165617
     */
    _randomUInt8Index(range) {
        if (range > MAX_UINT8) {
            throw new Error("range cannot fit into uint8");
        }
        // We must discard random results above this number, as they would
        // make the random generator non-uniform (consider e.g. if
        // MAX_UINT64 was 7 and |range| was 5, then a result of 1 would be twice
        // as likely as a result of 3 or 4).
        // See https://en.wikipedia.org/wiki/Fisher%E2%80%93Yates_shuffle#Modulo_bias
        const MAX_ACCEPTABLE_VALUE = Math.floor(MAX_UINT8 / range) * range - 1;

        const randomValueArr = new Uint8Array(1);
        do {
            crypto.getRandomValues(randomValueArr);
        } while (randomValueArr[0] > MAX_ACCEPTABLE_VALUE);
        return randomValueArr[0] % range;
    },

    /**
     * Shuffle the order of characters in a string.
     * @param {string} str to shuffle
     * @returns {string} shuffled string
     */
    _shuffleString(str) {
        let arr = Array.from(str);
        // Generate all the random numbers that will be needed.
        const randomValues = new Uint32Array(arr.length - 1);
        crypto.getRandomValues(randomValues);

        // Fisher-Yates Shuffle
        // https://en.wikipedia.org/wiki/Fisher%E2%80%93Yates_shuffle
        for (let i = arr.length - 1; i > 0; i--) {
            const j = Math.floor((randomValues[i - 1] / MAX_UINT32) * (i + 1));
            [arr[i], arr[j]] = [arr[j], arr[i]];
        }
        return arr.join("");
    },

    /**
     * Determine the number of consecutive characters in a string.
     * This is primarily used to validate the "max-consecutive" rule
     * of a generated password.
     * @param {string} generatedPassword
     * @param {number} value the number of consecutive characters allowed
     * @return {boolean} true if the generatePassword has less than the value argument number of characters, false otherwise
     */
    _checkConsecutiveCharacters(generatedPassword, value) {
        let max = 0;
        for (let start = 0, end = 1; end < generatedPassword.length;) {
            if (generatedPassword[end] === generatedPassword[start]) {
                if (max < end - start + 1) {
                    max = end - start + 1;
                    if (max > value) {
                        return false;
                    }
                }
                end++;
            } else {
                start = end++;
            }
        }
        return true;
    },
    _getUpperCaseCharacters() {
        return UPPER_CASE_ALPHA;
    },
    _getLowerCaseCharacters() {
        return LOWER_CASE_ALPHA;
    },
    _getDigits() {
        return DIGITS;
    },
    _getSpecialCharacters() {
        return SPECIAL_CHARACTERS;
    },
};
console.log(PasswordGenerator.generatePassword({
    length: $length,
    rules: DEFAULT_RULES
}));
"@;
        $code | node.exe;
    }
    else {
        Write-Output "No Node.js runtime found. Please install one and try running the command again
 (ex: winget install OpenJS.NodeJSLTS)(visit http://nodejs.org/ for more information)";
    }
}

function Save-Download {
    <#
    .SYNOPSIS
        Given a the result of WebResponseObject, will download the file to disk without having to specify a name.
    .DESCRIPTION
        Given a the result of WebResponseObject, will download the file to disk without having to specify a name.
        original reference https://hodgkins.io/download-file-with-powershell-without-renaming
    .PARAMETER WebResponse
        A WebResponseObject from running Invoke-WebRequest2 on a file to download
    .EXAMPLE
        # Download Microsoft Edge
        $download = Invoke-WebRequest2 -Uri "https://go.microsoft.com/fwlink/?linkid=2109047&Channel=Stable&language=en&consent=1"
        $download | Save-Download 
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true, ValueFromPipeline)]
        [Microsoft.PowerShell.Commands.WebResponseObject]
        $WebResponse,

        [Parameter(Mandatory = $false)]
        [string]
        $Directory = "."
    )

    $errorMessage = "Cannot determine filename for download."

    if (!($WebResponse.Headers.ContainsKey("Content-Disposition"))) {
        Write-Error $errorMessage -ErrorAction Stop
    }

    # Parse Content-Disposition with the framework class rather than regex to handle
    # quoted filenames, charset parameters, and RFC 6266 edge cases correctly
    $content = [System.Net.Mime.ContentDisposition]::new($WebResponse.Headers["Content-Disposition"])
    
    $fileName = $content.FileName

    if (!$fileName) {
        Write-Error $errorMessage -ErrorAction Stop
    }

    if (!(Test-Path -Path $Directory)) {
        New-Item -Path $Directory -ItemType Directory
    }
    
    $fullPath = Join-Path -Path $Directory -ChildPath $fileName

    Write-Verbose "Downloading to $fullPath"

    # Write via FileStream instead of Set-Content/Out-File because the response
    # body is a raw byte array; converting to string would corrupt binary downloads
    $file = [System.IO.FileStream]::new($fullPath, [System.IO.FileMode]::Create)
    try {
        $file.Write($WebResponse.Content, 0, $WebResponse.RawContentLength)
    } finally {
        $file.Close()
    }
}

function Import-SshIdentity {
    <#
.SYNOPSIS
Installs a PEM or OpenSSH private key for the current Windows user.
.DESCRIPTION
HostName matches original SSH aliases. UserName filters remote logins. Omitted filters
mean all. Use -Interactive in a terminal for encrypted keys. Reimporting can migrate
legacy Import-SshPem blocks and consolidate adjacent, fully covered rules.
Within each contiguous group of managed rules, scoped keys precede global keys,
then applicable default paths. Comments and blank lines do not break a group.
Keep manual Host and Match sections outside groups that share default identities.
A first reimport can normalize the order of older managed rules. Normalized means
the existing identity was retained but the config was rewritten and backed up.
Reused means neither the installed key nor the configuration needed a change.
-AllowCustomConfig is required when ~/.ssh/config or the system ssh_config contains
manual IdentityFile or Include directives outside managed blocks; without it the
import fails with an explanation. It acknowledges that no implicit default
identities (~/.ssh/id_*) are added to the new rule in that case, and that included
files (incl. Match exec) may run commands when OpenSSH validates or evaluates the
configuration. Review manual directives first with Get-SshIdentity -IncludeUnmanaged.
.EXAMPLE
Import-SshIdentity .\work.pem -HostName '*.example.com' -UserName alice,bob
.EXAMPLE
Import-SshIdentity .\work.pem -AllowCustomConfig
.EXAMPLE
Import-SshIdentity .\work.pem -WhatIf
#>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory,Position=0,ValueFromPipelineByPropertyName)][Alias('FullName')][string]$Path,
        [ValidateNotNullOrEmpty()][string]$Name,
        [Alias('Host','Hosts')][ValidateNotNullOrEmpty()][string[]]$HostName,
        [ValidateNotNullOrEmpty()][string[]]$UserName,
        [switch]$Interactive,
        [switch]$AllowCustomConfig
    )
    process {
        # Terminating errors so a failed NewSshChange cannot cascade into ImportSshCopy with a null context.
        $ErrorActionPreference='Stop'
        $ctx=$_ProfileHelpers.NewSshChange((Join-Path $env:USERPROFILE '.ssh'),'Import',$PSBoundParameters)
        if ($PSCmdlet.ShouldProcess($ctx.Config,$ctx.Description)) { $_ProfileHelpers.ImportSshCopy($ctx) }
    }
}

function Get-SshIdentity {
    <#
.SYNOPSIS
Lists managed outbound SSH rules, legacy imports and unreferenced imported files.
.DESCRIPTION
-IncludeUnmanaged adds literal IdentityFile lines from the main config only.
-Verify checks file hashes and recorded defaults. Filters match supplied literal targets.
-Effective asks ssh -G for the configured identity order. This may run Match exec
commands or DNS lookups. It does not test remote login or enumerate agent keys.
.EXAMPLE
Get-SshIdentity -Verify
.EXAMPLE
Get-SshIdentity -Effective -HostName server1 -UserName alice
#>
    [CmdletBinding(DefaultParameterSetName='Inventory')]
    param(
        [Parameter(ParameterSetName='Inventory')][string]$Name,
        [Parameter(ParameterSetName='Inventory')][ValidatePattern('\A[a-f0-9-]{8,36}\z')][string]$RuleId,
        [Parameter(ParameterSetName='Inventory')][switch]$IncludeUnmanaged,
        [Parameter(ParameterSetName='Inventory')][switch]$Verify,
        [Parameter(ParameterSetName='Effective',Mandatory)][switch]$Effective,
        [Parameter(ParameterSetName='Effective',Mandatory)][Parameter(ParameterSetName='Inventory')]
        [ValidatePattern('\A[a-zA-Z0-9._:][a-zA-Z0-9._:-]*\z')][string]$HostName,
        [ValidatePattern('\A[a-zA-Z0-9._@-]+\z')][string]$UserName
    )
    $_ProfileHelpers.GetSshInventory((Join-Path $env:USERPROFILE '.ssh'), $PSBoundParameters)
}

function Set-SshIdentity {
    <#
.SYNOPSIS
Changes one managed SSH rule or renames an identity across all its rules.
.DESCRIPTION
Omitted dimensions stay unchanged. Use '*' explicitly to broaden coverage.
Use a unique RuleId prefix (at least eight characters) for multi-rule names.
-AllowCustomConfig is required when manual IdentityFile or Include directives exist
outside managed blocks; it acknowledges that OpenSSH merges those directives and
included files may run commands during validation.
.EXAMPLE
Set-SshIdentity -Name work -HostName server1 -UserName alice
.EXAMPLE
Set-SshIdentity -Name work -NewName office
#>
    [CmdletBinding(SupportsShouldProcess,DefaultParameterSetName='ByName')]
    param(
        [Parameter(Mandatory,ParameterSetName='ByName')][string]$Name,
        [Parameter(Mandatory,ParameterSetName='ById',ValueFromPipelineByPropertyName)]
        [ValidatePattern('\A[a-f0-9-]{8,36}\z')][string]$RuleId,
        [ValidateNotNullOrEmpty()][string[]]$HostName,
        [ValidateNotNullOrEmpty()][string[]]$UserName,
        [ValidateNotNullOrEmpty()][string]$NewName,
        [switch]$AllowCustomConfig
    )
    process {
        # Terminating errors so a failed NewSshChange cannot cascade into EditSshRules with a null context.
        $ErrorActionPreference='Stop'
        if ($NewName -and ($HostName -or $UserName)) { throw 'Rename separately from scope changes.' }
        $ctx=$_ProfileHelpers.NewSshChange((Join-Path $env:USERPROFILE '.ssh'),'Set',$PSBoundParameters)
        if ($PSCmdlet.ShouldProcess($ctx.Config,$ctx.Description)) { $_ProfileHelpers.EditSshRules($ctx) }
    }
}

function Remove-SshIdentity {
    <#
.SYNOPSIS
Removes one managed SSH rule by ID or all rules for a name. Keeps key files by default.
.DESCRIPTION
-DeleteKey also removes the verified installed copy if no other references are possible.
Pipe rules for only one identity at a time with -DeleteKey. Removal does not revoke
remote access or change the agent. Reimport an orphan to manage it again.
-AllowCustomConfig is required when an Include directive exists outside managed blocks;
it acknowledges that included files may execute commands during validation.
It never bypasses key deletion checks.
.EXAMPLE
Get-SshIdentity -Name work | Remove-SshIdentity -WhatIf
.EXAMPLE
Remove-SshIdentity -Name office -DeleteKey -WhatIf
#>
    [CmdletBinding(SupportsShouldProcess,ConfirmImpact='High',DefaultParameterSetName='ByName')]
    param(
        [Parameter(Mandatory,ParameterSetName='ByName')][string]$Name,
        [Parameter(Mandatory,ParameterSetName='ById',ValueFromPipelineByPropertyName)]
        [ValidatePattern('\A[a-f0-9-]{8,36}\z')][string]$RuleId,
        [switch]$DeleteKey,
        [switch]$AllowCustomConfig
    )
    # Terminating errors so a failed NewSshChange cannot cascade into EditSshRules with a null context.
    begin { $ErrorActionPreference='Stop'; $ids=@() }
    process {
        # Resolve all piped IDs for one key together before checking the last reference.
        if ($DeleteKey -and $RuleId) { $ids+=$RuleId }
        else {
            $ctx=$_ProfileHelpers.NewSshChange((Join-Path $env:USERPROFILE '.ssh'),'Remove',$PSBoundParameters)
            if ($PSCmdlet.ShouldProcess($ctx.Config,$ctx.Description)) { $_ProfileHelpers.EditSshRules($ctx) }
        }
    }
    end {
        if ($ids.Count) {
            $options=@{RuleId=$ids; DeleteKey=$true; AllowCustomConfig=$AllowCustomConfig}
            $ctx=$_ProfileHelpers.NewSshChange((Join-Path $env:USERPROFILE '.ssh'),'Remove',$options)
            if ($PSCmdlet.ShouldProcess($ctx.Config,$ctx.Description)) { $_ProfileHelpers.EditSshRules($ctx) }
        }
    }
}

function Send-SshKey {
    <#
.SYNOPSIS
    Sends public SSH key to remote Linux server (ssh-copy-id equivalent for Windows PowerShell)
.DESCRIPTION
    Sends user's SSH public key to a specified remote server's ~/.ssh/authorized_keys over SSH.
    Requires OpenSSH client tools (`ssh`, `ssh-keygen`) available in the system PATH.

.PARAMETER User
    The username to authenticate with on the remote server.

.PARAMETER Hostname
    The remote server (IP address or hostname).

.PARAMETER Port
    The SSH port number. Default is 22.

.EXAMPLE
    PS C:\> Send-SshKey -User root -Hostname 192.168.1.100
    Uploads the current user's public key to root@192.168.1.100 on port 22.

.EXAMPLE
    PS C:\> Send-SshKey -User user -Hostname example.com -Port 2222
    Uploads the public key to user@example.com using SSH over port 2222.

.INPUTS
    String parameters -User, -Hostname, and optionally -Port

.OUTPUTS
    None. Writes operation status to console.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06-17

    To make this function persist, add it to your $PROFILE:
        notepad $PROFILE
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$User,

        [Parameter(Mandatory = $true)]
        [string]$Hostname,

        [int]$Port = 22
    )
    # Prefer common public key filenames. This avoids false negatives when
    # ssh-keygen creates id_ed25519.pub (the modern default) instead of id_rsa.pub.
    $sshDir = Join-Path $env:USERPROFILE '.ssh'
    if (-not (Test-Path $sshDir)) { New-Item -ItemType Directory -Path $sshDir | Out-Null }

    $candidates = @('id_ed25519.pub', 'id_rsa.pub', 'id_ecdsa.pub', 'id_dsa.pub')
    $pubkeyPath = $null
    foreach ($name in $candidates) {
        $p = Join-Path $sshDir $name
        if (Test-Path $p) { $pubkeyPath = $p; break }
    }

    if (-not $pubkeyPath) {
        Write-Host "SSH public key not found. Generating ed25519 key now..." -ForegroundColor Yellow
        # Generate an ed25519 key non-interactively with empty passphrase so the function
        # can be used in scripts. Some shells / platforms may drop an empty "" argument
        # which causes ssh-keygen to see -N with no value. Build an explicit argument
        # array and invoke the program so the empty passphrase is passed reliably.
        $privateKey = Join-Path $sshDir 'id_ed25519'
        $pubkeyPath = "${privateKey}.pub"

        # Prefer explicit path to ssh-keygen if available (compatible with Windows PowerShell v5.1)
        $cmd = Get-Command ssh-keygen -ErrorAction SilentlyContinue
        if ($null -ne $cmd) { $sshCmd = $cmd.Source } else { $sshCmd = 'ssh-keygen' }

        $sshArgs = @('-t', 'ed25519', '-f', $privateKey, '-N', '')

        # Diagnostic output to help debug argument passing and environment
        Write-Verbose "PowerShell version: $($PSVersionTable.PSVersion)"
        Write-Verbose "Resolved sshCmd: $sshCmd"
        Write-Verbose "Resolved privateKey: $privateKey"
        Write-Verbose "sshArgs count: $($sshArgs.Count)"
        for ($i = 0; $i -lt $sshArgs.Count; $i++) {
            $arg = $sshArgs[$i]
            if ($null -eq $arg) { $len = '<null>' } else { $len = $arg.ToString().Length }
            Write-Verbose "  [$i] -> '$arg' (length=$len)"
        }
        Write-Verbose "Joined args (for logging only): $([string]::Join(' ', $sshArgs))"

        try {
            if ($sshArgs -contains '') {
                # Some Windows native binaries (including OpenSSH's ssh-keygen) can drop
                # an empty argument when invoked via PowerShell argument arrays. To ensure
                # the empty quoted string for -N is preserved, build a single quoted
                # command line and run it through cmd.exe /c which preserves "" as an
                # explicit empty-argument token.
                $cmdLine = '"' + $sshCmd + '" -t ed25519 -f "' + $privateKey + '" -N ""'
                Write-Verbose "Invoking via cmd.exe /c: $cmdLine"
                $output = & cmd.exe /c $cmdLine 2>&1
                $exit = $LASTEXITCODE
                Write-Verbose "ssh-keygen (via cmd) exit code: $exit"
                if ($output) { Write-Verbose "ssh-keygen output (via cmd):`n$([string]::Join("`n", $output))" }
                if ($exit -ne 0) {
                    Write-Warning "ssh-keygen failed (exit=$exit). See verbose output above for args and output."
                }
            }
            else {
                Write-Verbose "Invoking: $sshCmd with arg array (see above)"
                $output = & $sshCmd @sshArgs 2>&1
                $exit = $LASTEXITCODE
                Write-Verbose "ssh-keygen exit code: $exit"
                if ($output) { Write-Verbose "ssh-keygen output:`n$([string]::Join("`n", $output))" }
                if ($exit -ne 0) {
                    Write-Warning "ssh-keygen failed (exit=$exit). See verbose output above for args and output."
                }
            }
        }
        catch {
            Write-Warning "Exception while running ssh-keygen: $_"
        }
    }

    if (Test-Path $pubkeyPath) {
        Write-Host "Sending public key $pubkeyPath to ${User}@${Hostname}:${Port} ..." -ForegroundColor Cyan
        # Ensure remote .ssh exists and append the public key; set umask to keep permissions strict.
        Get-Content -Raw $pubkeyPath | ssh "$User@$Hostname" -p $Port 'mkdir -p ~/.ssh; umask 077; cat >> ~/.ssh/authorized_keys'
        Write-Host " Public key installed on $Hostname" -ForegroundColor Green
    }
    else {
        Write-Warning " Could not locate or generate SSH public key. Searched: $($candidates -join ', ')"
    }
}

function Assert-ValidUtf8File {
    <#
.SYNOPSIS
Throws unless a file is safe for the UTF-8 read/rewrite pipeline.
.DESCRIPTION
Accepts UTF-8/UTF-16 files (BOM or not) and throws on anything else, so a
rewrite can never turn undecodable bytes into mojibake. Call before reading
any file Install-SshInboundKey writes back.
.EXAMPLE
PS C:\> Assert-ValidUtf8File -LiteralPath 'C:\ProgramData\ssh\sshd_config'
Throws when the file is not valid UTF-8 and has no UTF-8/16 BOM.
.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-11
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$LiteralPath
    )

    $rawBytes = [System.IO.File]::ReadAllBytes($LiteralPath)
    $hasBom = ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) -or
        ($rawBytes.Length -ge 2 -and (($rawBytes[0] -eq 0xFF -and $rawBytes[1] -eq 0xFE) -or ($rawBytes[0] -eq 0xFE -and $rawBytes[1] -eq 0xFF)))
    if ($hasBom) { return }
    try { [void](New-Object System.Text.UTF8Encoding $false, $true).GetString($rawBytes) }
    catch { throw "$LiteralPath is not valid UTF-8; convert it to UTF-8 or ASCII first." }
}

function Test-LocalAdminMember {
    <#
.SYNOPSIS
Tests whether a SID belongs to the local Administrators group.
.DESCRIPTION
Enumerates the local Administrators group by SID (locale-proof) and compares
member SIDs. Unlike WindowsIdentity.Groups, this sees through UAC filtering,
where the Administrators SID is deny-only and missing from token groups.
Nested group membership is not resolved. Throws when enumeration fails
(fail closed): callers must not guess the key file.
.EXAMPLE
PS C:\> Test-LocalAdminMember -UserSid 'S-1-5-21-1111-2222-3333-1001'
Returns $true when that SID is a direct local Administrators member.
.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-11
#>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [string]$UserSid
    )

    try {
        $adminName = (Get-LocalGroup -SID 'S-1-5-32-544' -ErrorAction Stop).Name
        $memberSids = try { @(Get-LocalGroupMember -Group $adminName -ErrorAction Stop | ForEach-Object { $_.SID.Value }) }
            catch {
                # Get-LocalGroupMember fails (error 1789) with AzureAD/orphaned
                # members; ADSI reads raw member SIDs without resolving names.
                @(([ADSI]"WinNT://./$adminName,group").psbase.Invoke('Members') | ForEach-Object {
                    (New-Object Security.Principal.SecurityIdentifier(
                        [byte[]]$_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null), 0)).Value
                })
            }
        return $memberSids -contains $UserSid
    }
    catch { throw "Cannot determine local Administrators membership: $($_.Exception.Message)" }
}

function Test-SshServerConfig {
    <#
.SYNOPSIS
Audits local OpenSSH Server installation and key-auth readiness. Makes no changes.
.DESCRIPTION
Checks the OpenSSH.Server capability, sshd service state, inbox firewall rule
and scope (plus other rules bypassing it), sshd_config syntax and effective
settings (pubkey + password, Match overrides), the authorized-keys file(s)
sshd resolves for the current user, their ACLs, host keys, and recent
OpenSSH/Operational errors. Returns one [pscustomobject] per check (Check,
Status, Detail) with Status of Pass, Fail, Warn, or Info, and prints a
compact color summary. Failing checks rerun cleanly elevated where access
was the problem.
.EXAMPLE
PS C:\> Test-SshServerConfig
Runs the audit and returns the per-check report.
.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-11
#>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param()

    # Native stderr (sshd) becomes terminating under a caller-set Stop; Continue
    # keeps explicit -ErrorAction Stop behavior unchanged. Function-local only.
    $ErrorActionPreference = 'Continue'

    $report = @()
    $adminSid = 'S-1-5-32-544'

    # Membership (not token groups: UAC filtering hides deny-only Administrators).
    $ident = [Security.Principal.WindowsIdentity]::GetCurrent()
    $adminUnknown = $false
    try { $isAdmin = Test-LocalAdminMember -UserSid $ident.User.Value }
    catch {
        # A read-only audit must not die here: flag it and check both files below.
        $adminUnknown = $true
        $isAdmin = $false
        $report += [pscustomobject]@{ Check = 'AdminCheck'; Status = 'Warn'; Detail = "Cannot determine admin membership ($($_.Exception.Message)); auditing both key files" }
    }
    # Same rule Install-SshInboundKey uses to pick the key file.
    $expectFile = if ($isAdmin) { Join-Path $env:ProgramData 'ssh\administrators_authorized_keys' }
                  else { Join-Path $env:USERPROFILE '.ssh\authorized_keys' }

    # Capability query needs elevation on some builds (terminating when denied).
    $cap = $null
    try {
        $cap = Get-WindowsCapability -Online -ErrorAction Stop |
            Where-Object { $_.Name -like 'OpenSSH.Server*' } |
            Select-Object -First 1
    }
    catch { $cap = $null }
    if ($cap -and $cap.State -eq 'Installed') {
        $report += [pscustomobject]@{ Check = 'Capability'; Status = 'Pass'; Detail = "Installed: $($cap.Name)" }
    }
    elseif ($cap) {
        $report += [pscustomobject]@{ Check = 'Capability'; Status = 'Fail'; Detail = "State: $($cap.State); install with Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0" }
    }
    else {
        $report += [pscustomobject]@{ Check = 'Capability'; Status = 'Warn'; Detail = 'Capability query failed; rerun elevated to confirm' }
    }

    # Service.
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    if (-not $svc) {
        $report += [pscustomobject]@{ Check = 'Service'; Status = 'Fail'; Detail = 'sshd service not present' }
    }
    elseif ($svc.Status -ne 'Running') {
        $report += [pscustomobject]@{ Check = 'Service'; Status = 'Fail'; Detail = "sshd is $($svc.Status) (start mode $($svc.StartType))" }
    }
    elseif ($svc.StartType -ne 'Automatic') {
        $report += [pscustomobject]@{ Check = 'Service'; Status = 'Warn'; Detail = 'sshd running but start mode is not Automatic' }
    }
    else {
        $report += [pscustomobject]@{ Check = 'Service'; Status = 'Pass'; Detail = 'sshd running, Automatic' }
    }

    # Firewall: setup creates OpenSSH-Server-In-TCP; without it connections reset.
    $fw = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $fw) {
        $report += [pscustomobject]@{ Check = 'Firewall'; Status = 'Fail'; Detail = "Inbox rule 'OpenSSH-Server-In-TCP' missing" }
    }
    elseif ($fw.Enabled -ne 'True') {
        $report += [pscustomobject]@{ Check = 'Firewall'; Status = 'Fail'; Detail = 'Rule present but disabled' }
    }
    else {
        $report += [pscustomobject]@{ Check = 'Firewall'; Status = 'Pass'; Detail = 'Rule present and enabled' }
    }

    # Scope: which sources the inbox rule lets through. Read-only here;
    # Install-SshInboundKey -AllowedSource manages it.
    if ($fw) {
        $scopeAddrs = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $fw -ErrorAction SilentlyContinue |
            Select-Object -First 1 -ExpandProperty RemoteAddress
        if ($scopeAddrs) {
            $report += [pscustomobject]@{ Check = 'FirewallScope'; Status = 'Info'; Detail = "Inbound allowed from: $($scopeAddrs -join ', ')" }
        }
        else {
            $report += [pscustomobject]@{ Check = 'FirewallScope'; Status = 'Info'; Detail = 'Address filter unreadable' }
        }
    }

    # Other enabled inbound Allow rules covering TCP/22 bypass any -AllowedSource
    # scoping silently. Bulk-fetch filters once and join by InstanceID: per-rule
    # queries take ~40s on a typical box. Program/package/service scoping is
    # honored: only unscoped rules (or sshd-scoped ones) truly bypass. User,
    # profile, and IPsec conditions are not evaluated. Same check Install runs.
    $portByRule = @{}
    foreach ($pfAll in @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)) {
        if (-not $portByRule.ContainsKey($pfAll.InstanceID)) { $portByRule[$pfAll.InstanceID] = @() }
        $portByRule[$pfAll.InstanceID] += $pfAll
    }
    $appByRule = @{}
    foreach ($afAll in @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) {
        if (-not $appByRule.ContainsKey($afAll.InstanceID)) { $appByRule[$afAll.InstanceID] = @() }
        $appByRule[$afAll.InstanceID] += $afAll
    }
    $svcByRule = @{}
    foreach ($sfAll in @(Get-NetFirewallServiceFilter -ErrorAction SilentlyContinue)) {
        if (-not $svcByRule.ContainsKey($sfAll.InstanceID)) { $svcByRule[$sfAll.InstanceID] = @() }
        $svcByRule[$sfAll.InstanceID] += $sfAll
    }
    $bypass = $null
    if ($portByRule.Count -gt 0) {
        $bypass = @()
        foreach ($rule in @(Get-NetFirewallRule -Direction Inbound -ErrorAction SilentlyContinue |
            Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' -and $_.Name -ne 'OpenSSH-Server-In-TCP' })) {
            $hit = $false
            foreach ($pf in @($portByRule[$rule.InstanceID])) {
                if ($pf.Protocol -and $pf.Protocol -notin @('TCP', 'Any')) { continue }
                foreach ($portEntry in @($pf.LocalPort)) {
                    if ($portEntry -eq 'Any' -or $portEntry -eq '22') { $hit = $true; break }
                    if ($portEntry -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 22 -and 22 -le [int]$Matches[2]) { $hit = $true; break }
                }
                if ($hit) { break }
            }
            if ($hit) {
                # Scoped to another program/package/service: sshd traffic excluded.
                $scopeVals = @()
                foreach ($af in @($appByRule[$rule.InstanceID])) { $scopeVals += @($af.Program); $scopeVals += @($af.Package) }
                foreach ($sf in @($svcByRule[$rule.InstanceID])) { $scopeVals += @($sf.Service) }
                $scopeVals = @($scopeVals | Where-Object { $_ })
                if ($scopeVals.Count -gt 0 -and @($scopeVals | Where-Object { $_ -like '*sshd*' }).Count -eq 0) { $hit = $false }
            }
            if ($hit) { $bypass += $rule.DisplayName }
        }
    }
    if ($null -eq $bypass) {
        $report += [pscustomobject]@{ Check = 'Port22Bypass'; Status = 'Info'; Detail = 'Port filter data unavailable; bypass check skipped' }
    }
    elseif ($bypass.Count -gt 0) {
        $report += [pscustomobject]@{ Check = 'Port22Bypass'; Status = 'Warn'; Detail = "Enabled inbound rules also allowing TCP/22: $($bypass -join '; '). Check their remote scopes." }
    }
    else {
        $report += [pscustomobject]@{ Check = 'Port22Bypass'; Status = 'Pass'; Detail = 'No other enabled inbound rules allow TCP/22' }
    }

    # Config syntax + effective settings.
    $sshdConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
    # Inbox binary first: a stray sshd.exe earlier on PATH must not win.
    # Fall back to PATH for non-inbox installs; sshd -t validates either way.
    $sshdSource = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
    if (-not (Test-Path -LiteralPath $sshdSource -PathType Leaf)) {
        $sshdSource = Get-Command sshd -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
    }
    if (-not (Test-Path -LiteralPath $sshdConfig -PathType Leaf)) {
        $report += [pscustomobject]@{ Check = 'Config'; Status = 'Fail'; Detail = "Missing: $sshdConfig (sshd writes a default on first start)" }
    }
    elseif (-not $sshdSource) {
        $report += [pscustomobject]@{ Check = 'Config'; Status = 'Warn'; Detail = 'Config present but no sshd.exe found; cannot validate' }
    }
    else {
        & $sshdSource -t 2>$null
        if ($LASTEXITCODE -ne 0) {
            # Ambiguous without elevation (unreadable files fail the same way
            # as a broken config), so Warn with an action instead of Fail.
            $report += [pscustomobject]@{ Check = 'Config'; Status = 'Warn'; Detail = "sshd -t exit=$LASTEXITCODE; rerun elevated to confirm" }
        }
        else {
            $report += [pscustomobject]@{ Check = 'Config'; Status = 'Pass'; Detail = 'sshd -t clean' }
            $effMap = @{}
            foreach ($line in @( & $sshdSource -T 2>$null )) {
                $kv = $line -split ' ', 2
                if ($kv.Count -eq 2) { $effMap[$kv[0].ToLower()] = $kv[1] }
            }
            if ($effMap.Count -eq 0) {
                $report += [pscustomobject]@{ Check = 'PubkeyAuth'; Status = 'Warn'; Detail = 'sshd -T produced no output' }
            }
            elseif ($effMap['pubkeyauthentication'] -eq 'yes') {
                $report += [pscustomobject]@{ Check = 'PubkeyAuth'; Status = 'Pass'; Detail = "pubkeyauthentication yes, port $($effMap['port'])" }
            }
            else {
                $report += [pscustomobject]@{ Check = 'PubkeyAuth'; Status = 'Fail'; Detail = "pubkeyauthentication $($effMap['pubkeyauthentication'])" }
            }
            if ($effMap['passwordauthentication'] -eq 'no') {
                $report += [pscustomobject]@{ Check = 'PasswordAuth'; Status = 'Pass'; Detail = 'passwordauthentication no' }
            }
            else {
                $report += [pscustomobject]@{ Check = 'PasswordAuth'; Status = 'Warn'; Detail = "passwordauthentication $($effMap['passwordauthentication']); Install-SshInboundKey disables it by default" }
            }
        }
        # Resolve the file sshd would actually use for the current user. -T
        # alone never applies Match blocks; -C user=,addr=,host= does. Admins
        # silently ignore the user file when this resolves elsewhere.
        $connSpec = 'user={0},addr=127.0.0.1,host=localhost' -f $env:USERNAME
        # -T can print several space-separated paths; __PROGRAMDATA__ may come
        # through literally; relative paths expand against the profile.
        $resolvedFiles = @( & $sshdSource -T -C $connSpec 2>$null |
            Where-Object { $_ -match '^authorizedkeysfile ' } |
            ForEach-Object { ($_ -replace '^authorizedkeysfile ', '') -split '\s+' } |
            ForEach-Object {
                $p = (($_ -replace '__PROGRAMDATA__', $env:ProgramData) -replace '%h', $env:USERPROFILE) -replace '%u', $env:USERNAME
                if (-not [System.IO.Path]::IsPathRooted($p)) { $p = Join-Path $env:USERPROFILE ($p -replace '/', '\') }
                else { $p = $p -replace '/', '\' }
                $p
            })
        if ($adminUnknown) {
            $report += [pscustomobject]@{ Check = 'KeyFilePath'; Status = 'Info'; Detail = "sshd resolves $env:USERNAME to $($resolvedFiles -join ', ') (membership unknown)" }
        }
        elseif (@($resolvedFiles | Where-Object { $_ -ieq $expectFile }).Count -gt 0) {
            $report += [pscustomobject]@{ Check = 'KeyFilePath'; Status = 'Pass'; Detail = "sshd resolves $env:USERNAME to $expectFile" }
        }
        elseif ($resolvedFiles.Count -gt 0) {
            $report += [pscustomobject]@{ Check = 'KeyFilePath'; Status = 'Warn'; Detail = "sshd resolves $env:USERNAME to $($resolvedFiles -join ', '), expected $expectFile" }
        }
        else {
            $report += [pscustomobject]@{ Check = 'KeyFilePath'; Status = 'Warn'; Detail = 'Could not resolve effective AuthorizedKeysFile (sshd -T -C failed)' }
        }
        # A Match block re-enabling passwords overrides the global no for
        # matched connections; -T without -C never shows it. Warn only.
        $cfgAll = @([System.IO.File]::ReadAllLines($sshdConfig))
        $inMatchBlock = $false
        $matchPwYes = @()
        for ($n = 0; $n -lt $cfgAll.Count; $n++) {
            if ($cfgAll[$n] -match '(?i)^\s*Match(\s|$)') { $inMatchBlock = $true; continue }
            if ($inMatchBlock -and $cfgAll[$n] -match '(?i)^\s*PasswordAuthentication\s+yes\b') { $matchPwYes += ($n + 1) }
        }
        if ($matchPwYes.Count -gt 0) {
            $report += [pscustomobject]@{ Check = 'MatchPassword'; Status = 'Warn'; Detail = "Match block(s) re-enable passwords (line $($matchPwYes -join ',')); global 'no' does not cover them" }
        }
    }

    # Host keys: sshd generates them on first start when absent.
    $hostKeys = @(Get-ChildItem -Path (Join-Path $env:ProgramData 'ssh\ssh_host_*_key') -File -ErrorAction SilentlyContinue)
    if ($hostKeys.Count -gt 0) {
        $report += [pscustomobject]@{ Check = 'HostKeys'; Status = 'Pass'; Detail = "$($hostKeys.Count) host key(s) present" }
    }
    else {
        $report += [pscustomobject]@{ Check = 'HostKeys'; Status = 'Warn'; Detail = 'No host keys; sshd generates them on first start' }
    }

    # Key file presence + ACLs, per effective file (both when membership unknown).
    $keyFileTargets = @()
    if ($adminUnknown) {
        $keyFileTargets += [pscustomobject]@{ Path = Join-Path $env:USERPROFILE '.ssh\authorized_keys'; Check = 'KeyFileUser'; IsAdminFile = $false }
        $keyFileTargets += [pscustomobject]@{ Path = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'; Check = 'KeyFileAdmin'; IsAdminFile = $true }
    }
    else {
        $keyFileTargets += [pscustomobject]@{ Path = $expectFile; Check = 'KeyFile'; IsAdminFile = $isAdmin }
    }
    foreach ($kft in $keyFileTargets) {
        if (-not (Test-Path -LiteralPath $kft.Path -PathType Leaf)) {
            $report += [pscustomobject]@{ Check = $kft.Check; Status = 'Info'; Detail = "No key file yet: $($kft.Path)" }
            continue
        }
        $acl = $null
        try { $acl = Get-Acl -LiteralPath $kft.Path -ErrorAction Stop }
        catch { $report += [pscustomobject]@{ Check = $kft.Check; Status = 'Warn'; Detail = "$($kft.Path) unreadable; rerun elevated" } }
        if ($acl) {
            $allowed = @('S-1-5-18', $adminSid)
            if (-not $kft.IsAdminFile) { $allowed += $ident.User.Value }
            $offenders = @( $acl.Access | ForEach-Object {
                try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
                catch { 'unresolvable' }
            } | Where-Object { $allowed -notcontains $_ } | Sort-Object -Unique )
            # Owner matters too: admins file must belong to SYSTEM/Administrators,
            # user file to the user. Mirrors what Install-SshInboundKey enforces.
            $ownerSid = $null
            try { $ownerSid = (New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { $ownerSid = $null }
            $wantOwner = if ($kft.IsAdminFile) { @('S-1-5-18', $adminSid) } else { @($ident.User.Value) }
            $ownerBad = -not $ownerSid -or $wantOwner -notcontains $ownerSid
            $keyCount = @( [System.IO.File]::ReadAllLines($kft.Path) |
                Where-Object { $_.TrimStart() -notlike '#*' -and $_ -match '(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-\S+)\s+[A-Za-z0-9+/]{20,}' } ).Count
            $keyIssues = @()
            if ($offenders.Count -gt 0) { $keyIssues += "reachable by $($offenders -join ', ')" }
            if ($ownerBad) { $keyIssues += "owned by $($acl.Owner)" }
            if ($keyIssues.Count -gt 0) {
                $report += [pscustomobject]@{ Check = $kft.Check; Status = 'Fail'; Detail = "$($kft.Path) $($keyIssues -join '; ')" }
            }
            else {
                $report += [pscustomobject]@{ Check = $kft.Check; Status = 'Pass'; Detail = "$($kft.Path) ACL clean, $keyCount key(s)" }
            }
        }
    }

    # Recent sshd errors are the fastest pointer at auth failures.
    try {
        $errs = @(Get-WinEvent -FilterHashtable @{ LogName = 'OpenSSH/Operational'; Level = 2 } -MaxEvents 3 -ErrorAction Stop)
        if ($errs.Count -eq 0) {
            $report += [pscustomobject]@{ Check = 'EventLog'; Status = 'Pass'; Detail = 'No recent OpenSSH/Operational errors' }
        }
        else {
            $firstLine = if ($errs[0].Message) { $errs[0].Message.Split("`n")[0] } else { 'see event log' }
            $report += [pscustomobject]@{ Check = 'EventLog'; Status = 'Warn'; Detail = "$($errs.Count) recent error(s); newest: $firstLine" }
        }
    }
    catch {
        $report += [pscustomobject]@{ Check = 'EventLog'; Status = 'Info'; Detail = 'OpenSSH/Operational log unreadable (no sshd yet or access denied)' }
    }

    $color = @{ Pass = 'Green'; Fail = 'Red'; Warn = 'Yellow'; Info = 'Gray' }
    foreach ($row in $report) {
        Write-Host ('[{0}] {1}: {2}' -f $row.Status.ToUpper(), $row.Check, $row.Detail) -ForegroundColor $color[$row.Status]
    }
    return $report
}

function Install-SshInboundKey {
    <#
.SYNOPSIS
Installs a public SSH key for inbound key auth on this Windows machine.
.DESCRIPTION
Runs ON the target machine (e.g. over RDP). Installs and starts OpenSSH
Server when needed (one confirmation prompt, Y default, skipped when
everything is already configured), writes the given public key to the file
sshd actually reads -- C:\ProgramData\ssh\administrators_authorized_keys
for local admins, %USERPROFILE%\.ssh\authorized_keys otherwise -- repairs the
file ACLs to what sshd enforces, disables password auth by default, and
optionally scopes the inbox firewall rule to source subnets (-AllowedSource).
Keys already present are skipped. Requires elevation. All writes honor -WhatIf.
.PARAMETER PublicKeyText
One OpenSSH public key line (ssh-ed25519 AAAA... [comment]).
.PARAMETER PublicKeyFile
Path to a .pub file holding the key. The private key half never leaves the client.
.PARAMETER User
Local target user. Defaults to the current user. Other users need elevation.
.PARAMETER Force
Skips confirmation prompts (sshd setup, risky password-on-open-scope combo).
For non-interactive use; you accept what the prompts describe.
.PARAMETER AllowedSource
One or more sources allowed through the inbox firewall rule: IPv4/IPv6
addresses (203.0.113.7, fd00::1), CIDR subnets (192.168.10.0/24), or the
case-insensitive keywords 'Tailscale' (= 100.64.0.0/10 plus
fd7a:115c:a1e0::/48) and 'Any' (reset the rule to open). Omit to leave
the rule scope untouched.
.PARAMETER AllowPasswordAuth
Keeps password auth explicitly enabled. Without it, PasswordAuthentication is
set to no (previous config backed up to sshd_config.bak) and sshd restarts.
Keep this session open and verify key login in a NEW session first. Kerberos (GSSAPI)
logins are unaffected either way.
.EXAMPLE
PS C:\> Install-SshInboundKey -PublicKeyText 'ssh-ed25519 AAAA... me@pc'
Installs one key for the current user; ensures sshd with confirmation.
.EXAMPLE
PS C:\> Install-SshInboundKey -PublicKeyFile C:\temp\id_rsa_p202611.pub -User svcacct
Installs a key file for another local user.
.EXAMPLE
PS C:\> Install-SshInboundKey -PublicKeyFile C:\temp\id_rsa_p202611.pub -AllowedSource '192.168.10.0/24', 'Tailscale'
Installs a key, ensures sshd, allows only LAN + Tailscale sources, disables password auth.
.EXAMPLE
PS C:\> Install-SshInboundKey -PublicKeyText 'ssh-ed25519 AAAA...' -AllowPasswordAuth
Installs a key while explicitly keeping password auth enabled.
.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-11
#>
    [CmdletBinding(SupportsShouldProcess = $true, DefaultParameterSetName = 'Text')]
    param(
        [Parameter(Mandatory = $true, Position = 0, ParameterSetName = 'Text')]
        [string]$PublicKeyText,

        [Parameter(Mandatory = $true, ParameterSetName = 'File')]
        [string]$PublicKeyFile,

        [string]$User = $env:USERNAME,

        [switch]$Force,

        [string[]]$AllowedSource,

        [switch]$AllowPasswordAuth
    )

    # Native stderr (icacls, sshd) becomes terminating under a caller-set Stop;
    # Continue keeps explicit -ErrorAction Stop behavior unchanged. Function-local.
    $ErrorActionPreference = 'Continue'

    # Load + validate the key before touching anything.
    $keyLine = if ($PSCmdlet.ParameterSetName -eq 'File') {
        if (-not (Test-Path -LiteralPath $PublicKeyFile -PathType Leaf)) { throw "Public key file not found: $PublicKeyFile" }
        $pubRaw = Get-Content -Raw -LiteralPath $PublicKeyFile
        if (-not $pubRaw) { throw "Public key file is empty: $PublicKeyFile" }
        $pubRaw.Trim()
    }
    else { $PublicKeyText.Trim() }
    if ($keyLine -match 'PRIVATE KEY') { throw 'Refusing to install private key material; pass the .pub line.' }
    if ($keyLine -match '\r|\n') { throw 'Expected a single key line.' }
    # Named groups: inner alternations make numbered indexes unreadable here.
    $keyMatch = [regex]::Match($keyLine, '^(?<type>ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)(@\S+)?) (?<blob>[A-Za-z0-9+/]+={0,2})( .*)?$')
    if (-not $keyMatch.Success) { throw 'Not a recognized OpenSSH public key line.' }
    try { $blobBytes = [Convert]::FromBase64String($keyMatch.Groups['blob'].Value) }
    catch { throw 'Key blob is not valid base64.' }
    # The blob embeds its own type string; require it to match the declared
    # type (sans @suffix), or sshd silently ignores the line.
    if ($blobBytes.Length -lt 4) { throw 'Key blob is too short to contain a type.' }
    $innerLen = ([int]$blobBytes[0] -shl 24) -bor ([int]$blobBytes[1] -shl 16) -bor ([int]$blobBytes[2] -shl 8) -bor [int]$blobBytes[3]
    if ($innerLen -le 0 -or (4 + $innerLen) -gt $blobBytes.Length) { throw 'Key blob is malformed.' }
    $innerType = [System.Text.Encoding]::ASCII.GetString($blobBytes, 4, $innerLen)
    $declaredBase = ($keyMatch.Groups['type'].Value -split '@')[0]
    $innerBase = ($innerType -split '@')[0]
    if ($innerBase -ne $declaredBase) { throw "Key type '$declaredBase' does not match blob type '$innerBase'." }
    # Type + blob without comment: the dedupe key.
    $keyId = '{0} {1}' -f $keyMatch.Groups['type'].Value, $keyMatch.Groups['blob'].Value
    # Validate source scopes early; unrecognized values fail closed. Keywords
    # are case-insensitive: 'Any' resets the rule to open and wins over any
    # accompanying entries, 'Tailscale' expands to the v4 CGNAT + v6 ULA ranges.
    # The null filter guards explicit @($null); omitted $null never iterates.
    $scopeList = @()
    foreach ($entry in @($AllowedSource | Where-Object { $_ })) {
        $token = $entry.Trim()
        if ($token -ieq 'Any') { $scopeList = @('Any'); break }
        if ($token -ieq 'Tailscale') { $scopeList += '100.64.0.0/10'; $scopeList += 'fd7a:115c:a1e0::/48'; continue }
        if ($token.Contains(':')) {
            # IPv6 address or CIDR. TryParse covers every compressed form;
            # only bit-count masks are accepted, like the IPv4 branch.
            $addrPart = $token
            $maskPart = $null
            $slashAt = $token.LastIndexOf('/')
            if ($slashAt -ge 0) {
                $addrPart = $token.Substring(0, $slashAt)
                $maskPart = $token.Substring($slashAt + 1)
            }
            $ip6 = $null
            if (-not [System.Net.IPAddress]::TryParse($addrPart, [ref]$ip6) -or
                $ip6.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                throw "Not a valid IPv6 address or CIDR subnet: $entry"
            }
            if ($maskPart -ne $null) {
                $maskNum = 0
                if ($maskPart -notmatch '^\d+$' -or -not [int]::TryParse($maskPart, [ref]$maskNum) -or $maskNum -gt 128) {
                    throw "IPv6 CIDR mask out of range 0-128: $entry"
                }
            }
        }
        else {
            $scopeMatch = [regex]::Match($token, '^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(/(\d{1,2}))?$')
            if (-not $scopeMatch.Success) { throw "Not an IP address, CIDR subnet, 'Any', or 'Tailscale': $entry" }
            $octetsOk = $true
            foreach ($g in 1..4) { if ([int]$scopeMatch.Groups[$g].Value -gt 255) { $octetsOk = $false } }
            if (-not $octetsOk) { throw "IPv4 octet out of range 0-255: $entry" }
            if ($scopeMatch.Groups[6].Success -and [int]$scopeMatch.Groups[6].Value -gt 32) { throw "CIDR mask out of range 0-32: $entry" }
        }
        $scopeList += $token
    }
    $scopeList = @($scopeList | Select-Object -Unique)

    # Resolve the target user: SID, profile path, admin membership. SID-based
    # so non-English group names cannot break the lookup.
    try {
        $userSid = (New-Object Security.Principal.NTAccount($User)).Translate([Security.Principal.SecurityIdentifier]).Value
    }
    catch { throw "Cannot resolve user '$User': $($_.Exception.Message)" }
    $isSelf = $User -ieq $env:USERNAME
    if ($isSelf) {
        $isAdmin = Test-LocalAdminMember -UserSid ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
        $profilePath = $env:USERPROFILE
    }
    else {
        $isAdmin = Test-LocalAdminMember -UserSid $userSid
        $profilePath = Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
            Where-Object { $_.SID -eq $userSid -and -not $_.Special } |
            Select-Object -First 1 -ExpandProperty LocalPath
        if (-not $profilePath) { throw "No local profile found for '$User'; they must sign in once first." }
    }

    # Y/N prompter shared by both confirmations. Callers skip it under -Force
    # and -WhatIf; non-interactive shells fail fast instead of hanging.
    $askYesNo = {
        param($Question, $DefaultYes)
        if (-not [Environment]::UserInteractive) { throw "Cannot prompt ($Question); rerun with -Force for non-interactive use." }
        $hint = if ($DefaultYes) { '[Y/n]' } else { '[y/N]' }
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $answer = Read-Host "$Question $hint"
            if ($answer -match '^\s*$') { return $DefaultYes }
            if ($answer -match '^\s*y(es)?\s*$') { return $true }
            if ($answer -match '^\s*no?\s*$') { return $false }
        }
        throw 'Aborted: no valid Y/N answer after 3 tries.'
    }

    # Every run now touches server posture (PasswordAuthentication + restart),
    # so elevation is unconditional. Test-SshServerConfig stays the read path.
    if (-not (Test-IsAdministrator)) {
        throw 'Run from an elevated PowerShell: Install-SshInboundKey manages sshd configuration.'
    }

    # Server ensure, by default. Reasons are computed first; the prompt fires
    # only when something is actually missing. Each fix stays ShouldProcess-gated.
    # Rollback: any failure below stops a service WE started, then re-raises.
    # break in trap stops the scope and propagates; without it errors resume.
    # Created-disabled rules need no rollback (closed is safe).
    $serviceWasStarted = $false
    $ruleWasCreated = $false
    $ruleWasDisabled = $false
    $ruleClosedThisRun = $false
    trap {
        if ($serviceWasStarted) { Stop-Service sshd -ErrorAction SilentlyContinue }
        if ($ruleClosedThisRun) {
            Write-Warning "Inbound firewall rule left disabled after failure. Re-enable with: Enable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP'."
        }
        break
    }

    $ensureReasons = @()
    try {
        $cap = Get-WindowsCapability -Online -ErrorAction Stop |
            Where-Object { $_.Name -like 'OpenSSH.Server*' } |
            Select-Object -First 1
        $capState = if ($cap) { $cap.State } else { 'NotPresent' }
        $capName = if ($cap) { $cap.Name } else { 'OpenSSH.Server~~~~0.0.1.0' }
    }
    catch {
        if ($WhatIfPreference) { $capState = 'Unknown'; $capName = 'OpenSSH.Server~~~~0.0.1.0' }
        else { throw "Cannot query Windows capabilities: $($_.Exception.Message)" }
    }
    $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
    $fw = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Select-Object -First 1
    $ruleWasDisabled = ($null -ne $fw) -and ($fw.Enabled -ne 'True')
    # A present service with missing capability means a non-inbox install (MSI,
    # winget); respect it instead of installing the inbox build over it.
    if ($capState -ne 'Installed' -and -not $svc) { $ensureReasons += "OpenSSH.Server capability: $capState" }
    if (-not $svc) { $ensureReasons += 'sshd service not present' }
    else {
        if ($svc.StartType -ne 'Automatic') { $ensureReasons += "sshd start mode is $($svc.StartType)" }
        if ($svc.Status -ne 'Running') { $ensureReasons += "sshd is $($svc.Status)" }
    }
    if (-not $fw) { $ensureReasons += "Firewall rule 'OpenSSH-Server-In-TCP' missing" }
    elseif ($fw.Enabled -ne 'True') { $ensureReasons += 'Firewall rule present but disabled' }
    if ($ensureReasons.Count -gt 0 -and -not $Force -and -not $WhatIfPreference) {
        Write-Host 'sshd setup needed:' -ForegroundColor Yellow
        foreach ($reason in $ensureReasons) { Write-Host "  - $reason" -ForegroundColor Yellow }
        Write-Host 'The firewall opens only after the key and password steps succeed.' -ForegroundColor Gray
        if (-not (& $askYesNo 'Enable and start sshd now?' $true)) {
            throw 'Aborted: sshd setup declined.'
        }
    }
    $serverChanged = $false
    if (($capState -ne 'Installed') -and (-not $svc) -and
        $PSCmdlet.ShouldProcess('OpenSSH.Server', 'Install Windows capability')) {
        Add-WindowsCapability -Online -Name $capName -ErrorAction Stop | Out-Null
        $serverChanged = $true
        # Fresh state: the install creates the service (Manual) and the rule.
        $svc = Get-Service -Name sshd -ErrorAction SilentlyContinue
        $fw = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Select-Object -First 1
        # Setup leaves the rule open; close it until hardening completes.
        if ($fw -and $fw.Enabled -eq 'True' -and $PSCmdlet.ShouldProcess('OpenSSH-Server-In-TCP', 'Disable inbound firewall rule until hardening completes')) {
            Disable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction Stop
            $ruleWasCreated = $true
            $ruleClosedThisRun = $true
        }
    }
    if ($svc -and $svc.StartType -ne 'Automatic' -and
        $PSCmdlet.ShouldProcess('sshd', 'Set startup type Automatic')) {
        Set-Service -Name sshd -StartupType Automatic -ErrorAction Stop
        $serverChanged = $true
    }
    # A pre-enabled rule would expose stock sshd from the moment it starts;
    # close it first (reopened at the end like other deferred enables).
    if ((-not $svc -or $svc.Status -ne 'Running') -and $fw -and $fw.Enabled -eq 'True' -and
        $PSCmdlet.ShouldProcess('OpenSSH-Server-In-TCP', 'Disable inbound firewall rule until hardening completes')) {
        Disable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction Stop
        $ruleWasDisabled = $true
        $ruleClosedThisRun = $true
    }
    if ((-not $svc -or $svc.Status -ne 'Running') -and
        $PSCmdlet.ShouldProcess('sshd', 'Start service')) {
        Start-Service sshd -ErrorAction Stop
        $serverChanged = $true
        $serviceWasStarted = $true
    }
    if (-not $fw -and $PSCmdlet.ShouldProcess('OpenSSH-Server-In-TCP', 'Create inbound firewall rule (disabled until hardening completes)')) {
        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' -Enabled False -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -ErrorAction Stop | Out-Null
        $serverChanged = $true
        $ruleWasCreated = $true
    }
    # Pre-existing rules are enabled at the end, never mid-run.

    # Scope the inbox rule to the given sources. Runs after ensure, so the rule
    # exists unless its creation was declined; that stays an explicit error.
    $scopeApplied = $false
    if ($scopeList.Count -gt 0) {
        $scopeRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $scopeRule) { throw "No 'OpenSSH-Server-In-TCP' rule to scope; its creation must have been declined." }
        if ($PSCmdlet.ShouldProcess('OpenSSH-Server-In-TCP', "Scope remote addresses to $($scopeList -join ', ')")) {
            Set-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -RemoteAddress $scopeList -ErrorAction Stop
            $scopeApplied = $true
        }
        # Other enabled inbound Allow rules covering TCP/22 bypass this scope.
        # Bulk-fetch filters once and join by InstanceID: per-rule queries take
        # ~40s on a typical box. Program/package/service scoping is honored:
        # only unscoped rules (or sshd-scoped ones) truly bypass. Same check Test runs.
        $portByRule = @{}
        foreach ($pfAll in @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)) {
            if (-not $portByRule.ContainsKey($pfAll.InstanceID)) { $portByRule[$pfAll.InstanceID] = @() }
            $portByRule[$pfAll.InstanceID] += $pfAll
        }
        $appByRule = @{}
        foreach ($afAll in @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) {
            if (-not $appByRule.ContainsKey($afAll.InstanceID)) { $appByRule[$afAll.InstanceID] = @() }
            $appByRule[$afAll.InstanceID] += $afAll
        }
        $svcByRule = @{}
        foreach ($sfAll in @(Get-NetFirewallServiceFilter -ErrorAction SilentlyContinue)) {
            if (-not $svcByRule.ContainsKey($sfAll.InstanceID)) { $svcByRule[$sfAll.InstanceID] = @() }
            $svcByRule[$sfAll.InstanceID] += $sfAll
        }
        if ($portByRule.Count -gt 0) {
            $bypass = @()
            foreach ($rule in @(Get-NetFirewallRule -Direction Inbound -ErrorAction SilentlyContinue |
                Where-Object { $_.Enabled -eq 'True' -and $_.Action -eq 'Allow' -and $_.Name -ne 'OpenSSH-Server-In-TCP' })) {
                $hit = $false
                foreach ($pf in @($portByRule[$rule.InstanceID])) {
                    if ($pf.Protocol -and $pf.Protocol -notin @('TCP', 'Any')) { continue }
                    foreach ($portEntry in @($pf.LocalPort)) {
                        if ($portEntry -eq 'Any' -or $portEntry -eq '22') { $hit = $true; break }
                        if ($portEntry -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 22 -and 22 -le [int]$Matches[2]) { $hit = $true; break }
                    }
                    if ($hit) { break }
                }
                if ($hit) {
                    # Scoped to another program/package/service: sshd traffic excluded.
                    $scopeVals = @()
                    foreach ($af in @($appByRule[$rule.InstanceID])) { $scopeVals += @($af.Program); $scopeVals += @($af.Package) }
                    foreach ($sf in @($svcByRule[$rule.InstanceID])) { $scopeVals += @($sf.Service) }
                    $scopeVals = @($scopeVals | Where-Object { $_ })
                    if ($scopeVals.Count -gt 0 -and @($scopeVals | Where-Object { $_ -like '*sshd*' }).Count -eq 0) { $hit = $false }
                }
                if ($hit) { $bypass += $rule.DisplayName }
            }
            if ($bypass.Count -gt 0) {
                Write-Warning "Firewall scoping is bypassed by other enabled inbound rules allowing TCP/22: $($bypass -join '; '). Check their remote scopes."
            }
        }
    }

    # Pick the file sshd reads; admins silently ignore the user file.
    $keyFile = if ($isAdmin) { Join-Path $env:ProgramData 'ssh\administrators_authorized_keys' }
               else { Join-Path $profilePath '.ssh\authorized_keys' }
    $keyDir = Split-Path -Parent $keyFile
    $assertNoReparse = {
        # Another user's profile is attacker-controlled: refuse reparse points
        # so the elevated write/ACL repair cannot be redirected (e.g. junctions).
        # Re-checked before each link-following write below: this narrows the
        # swap window but is still check-then-use, not an atomic guard.
        foreach ($p in @($keyDir, $keyFile)) {
            if ((Test-Path -LiteralPath $p) -and (((Get-Item -LiteralPath $p -Force).Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
                throw "Refusing to use ${p}: reparse point (possible link attack); clean it manually."
            }
        }
    }
    if (-not $isSelf) { & $assertNoReparse }
    if (-not (Test-Path -LiteralPath $keyDir) -and $PSCmdlet.ShouldProcess($keyDir, 'Create directory')) {
        New-Item -ItemType Directory -Path $keyDir -Force -ErrorAction Stop | Out-Null
    }
    $existing = @()
    if (Test-Path -LiteralPath $keyFile -PathType Leaf) {
        Assert-ValidUtf8File -LiteralPath $keyFile
        $existing = @([System.IO.File]::ReadAllLines($keyFile) | Where-Object { $_ -match '\S' })
    }
    $keyTypeOnly = ($keyId -split ' ', 2)[0]
    $dedupeHits = @($existing | Where-Object { $_.TrimStart() -notlike '#*' } | ForEach-Object {
        $m = [regex]::Match($_, '^(?:.*?\s)?(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-\S+)\s+([A-Za-z0-9+/]{20,}={0,2})')
        if ($m.Success -and ('{0} {1}' -f $m.Groups[1].Value, $m.Groups[2].Value) -eq $keyId) { $_ }
    })
    $alreadyThere = $dedupeHits.Count -gt 0
    $optionsHit = @($dedupeHits | Where-Object { $_.TrimStart() -notmatch ('^' + [regex]::Escape($keyTypeOnly) + '\s') })
    if ($optionsHit.Count -gt 0) {
        Write-Warning "Installed key matches existing line(s) with SSH options; verify access works from your client: $($optionsHit -join '; ')"
    }
    $added = $false
    if ($alreadyThere) {
        Write-Host "Key already present in $keyFile" -ForegroundColor Gray
    }
    elseif ($PSCmdlet.ShouldProcess($keyFile, "Append public key for $User")) {
        # Rewrite whole-file as UTF-8 without BOM: appending bytes to a UTF-16
        # file (e.g. created with >>) would corrupt every key in it.
        $utf8NoBom = New-Object System.Text.UTF8Encoding $false
        if (-not $isSelf) { & $assertNoReparse }
        [System.IO.File]::WriteAllLines($keyFile, [string[]](@($existing) + @($keyLine)), $utf8NoBom)
        $added = $true
    }
    if ($added -and -not (Select-String -LiteralPath $keyFile -Pattern $keyMatch.Groups['blob'].Value -SimpleMatch -Quiet)) {
        throw "Write verification failed: key blob not found in $keyFile"
    }

    # Repair ACLs to what sshd enforces (Win32-OpenSSH wiki: Security
    # protection of various files). SID form keeps this locale-proof.
    if (-not (Test-Path -LiteralPath $keyFile -PathType Leaf)) {
        # Fresh file under -WhatIf (or a declined confirm): nothing to repair yet.
        if ($PSCmdlet.ShouldProcess($keyFile, 'Set authorized_keys ACLs')) { }
    }
    elseif ($isAdmin) {
        if ($PSCmdlet.ShouldProcess($keyFile, 'Reset ACLs to SYSTEM + Administrators')) {
            if (-not $isSelf) { & $assertNoReparse }
            & icacls.exe $keyFile /inheritance:r /grant:r '*S-1-5-18:F' /grant:r '*S-1-5-32-544:F' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls failed (exit=$LASTEXITCODE) on $keyFile" }
            # /grant:r keeps other explicit ACEs; strip them like the user branch.
            $adminLeft = @( (Get-Acl -LiteralPath $keyFile).Access | ForEach-Object {
                try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
                catch { 'unresolvable' }
            } | Where-Object { @('S-1-5-18', 'S-1-5-32-544') -notcontains $_ } | Sort-Object -Unique )
            if ($adminLeft -contains 'unresolvable') { throw "Cannot repair ACEs sshd may reject (unresolvable trustees); reset manually and rerun: icacls '$keyFile' /reset" }
            foreach ($sid in ($adminLeft | Where-Object { $_ -ne 'unresolvable' })) {
                if (-not $isSelf) { & $assertNoReparse }
                & icacls.exe $keyFile /remove ('*' + $sid) | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "icacls failed (exit=$LASTEXITCODE) on $keyFile" }
            }
            $adminOwner = $null
            try { $adminOwner = (New-Object Security.Principal.NTAccount((Get-Acl -LiteralPath $keyFile).Owner)).Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { $adminOwner = $null }
            if (-not $adminOwner -or @('S-1-5-18', 'S-1-5-32-544') -notcontains $adminOwner) {
                if (-not $isSelf) { & $assertNoReparse }
                & icacls.exe $keyFile /setowner '*S-1-5-18' | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "icacls failed (exit=$LASTEXITCODE) on $keyFile" }
            }
        }
    }
    else {
        # User file: SYSTEM/Administrators/owner only, strip any other user.
        # Grants ride with /inheritance:r: without them the file would keep no
        # ACEs at all (fresh files only have inherited ones).
        $allowedSids = @('S-1-5-18', 'S-1-5-32-544', $userSid)
        $acl = Get-Acl -LiteralPath $keyFile
        $offenders = @( $acl.Access | ForEach-Object {
            try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
            catch { 'unresolvable' }
        } | Where-Object { $allowedSids -notcontains $_ } | Sort-Object -Unique )
        $ownerOk = $false
        try { $ownerOk = (New-Object Security.Principal.NTAccount($acl.Owner)).Translate([Security.Principal.SecurityIdentifier]).Value -eq $userSid }
        catch { $ownerOk = $false }
        if (($offenders.Count -gt 0 -or -not $ownerOk) -and $PSCmdlet.ShouldProcess($keyFile, 'Repair authorized_keys ACLs')) {
            if (-not $isSelf) { & $assertNoReparse }
            & icacls.exe $keyFile /inheritance:r /grant:r '*S-1-5-18:F' /grant:r '*S-1-5-32-544:F' /grant:r ('*' + $userSid + ':F') | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "icacls failed (exit=$LASTEXITCODE) on $keyFile" }
            # Re-read: drop remaining explicit ACEs the reset preserved.
            $stillBad = @( (Get-Acl -LiteralPath $keyFile).Access | ForEach-Object {
                try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
                catch { 'unresolvable' }
            } | Where-Object { $allowedSids -notcontains $_ } | Sort-Object -Unique )
            if ($stillBad -contains 'unresolvable') { throw "Cannot repair ACEs sshd may reject (unresolvable trustees); reset manually and rerun: icacls '$keyFile' /reset" }
            foreach ($sid in ($stillBad | Where-Object { $_ -ne 'unresolvable' })) {
                if (-not $isSelf) { & $assertNoReparse }
                & icacls.exe $keyFile /remove ('*' + $sid) | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "icacls failed (exit=$LASTEXITCODE) on $keyFile" }
            }
            if (-not $ownerOk) {
                if (-not $isSelf) { & $assertNoReparse }
                & icacls.exe $keyFile /setowner ('*' + $userSid) | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "icacls failed (exit=$LASTEXITCODE) on $keyFile" }
            }
        }
    }

    # Password posture: off by default, explicitly on with -AllowPasswordAuth.
    # sshd honors the FIRST value per keyword, and anything appended past a
    # Match block becomes conditional, so replace the global line in place or
    # insert ahead of the first Match. Runs only with a key verifiably in place.
    $wantPassword = $null
    $configWritten = $false
    $serviceStarted = $false
    # Effective scope: an applied -AllowedSource wins; declined scopes and
    # plain runs fall through to the live read so the warning and result below
    # never report scope that was not applied. WhatIf previews the parameter.
    if ($scopeList.Count -gt 0 -and ($scopeApplied -or $WhatIfPreference)) { $effectiveScope = $scopeList }
    else {
        $liveRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Select-Object -First 1
        $effectiveScope = @()
        if ($liveRule) {
            $effectiveScope = @(Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $liveRule -ErrorAction SilentlyContinue |
                Select-Object -First 1 -ExpandProperty RemoteAddress)
        }
    }
    $scopeIsOpen = ($effectiveScope.Count -eq 0) -or ($effectiveScope -contains 'Any')
    if ($scopeIsOpen) {
        Write-Warning 'sshd is reachable from ANY network. Pass -AllowedSource (e.g. a LAN subnet and Tailscale) to restrict it.'
    }
    # Only touch password auth when a key is verifiably in place: disabling it
    # after a declined or failed key write would lock the user out.
    if (-not ($added -or $alreadyThere -or $WhatIfPreference)) {
        Write-Host 'Key was not installed; leaving PasswordAuthentication unchanged.' -ForegroundColor Yellow
    }
    else {
        $wantPassword = if ($AllowPasswordAuth) { 'yes' } else { 'no' }
        if ($AllowPasswordAuth -and $scopeIsOpen -and -not $Force -and -not $WhatIfPreference) {
            if (-not (& $askYesNo 'Password auth on an Internet-open sshd is high risk. Really enable passwords?' $false)) {
                throw 'Aborted: password auth on an open sshd declined.'
            }
        }
        $sshdConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
        if (-not (Test-Path -LiteralPath $sshdConfig -PathType Leaf)) {
            if ($WhatIfPreference) {
                # Fresh-box preview: ensure would create the config first.
                if ($PSCmdlet.ShouldProcess($sshdConfig, "Set PasswordAuthentication $wantPassword")) { }
            }
            else { throw "sshd_config still missing after ensure: $sshdConfig. Repair the OpenSSH Server install." }
        }
        else {
            # Inbox binary first; fall back to PATH for non-inbox installs.
            $sshdBin = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
            if (-not (Test-Path -LiteralPath $sshdBin -PathType Leaf)) {
                $sshdBin = Get-Command sshd -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
            }
            if (-not $sshdBin) { throw 'sshd.exe not found; cannot validate the edited config.' }
            $targetSpec = 'user={0},addr=127.0.0.1,host=localhost' -f $User
            # End-to-end confirmation before disabling passwords: sshd itself must
            # resolve THIS user to THIS key file, or 'no' could lock them out.
            if ($wantPassword -eq 'no' -and -not $WhatIfPreference) {
                $targetFiles = @( & $sshdBin -T -C $targetSpec 2>$null |
                    Where-Object { $_ -match '^authorizedkeysfile ' } |
                    ForEach-Object { ($_ -replace '^authorizedkeysfile ', '') -split '\s+' } |
                    ForEach-Object {
                        $tp = (($_ -replace '__PROGRAMDATA__', $env:ProgramData) -replace '%h', $profilePath) -replace '%u', $User
                        if (-not [System.IO.Path]::IsPathRooted($tp)) { $tp = Join-Path $profilePath ($tp -replace '/', '\') }
                        else { $tp = $tp -replace '/', '\' }
                        $tp
                    })
                $fileConfirmed = @($targetFiles | Where-Object { $_ -ieq $keyFile }).Count -gt 0
                if (-not $fileConfirmed -and $Force) {
                    Write-Warning "sshd resolves $User to '$($targetFiles -join ', ')' instead of '$keyFile'; -Force proceeds anyway."
                }
                elseif (-not $fileConfirmed) {
                    throw "Refusing to disable passwords: sshd resolves $User to '$($targetFiles -join ', ')' instead of '$keyFile'. Rerun with -Force to override."
                }
            }
            Assert-ValidUtf8File -LiteralPath $sshdConfig
            $cfgLines = @([System.IO.File]::ReadAllLines($sshdConfig))
            # A Match block re-enabling passwords overrides the global no for
            # matched connections; refuse unless the caller accepts it via -Force.
            $matchPwYes = @()
            $pastMatch = $false
            for ($n = 0; $n -lt $cfgLines.Count; $n++) {
                if ($cfgLines[$n] -match '(?i)^\s*Match(\s|$)') { $pastMatch = $true; continue }
                if ($pastMatch -and $cfgLines[$n] -match '(?i)^\s*PasswordAuthentication\s+yes\b') { $matchPwYes += ($n + 1) }
            }
            if ($matchPwYes.Count -gt 0 -and $wantPassword -eq 'no') {
                if ($Force -or $WhatIfPreference) { Write-Warning "Match block(s) re-enable passwords (line $($matchPwYes -join ',')); global 'no' does not cover them." }
                else { throw "Refusing to claim passwords disabled: Match block(s) re-enable them (line $($matchPwYes -join ',')); rerun with -Force to accept." }
            }
            $globalIdx = @()
            $firstMatch = -1
            for ($i = 0; $i -lt $cfgLines.Count; $i++) {
                if ($cfgLines[$i] -match '(?i)^\s*Match(\s|$)') { $firstMatch = $i; break }
                if ($cfgLines[$i] -match '(?i)^\s*#?\s*PasswordAuthentication\b') { $globalIdx += $i }
            }
            $newLine = "PasswordAuthentication $wantPassword"
            $configChanged = $false
            if ($globalIdx.Count -gt 0) {
                if ($cfgLines[$globalIdx[0]] -ne $newLine) { $cfgLines[$globalIdx[0]] = $newLine; $configChanged = $true }
                # Later dupes never take effect (first value wins); comment live ones out.
                if ($globalIdx.Count -gt 1) {
                    foreach ($idx in $globalIdx[1..($globalIdx.Count - 1)]) {
                        if ($cfgLines[$idx] -notmatch '^\s*#') { $cfgLines[$idx] = '# ' + $cfgLines[$idx]; $configChanged = $true }
                    }
                }
            }
            else {
                $insertAt = if ($firstMatch -ge 0) { $firstMatch } else { $cfgLines.Count }
                $head = if ($insertAt -gt 0) { $cfgLines[0..($insertAt - 1)] } else { @() }
                $tail = if ($insertAt -lt $cfgLines.Count) { $cfgLines[$insertAt..($cfgLines.Count - 1)] } else { @() }
                $cfgLines = @($head; $newLine; $tail)
                $configChanged = $true
            }
            if ($configChanged -and $PSCmdlet.ShouldProcess($sshdConfig, "Set PasswordAuthentication $wantPassword")) {
                # Validate a temp copy first: a broken config must never land live.
                # UTF-8 without BOM preserves non-ASCII names/paths Ascii would lose.
                $tmpConfig = Join-Path ([System.IO.Path]::GetTempPath()) ('sshd_config.' + [guid]::NewGuid().ToString('N'))
                try {
                    [System.IO.File]::WriteAllLines($tmpConfig, [string[]]$cfgLines, (New-Object System.Text.UTF8Encoding $false))
                    & $sshdBin -t -f $tmpConfig 2>$null
                    if ($LASTEXITCODE -ne 0) { throw "sshd -t rejects the new config; live config untouched." }
                    # Confirm the EFFECTIVE value: Include files or Match blocks
                    # can override the global line just written.
                    $tmpGlobal = @( & $sshdBin -T -f $tmpConfig 2>$null )
                    $tmpTarget = @( & $sshdBin -T -C $targetSpec -f $tmpConfig 2>$null )
                    $effVal = {
                        param($Lines, $Key)
                        @( $Lines | Where-Object { $_ -match ('^' + $Key + ' ') } |
                            ForEach-Object { ($_ -replace ('^' + $Key + ' '), '').Trim() } )
                    }
                    $effAll = @(& $effVal $tmpGlobal 'passwordauthentication'; & $effVal $tmpTarget 'passwordauthentication')
                    if ($effAll.Count -eq 0 -or @($effAll | Where-Object { $_ -ne $wantPassword }).Count -gt 0) {
                        throw "Cannot confirm effective passwordauthentication '$wantPassword' (got: $($effAll -join ', ')); live config untouched."
                    }
                    if ($wantPassword -eq 'no') {
                        # Disabling passwords is safe only when key auth alone can
                        # still log in: pubkey must be on and no method list may
                        # demand a password (or keyboard-interactive) step.
                        $pubAll = @(& $effVal $tmpGlobal 'pubkeyauthentication'; & $effVal $tmpTarget 'pubkeyauthentication')
                        if ($pubAll.Count -lt 2 -or @($pubAll | Where-Object { $_ -ne 'yes' }).Count -gt 0) {
                            throw "Cannot disable passwords: effective pubkeyauthentication is '$($pubAll -join ', ')' (need 'yes' globally and for $User); live config untouched."
                        }
                        $amGlobal = @(& $effVal $tmpGlobal 'authenticationmethods')
                        $amTarget = @(& $effVal $tmpTarget 'authenticationmethods')
                        # sshd -T prints 'any' when unset: any single method (key
                        # included) suffices. Require a publickey-only alternative
                        # in EVERY value: a Match block may narrow the target user
                        # even when the global value is lax (and vice versa fails
                        # closed like the pubkey check above). Absent lines mean
                        # unreadable -T output, not an unset option.
                        $amKeyOk = ($amGlobal.Count -gt 0 -and $amTarget.Count -gt 0)
                        foreach ($amValue in @($amGlobal + $amTarget)) {
                            $thisOk = $false
                            foreach ($altList in @($amValue -split '\s+' | Where-Object { $_ })) {
                                if ($altList -ieq 'any' -or @($altList -split ',' | Where-Object { $_ -ne 'publickey' }).Count -eq 0) { $thisOk = $true }
                            }
                            if (-not $thisOk) { $amKeyOk = $false }
                        }
                        if (-not $amKeyOk) {
                            $amMsg = "effective authenticationmethods lack a publickey-only path (global: '$($amGlobal -join ', ')'; ${User}: '$($amTarget -join ', ')'); live config untouched."
                            if ($Force -or $WhatIfPreference) { Write-Warning "Cannot disable passwords: $amMsg" }
                            else { throw "Cannot disable passwords: $amMsg Rerun with -Force to override." }
                        }
                    }
                    if (-not (Test-Path -LiteralPath ($sshdConfig + '.bak') -PathType Leaf)) {
                        Copy-Item -LiteralPath $sshdConfig -Destination ($sshdConfig + '.bak') -Force -ErrorAction Stop
                    }
                    [System.IO.File]::WriteAllLines($sshdConfig, [string[]]$cfgLines, (New-Object System.Text.UTF8Encoding $false))
                }
                finally { Remove-Item -LiteralPath $tmpConfig -Force -ErrorAction SilentlyContinue }
                $configWritten = $true
                if ($PSCmdlet.ShouldProcess('sshd', 'Apply config (restart or start service)')) {
                    $svcState = Get-Service -Name sshd -ErrorAction SilentlyContinue
                    if (-not $svcState) { throw 'sshd service missing although sshd_config exists; repair the install.' }
                    if ($svcState.Status -eq 'Running') { Restart-Service sshd -ErrorAction Stop } else { Start-Service sshd -ErrorAction Stop }
                    $serviceStarted = $true
                }
            }
        }
    }
    if ($wantPassword -eq 'no' -and ($configWritten -or $WhatIfPreference)) {
        Write-Host 'Password auth disabled: keep this session open; verify key login in a NEW session first.' -ForegroundColor Yellow
    }

    # Open the firewall LAST: every failure above leaves it closed. Created and
    # pre-disabled rules converge here; -WhatIf previews the intent.
    $endRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Select-Object -First 1
    $ruleNeedsEnable = (-not $endRule -and $WhatIfPreference) -or ($endRule -and $endRule.Enabled -ne 'True')
    if (($ruleWasCreated -or $ruleWasDisabled -or $WhatIfPreference) -and $ruleNeedsEnable -and ($added -or $alreadyThere -or $WhatIfPreference) -and
        $PSCmdlet.ShouldProcess('OpenSSH-Server-In-TCP', 'Enable inbound firewall rule (after hardening)')) {
        if ($endRule) { Enable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction Stop }
    }

    # A declined confirm (or skipped enable) must not silently strand sshd
    # behind a rule this run closed: say so with the way back.
    if ($ruleClosedThisRun -and -not $WhatIfPreference) {
        $leftRule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($leftRule -and $leftRule.Enabled -ne 'True') {
            $keyState = if ($added -or $alreadyThere) { 'key is in place but' } else { 'no key was installed and' }
            $svcState = if ($serviceWasStarted) { 'sshd is running' } else { 'sshd state unchanged' }
            Write-Warning "Inbound firewall rule left disabled ($keyState $svcState). Re-enable with: Enable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP'."
        }
    }

    $verb = if ($added) { 'Installed key for' } elseif ($alreadyThere) { 'Key already present for' } else { 'Dry run for' }
    Write-Host ("{0} {1} ({2})" -f $verb, $User, $keyFile) -ForegroundColor Green
    return [pscustomobject]@{
        User = $User; IsAdmin = $isAdmin; KeyFile = $keyFile
        KeyAdded = $added; AlreadyPresent = $alreadyThere; ServerChanged = $serverChanged
        PasswordAuthentication = $wantPassword; ConfigWritten = $configWritten; ServiceRestarted = $serviceStarted
        FirewallScoped = ($effectiveScope -join ', ')
    }
}

function Get-SshPublicKey {
    <#
.SYNOPSIS
Lists local SSH public keys usable for outbound auth, with full key text.
.DESCRIPTION
Scans $env:USERPROFILE\.ssh\*.pub and reports each key's type, SHA256
fingerprint, comment, whether the private half is present, the full public
key text (paste it into Install-SshInboundKey -PublicKeyText on the target),
and which ssh_config Host stanzas point at it via IdentityFile. Stanza
mapping is literal: first-match-wins resolution and Match blocks are not
evaluated. Also prints the Host stanzas found and their identities.
.EXAMPLE
PS C:\> Get-SshPublicKey
Lists local public keys and the hosts configured to use them.
.EXAMPLE
PS C:\> (Get-SshPublicKey | Where-Object { $_.File -eq 'id_rsa_p202611.pub' }).PublicKeyText
Prints one key's full text for pasting into a remote Install-SshInboundKey call.
.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-11
#>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param()

    $sshDir = Join-Path $env:USERPROFILE '.ssh'
    if (-not (Test-Path -LiteralPath $sshDir -PathType Container)) {
        Write-Host "No ssh directory: $sshDir" -ForegroundColor Gray
        return @()
    }

    # Minimal ssh_config parse: Host patterns + their IdentityFile entries.
    # Match blocks end the current stanza; first-match-wins is NOT evaluated.
    $stanzas = @()
    $configPath = Join-Path $sshDir 'config'
    if (Test-Path -LiteralPath $configPath -PathType Leaf) {
        $current = $null
        foreach ($rawLine in @([System.IO.File]::ReadAllLines($configPath))) {
            $line = ($rawLine -split '#', 2)[0].Trim()
            if (-not $line) { continue }
            if ($line -match '(?i)^Match(\s|$)') { $current = $null; continue }
            if ($line -match '(?i)^Host\s+(.+)$') {
                $current = [pscustomobject]@{ Patterns = @($Matches[1] -split '\s+'); Identity = @() }
                $stanzas += $current
            }
            elseif ($current -and $line -match '(?i)^IdentityFile\s+(.+)$') {
                $current.Identity += $Matches[1].Trim().Trim('"')
            }
        }
    }

    $keys = @()
    foreach ($pubFile in @(Get-ChildItem -LiteralPath $sshDir -Filter '*.pub' -File | Sort-Object Name)) {
        $rawText = [System.IO.File]::ReadAllText($pubFile.FullName)
        if (-not $rawText) { Write-Warning "Skipping empty public key file: $($pubFile.Name)"; continue }
        $text = $rawText.Trim()
        $km = [regex]::Match($text, '^(\S+) ([A-Za-z0-9+/]+={0,2})( (.*))?$')
        if (-not $km.Success -or $text -match '\r|\n') {
            Write-Warning "Skipping unparsable public key file: $($pubFile.Name)"
            continue
        }
        try { $fpRaw = [Convert]::FromBase64String($km.Groups[2].Value) }
        catch { Write-Warning "Skipping key with invalid base64: $($pubFile.Name)"; continue }
        $fpHash = [Security.Cryptography.SHA256]::Create().ComputeHash($fpRaw)
        $privateBase = [System.IO.Path]::GetFileNameWithoutExtension($pubFile.Name)
        $usedBy = @()
        foreach ($stanza in $stanzas) {
            foreach ($id in $stanza.Identity) {
                $base = [System.IO.Path]::GetFileName($id)
                if (($base -ieq $pubFile.Name) -or ($base -ieq $privateBase)) {
                    $usedBy += ($stanza.Patterns -join ' ')
                    break
                }
            }
        }
        $keys += [pscustomobject]@{
            File = $pubFile.Name
            Type = $km.Groups[1].Value
            Fingerprint = 'SHA256:' + ([Convert]::ToBase64String($fpHash).TrimEnd('='))
            Comment = $km.Groups[4].Value
            HasPrivate = Test-Path -LiteralPath (Join-Path $sshDir $privateBase)
            PublicKeyText = $text
            ConfiguredFor = $usedBy
        }
    }

    foreach ($stanza in $stanzas) {
        $idShown = if ($stanza.Identity.Count -gt 0) { $stanza.Identity -join ', ' } else { '(default selection)' }
        Write-Host ("Host {0} -> {1}" -f ($stanza.Patterns -join ' '), $idShown)
    }
    if ($stanzas.Count -eq 0) { Write-Host 'No Host stanzas in ssh config.' -ForegroundColor Gray }
    return $keys
}

function Get-SshAuthorizedKey {
    <#
.SYNOPSIS
Lists the public keys trusted for inbound SSH auth by the current user.
.DESCRIPTION
Reads the authorized-keys file sshd actually consults for the current user
(administrators_authorized_keys for local admins, else .ssh\authorized_keys)
and reports each key's type, SHA256 fingerprint, and comment. Keys sitting in
an admin's user file are listed too but flagged Effective = $false: sshd
ignores that file for admins, the classic silent misconfiguration. When admin
membership cannot be determined, both files are listed with Effective = $null.
.EXAMPLE
PS C:\> Get-SshAuthorizedKey
Lists keys allowed into this machine as the current user.
.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-11
#>
    [CmdletBinding()]
    [OutputType([pscustomobject[]])]
    param()

    # Membership (not token groups: UAC filtering hides deny-only Administrators).
    $adminUnknown = $false
    try { $isAdmin = Test-LocalAdminMember -UserSid ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value) }
    catch {
        # A read-only listing must not die here: show both, effectiveness unknown.
        $adminUnknown = $true
        $isAdmin = $false
        $adminErr = $_.Exception.Message
    }
    if ($adminUnknown) {
        Write-Warning "Cannot determine admin membership ($adminErr); listing both key files with unknown effectiveness."
        $files = @(
            [pscustomobject]@{ Path = (Join-Path $env:USERPROFILE '.ssh\authorized_keys'); Effective = $null },
            [pscustomobject]@{ Path = (Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'); Effective = $null }
        )
    }
    else {
        $effectiveFile = if ($isAdmin) { Join-Path $env:ProgramData 'ssh\administrators_authorized_keys' }
                         else { Join-Path $env:USERPROFILE '.ssh\authorized_keys' }
        $files = @([pscustomobject]@{ Path = $effectiveFile; Effective = $true })
        if ($isAdmin) {
            $files += [pscustomobject]@{ Path = (Join-Path $env:USERPROFILE '.ssh\authorized_keys'); Effective = $false }
        }
    }

    $out = @()
    foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath $f.Path -PathType Leaf)) { continue }
        try { $fileLines = @([System.IO.File]::ReadAllLines($f.Path)) }
        catch { Write-Warning "$($f.Path) unreadable; rerun elevated."; continue }
        $lineNo = 0
        foreach ($rawLine in $fileLines) {
            $lineNo++
            $line = $rawLine.Trim()
            if (-not $line -or $line.StartsWith('#')) { continue }
            # Optional options prefix (from="...",command="...") precedes the
            # key; the known-type anchor keeps it from shifting the parse.
            $km = [regex]::Match($line, '^(?:.*?\s)?(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-\S+)\s+([A-Za-z0-9+/]{20,}={0,2})(?:\s+(.*))?$')
            if (-not $km.Success) { Write-Warning "Skipping malformed line $lineNo in $($f.Path)"; continue }
            try { $fpRaw = [Convert]::FromBase64String($km.Groups[3].Value) }
            catch { Write-Warning "Skipping line $lineNo with invalid base64 in $($f.Path)"; continue }
            $fpHash = [Security.Cryptography.SHA256]::Create().ComputeHash($fpRaw)
            $out += [pscustomobject]@{
                SourceFile = $f.Path
                Line = $lineNo
                Type = $km.Groups[1].Value
                Fingerprint = 'SHA256:' + ([Convert]::ToBase64String($fpHash).TrimEnd('='))
                Comment = $km.Groups[4].Value
                Effective = $f.Effective
            }
        }
    }

    if ($out.Count -eq 0) { Write-Host "No authorized keys found for $env:USERNAME." -ForegroundColor Gray }
    else {
        Write-Host ("{0} authorized key(s):" -f $out.Count)
        foreach ($k in $out) {
            $flag = if ($k.Effective) { '' } else { ' [IGNORED for admins]' }
            Write-Host ("  {0} {1}{2}" -f $k.Fingerprint, $k.Comment, $flag)
        }
    }
    return $out
}

function Add-WingetPackagePaths {
    <#
.SYNOPSIS
    Adds directories containing executables from winget package installs to the user PATH.

.DESCRIPTION
    Scans subdirectories in %LOCALAPPDATA%\Microsoft\WinGet\Packages that contain .exe files,
    and appends them to the user's PATH environment variable if they are not already present.

.EXAMPLE
    PS C:\> Add-WingetPackagePaths
     Added the following paths to your user PATH:
      C:\Users\User\AppData\Local\Microsoft\WinGet\Packages\ExampleTool\bin
     Updated user PATH:
      C:\Tools\Bin
      C:\Users\User\AppData\Local\Microsoft\WinGet\Packages\ExampleTool\bin
    Adds new executable directories and shows final PATH.

.INPUTS
    None

.OUTPUTS
    Writes status messages to the host; modifies the user PATH environment variable.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06

    Compatible with Windows PowerShell.
    See Remove-WingetPackagePaths
#>
    $wingetPath = "$env:LOCALAPPDATA\Microsoft\WinGet\Packages"

    if (!(Test-Path $wingetPath)) {
        Write-Host "Winget package directory not found at $wingetPath"
        return
    }

    # Scan all subdirectories containing .exe files; winget does not use a
    # standard bin/ layout so we must discover executable dirs heuristically.
    $binPaths = Get-ChildItem -Path $wingetPath -Directory -Recurse |
    Where-Object { (Get-ChildItem -Path $_.FullName -Filter *.exe -File -ErrorAction SilentlyContinue).Count -gt 0 } |
    Select-Object -ExpandProperty FullName

    $added = @()
    foreach ($path in @($binPaths | Sort-Object -Unique)) {
        $userPath = [Environment]::GetEnvironmentVariable('PATH', 'User')
        $present = @($userPath -split ';' | Where-Object { $_.TrimEnd('\') -ieq $path.TrimEnd('\') }).Count -gt 0
        $pathReady = Add-UserPathEntry -Path $path
        if (-not $present -and $pathReady) {
            $added += $path
        }
    }

    if ($added.Count -eq 0) {
        Write-Host "No new paths were added. All executable directories are already in PATH."
    }
    else {
        Write-Host " Added the following paths to your user PATH:"
        $added | ForEach-Object { Write-Host "  - $_" }
    }

    Write-Host "`n Updated user PATH:"
    [Environment]::GetEnvironmentVariable('PATH', 'User').Split(';') | ForEach-Object { Write-Host "  $_" }
}

function Remove-WingetPackagePaths {
    <#
.SYNOPSIS
    Removes all user PATH entries under the winget package directory.

.DESCRIPTION
    Scans the current user PATH for any entries that start with
    $env:LOCALAPPDATA\Microsoft\WinGet\Packages and removes them.

.EXAMPLE
    PS C:\> Remove-WingetPackagePaths
    [OK] Removed the following winget directories from your user PATH:
      - C:\Users\User\AppData\Local\Microsoft\WinGet\Packages\SomeTool\bin

.INPUTS
    None

.OUTPUTS
    Writes status messages to the host; modifies the user PATH environment variable.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06

    Compatible with Windows PowerShell.
    See Add-WingetPackagePaths
#>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param()

    $wingetRoot = [IO.Path]::Combine($env:LOCALAPPDATA, "Microsoft\WinGet\Packages")
    $normalizedRoot = $wingetRoot.TrimEnd('\')
    $isWingetPackagePath = {
        param([string]$Candidate)
        $normalizedCandidate = $Candidate.TrimEnd('\')
        return $normalizedCandidate -ieq $normalizedRoot -or
            $normalizedCandidate.StartsWith($normalizedRoot + '\', [StringComparison]::OrdinalIgnoreCase)
    }

    try {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        if (-not $key) { throw 'Could not open HKCU\Environment for writing.' }
        try {
            $currentPath = [string]$key.GetValue('PATH', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $currentPathArr = @($currentPath -split ';' | Where-Object { $_ })
            $removed = @($currentPathArr | Where-Object { & $isWingetPackagePath $_ })
            if ($removed.Count -eq 0) {
                Write-Host 'No Winget package paths found in the user PATH.'
                return
            }

            if (-not $PSCmdlet.ShouldProcess("$($removed.Count) Winget package PATH entries", 'Remove from the user PATH')) {
                return
            }

            $filtered = @($currentPathArr | Where-Object { -not (& $isWingetPackagePath $_) })
            $key.SetValue('PATH', ($filtered -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
        }
        finally {
            $key.Dispose()
        }

        $processPathArr = @($env:PATH -split ';' | Where-Object { $_ })
        $env:PATH = @($processPathArr | Where-Object { -not (& $isWingetPackagePath $_) }) -join ';'

        Write-Host '[OK] Removed the following Winget directories from the user PATH:'
        $removed | ForEach-Object { Write-Host "  - $_" }
    }
    catch {
        Write-Warning "Could not remove Winget package paths. $($_.Exception.Message)"
    }
}

function New-RandomMacAddress {
    <#
.SYNOPSIS
    Generates a random MAC address, with optional locally administered format.

.DESCRIPTION
    Creates a MAC address for virtual machines, containers, or testing scenarios.
    By default, the MAC address is locally administered (bit 1 of first octet set) and unicast (bit 0 cleared).
    Use the -FullyRandom switch to generate a completely random MAC that may not conform to local/unicast standards.

.PARAMETER FullyRandom
    If specified, generates a fully random MAC address without enforcing local or unicast bits.

.EXAMPLE
    PS C:\> New-RandomMacAddress
    06:3c:74:1a:cc:2e

.EXAMPLE
    PS C:\> New-RandomMacAddress -FullyRandom
    9f:83:ad:75:b2:01

.INPUTS
    None

.OUTPUTS
    System.String. Returns a MAC address as a string (e.g. '02:ab:cd:ef:12:34').

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06

    Compatible with Windows PowerShell and PowerShell Core.
#>
    [CmdletBinding()]
    param (
        [switch]$FullyRandom
    )

    if ($FullyRandom) {
        # All octets are fully random
        $octets = @(for ($i = 0; $i -lt 6; $i++) { (Get-Random -Minimum 0 -Maximum 256).ToString("x2") })
    }
    else {
        # First octet: locally administered (bit 1 set), unicast (bit 0 cleared)
        # Per IEEE 802, bit 0 = multicast, bit 1 = locally administered.
        # Setting bit 1 and clearing bit 0 produces addresses safe for VMs
        # and containers that won't collide with OUI-assigned hardware MACs.
        $first = ((Get-Random -Minimum 0 -Maximum 256) -bor 0x02) -band 0xFE
        $octets = @($first.ToString("x2"))
        for ($i = 1; $i -lt 6; $i++) {
            $octets += (Get-Random -Minimum 0 -Maximum 256).ToString("x2")
        }
    }

    return ($octets -join ":")
}

function Get-MacAdapters {
    <#
.SYNOPSIS
    Lists all network adapters and their MAC addresses.

.DESCRIPTION
    Queries all network adapters and displays their name, description, MAC address, and status.
    Useful for identifying the correct adapter to modify.

.EXAMPLE
    PS C:\> Get-MacAdapters

.OUTPUTS
    Table of adapter details.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06
#>
    Get-NetAdapter | Format-Table Name, InterfaceDescription, MacAddress, Status
}

function Set-RandomMacAddress {
    <#
.SYNOPSIS
    Sets a network adapter's MAC address to a random value.

.DESCRIPTION
    Generates a random MAC address and applies it to the specified adapter.
    By default, the MAC is locally administered and unicast.
    Use the -FullyRandom switch to generate a completely random MAC address.

.PARAMETER AdapterName
    The name of the network adapter to modify. Use Get-MacAdapters to list available adapters.

.PARAMETER FullyRandom
    If specified, generates a fully random MAC address
    (may not be locally administered or unicast).

.EXAMPLE
    PS C:\> Set-RandomMacAddress -AdapterName "Wi-Fi"
    Sets "Wi-Fi" adapter to a locally administered, unicast random MAC.

.EXAMPLE
    PS C:\> Set-RandomMacAddress -AdapterName "Ethernet" -FullyRandom
    Sets "Ethernet" adapter to a fully random MAC.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$AdapterName,
        [switch]$FullyRandom
    )

    # Generate MAC address
    if ($FullyRandom) {
        $octets = @(for ($i = 0; $i -lt 6; $i++) { (Get-Random -Minimum 0 -Maximum 256).ToString("x2") })
    }
    else {
        $first = ((Get-Random -Minimum 0 -Maximum 256) -bor 0x02) -band 0xFE
        $octets = @($first.ToString("x2"))
        for ($i = 1; $i -lt 6; $i++) {
            $octets += (Get-Random -Minimum 0 -Maximum 256).ToString("x2")
        }
    }
    # Set-NetAdapter expects a bare hex string (no colons), unlike the
    # colon-separated format New-RandomMacAddress returns for display.
    $newMac = $octets -join ""
    Write-Host "Attempting to set MAC address for adapter '$AdapterName' to $newMac..."

    try {
        Set-NetAdapter -Name $AdapterName -MacAddress $newMac -Confirm:$false
        Write-Host " Successfully changed MAC address."
        Write-Host "Restarting adapter '$AdapterName'..."
        Restart-NetAdapter -Name $AdapterName -Confirm:$false
        Write-Host "Adapter restarted."
        Get-NetAdapter -Name $AdapterName | Select-Object Name, MacAddress
    }
    catch {
        Write-Error "Failed to set MAC address: $_"
        Write-Error "Ensure you are running PowerShell as Administrator and the adapter name is correct."
    }
}

function Reset-MacAddress {
    <#
.SYNOPSIS
    Resets a network adapter's MAC address to its default (hardware) value.

.DESCRIPTION
    Clears the custom MAC address and restores the adapter's original hardware MAC.

.PARAMETER AdapterName
    The name of the network adapter to modify.

.EXAMPLE
    PS C:\> Reset-MacAddress -AdapterName "Wi-Fi"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$AdapterName
    )

    Write-Host "Resetting MAC address for adapter '$AdapterName' to its default..."
    try {
        Set-NetAdapter -Name $AdapterName -MacAddress $null -Confirm:$false
        Restart-NetAdapter -Name $AdapterName -Confirm:$false
        Write-Host " MAC address reset to default."
        Get-NetAdapter -Name $AdapterName | Select-Object Name, MacAddress
    }
    catch {
        Write-Error "Failed to reset MAC address: $_"
        Write-Error "Ensure you are running PowerShell as Administrator and the adapter name is correct."
    }
}

function Convert-JpgToJxl {
    <#
.SYNOPSIS
    Converts all jpg images in a directory (recursively) to .jxl using ImageMagick, in parallel. DELETES ORIGINALS ON SUCCESS.
.DESCRIPTION
    Finds all .jpg and .jpeg files recursively from a target directory (default: current), starts a background job for each conversion,
    and deletes the original file only on successful conversion. Reports progress and elapsed time.
    Uses Windows PowerShell Start-Job for parallelism (suitable for PowerShell 5.1+).
.PARAMETER Path
    The directory to search for .jpg/.jpeg images. Default is current directory.
.PARAMETER ThrottleLimit
    Maximum number of parallel jobs allowed. Default is 4.
.EXAMPLE
    PS C:\> Convert-JpgToJxl
.EXAMPLE
    PS C:\> Convert-JpgToJxl -Path "D:\Photos" -ThrottleLimit 8
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06
    - Compatible with Windows PowerShell and PowerShell Core.
    - Requires ImageMagick (magick.exe) in PATH.
    - Deletes .jpg/.jpeg only on successful conversion.
#>
    [CmdletBinding()]
    param(
        [string]$Path = ".",
        [int]$ThrottleLimit = 4
    )

    # Collect both extensions explicitly; WinPS 5.1's -Filter does not
    # accept comma-separated values or -Include reliably with -Recurse.
    $images = @(Get-ChildItem -Path $Path -Filter *.jpg -Recurse -File) + @(Get-ChildItem -Path $Path -Filter *.jpeg -Recurse -File)
    $total = $images.Count
    if ($total -eq 0) {
        Write-Host "No .jpg or .jpeg files found in $Path"
        return
    }
    $startTime = Get-Date
    $jobs = @()

    foreach ($image in $images) {
        # Throttle by polling running-job count; WinPS 5.1 lacks the
        # -ThrottleLimit parameter available in pwsh's Start-Job.
        while (@(Get-Job -State "Running").Count -ge $ThrottleLimit) {
            Start-Sleep -Milliseconds 200
        }
        $jobs += Start-Job -ArgumentList $image.FullName -ScriptBlock {
            param($imgPath)
            $jxlPath = $imgPath -replace '\.(jpg|jpeg)$', '.jxl'
            try {
                & magick.exe $imgPath $jxlPath
                if (Test-Path $jxlPath) {
                    Remove-Item $imgPath -Verbose
                    [PSCustomObject]@{Status = "Success"; Path = $imgPath }
                }
                else {
                    [PSCustomObject]@{Status = "Fail"; Path = $imgPath }
                }
            }
            catch {
                [PSCustomObject]@{Status = "Error"; Path = $imgPath; Message = $_ }
            }
        }
    }

    # Drain jobs as they complete rather than Wait-Job on the full array,
    # so progress updates stream in real time instead of appearing all at once.
    $completed = 0
    while ($jobs.Count -gt 0) {
        $finishedJobs = Wait-Job -Job $jobs -Any
        $results = Receive-Job -Job $finishedJobs -AutoRemoveJob
        $jobs = @($jobs | Where-Object { $finishedJobs.Id -notcontains $_.Id })
        foreach ($result in $results) {
            $completed++
            $pct = [math]::Round($completed * 100 / $total, 2)
            $elapsed = (Get-Date) - $startTime
            if ($result.Status -eq "Success") {
                Write-Host ("[{0}] Converted [{1}] ({2}/{3}, {4}%) ({5} sec elapsed)" -f (Get-Date), $result.Path, $completed, $total, $pct, [math]::Round($elapsed.TotalSeconds, 2))
            }
            elseif ($result.Status -eq "Fail") {
                Write-Warning "Conversion failed for $($result.Path)"
            }
            elseif ($result.Status -eq "Error") {
                Write-Warning "Error converting $($result.Path): $($result.Message)"
            }
        }
        Start-Sleep -Milliseconds 200
    }

    $endTime = Get-Date
    $elapsedTime = $endTime - $startTime
    Write-Host "The script took $($elapsedTime.TotalSeconds) seconds to convert $total images."
}

# Sequential variant kept for systems where background jobs are unavailable
# or undesirable (e.g., constrained runspaces, CI pipelines, single-core VMs).
function Convert-JpgToJxl-Sequential {
    <#
.SYNOPSIS
    Converts all jpg images in a directory (recursively) to .jxl using ImageMagick. DELETES ORIGINALS ON SUCCESS.
.DESCRIPTION
    Finds all .jpg and .jpeg files recursively from a target directory (default: current), converts each to .jxl using magick.exe,
    and deletes the original file only on successful conversion.
    Reports progress and elapsed time. Designed for Windows PowerShell compatibility (v5.1+).
.PARAMETER Path
    The directory to search for .jpg/.jpeg images. Default is current directory.
.EXAMPLE
    PS C:\> Convert-JpgToJxl-Sequential
.EXAMPLE
    PS C:\> Convert-JpgToJxl-Sequential -Path "D:\Photos"
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06
    - Compatible with Windows PowerShell and PowerShell Core.
    - Requires ImageMagick (magick.exe) in PATH.
    - Deletes .jpg/.jpeg only on successful conversion.
#>
    [CmdletBinding()]
    param(
        [string]$Path = "."
    )
    $images = @(Get-ChildItem -Path $Path -Filter *.jpg -Recurse -File) + @(Get-ChildItem -Path $Path -Filter *.jpeg -Recurse -File)
    $total = $images.Count
    if ($total -eq 0) {
        Write-Host "No .jpg or .jpeg files found in $Path"
        return
    }
    $startTime = Get-Date
    $i = 0
    foreach ($image in $images) {
        $jxlPath = $image.FullName -replace '\.(jpg|jpeg)$', '.jxl'
        try {
            & magick.exe $image.FullName $jxlPath
            if (Test-Path $jxlPath) {
                Remove-Item $image.FullName -Verbose
            }
            else {
                Write-Warning "Conversion failed for $($image.FullName)"
            }
        }
        catch {
            Write-Warning "Error converting $($image.FullName): $_"
        }
        $i++
        $pct = [math]::Round($i * 100 / $total, 2)
        $elapsed = (Get-Date) - $startTime
        Write-Host ("[{0}] Converted {1} of {2} images ({3}%) ({4} sec elapsed)" -f (Get-Date), $i, $total, $pct, [math]::Round($elapsed.TotalSeconds, 2))
    }
    $endTime = Get-Date
    $elapsedTime = $endTime - $startTime
    Write-Host "The script took $($elapsedTime.TotalSeconds) seconds to convert $total images."
}

# Reverse conversion utility -- kept separate from the jpg-to-jxl functions
# because the output extension logic and error semantics differ enough that
# merging them would add branching complexity for little benefit.
function Convert-JxlToJpg {
    <#
.SYNOPSIS
    Converts all .jxl images in a directory (recursively) to .jpg using ImageMagick. DELETES ORIGINALS ON SUCCESS.
.DESCRIPTION
    Finds all .jxl files recursively from a target directory (default: current), converts each to .jpg using magick.exe,
    and deletes the original .jxl only on successful conversion. Reports progress and elapsed time.
    Designed for Windows PowerShell compatibility (v5.1+).
.PARAMETER Path
    The directory to search for .jxl images. Default is current directory.
.EXAMPLE
    PS C:\> Convert-JxlToJpg
.EXAMPLE
    PS C:\> Convert-JxlToJpg -Path "D:\Photos"
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06
    - Compatible with Windows PowerShell and PowerShell Core.
    - Requires ImageMagick (magick.exe) in PATH.
    - Deletes .jxl only on successful conversion.
#>
    [CmdletBinding()]
    param(
        [string]$Path = "."
    )
    $images = Get-ChildItem -Path $Path -Filter *.jxl -Recurse -File
    $total = $images.Count
    if ($total -eq 0) {
        Write-Host "No .jxl files found in $Path"
        return
    }
    $startTime = Get-Date
    $i = 0
    foreach ($image in $images) {
        $jpgPath = $image.FullName -replace '\.jxl$', '.jpg'
        try {
            & magick.exe $image.FullName $jpgPath
            if (Test-Path $jpgPath) {
                Remove-Item $image.FullName -Verbose
            }
            else {
                Write-Warning "Conversion failed for $($image.FullName)"
            }
        }
        catch {
            Write-Warning "Error converting $($image.FullName): $_"
        }
        $i++
        $pct = [math]::Round($i * 100 / $total, 2)
        $elapsed = (Get-Date) - $startTime
        Write-Host ("[{0}] Converted {1} of {2} images ({3}%) ({4} sec elapsed)" -f (Get-Date), $i, $total, $pct, [math]::Round($elapsed.TotalSeconds, 2))
    }
    $endTime = Get-Date
    $elapsedTime = $endTime - $startTime
    Write-Host "The script took $($elapsedTime.TotalSeconds) seconds to convert $total images."
}

function Split-Image {
    <#
.SYNOPSIS
    Splits an image into two horizontal or vertical halves.
.DESCRIPTION
    Saves two PNG files beside the source image. Horizontal produces top and
    bottom halves; Vertical produces left and right halves. The second half
    receives the extra pixel when the dimension is odd. Existing outputs are
    rejected before either half is written. The original image is preserved.
.PARAMETER Path
    Literal path to the source image file.
.PARAMETER Direction
    Cut direction: Horizontal (default) or Vertical.
.EXAMPLE
    Split-Image 'C:\Photos\photo.jpg'
    Creates photo-top.png and photo-bottom.png beside photo.jpg.
.EXAMPLE
    Split-Image 'C:\Photos\photo.jpg' -Direction Vertical
    Creates photo-left.png and photo-right.png beside photo.jpg.
.EXAMPLE
    Split-Image 'C:\Photos\photo.jpg' -WhatIf
    Previews the output paths without creating files.
.OUTPUTS
    System.IO.FileInfo for each of the two output PNG files.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-11
    Requires Windows and System.Drawing. Intended for static images supported
    by System.Drawing, such as JPEG, PNG, and BMP, on Windows PowerShell 5.1+.
#>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$Path,

        [ValidateSet('Horizontal', 'Vertical')]
        [string]$Direction = 'Horizontal'
    )

    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file -isnot [System.IO.FileInfo]) {
        throw "Source must be an image file: $Path"
    }

    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
    $source = [System.Drawing.Bitmap]::new($file.FullName)
    try {
        $horizontal = $Direction -eq 'Horizontal'
        $length = if ($horizontal) { $source.Height } else { $source.Width }
        if ($length -lt 2) {
            throw 'The dimension being split must be at least 2 pixels.'
        }

        $half = [int][Math]::Floor($length / 2)
        $labels = if ($horizontal) { @('top', 'bottom') } else { @('left', 'right') }
        $targets = @($labels | ForEach-Object {
            Join-Path $file.DirectoryName ($file.BaseName + '-' + $_ + '.png')
        })
        foreach ($target in $targets) {
            if (Test-Path -LiteralPath $target) {
                throw "Output already exists: $target"
            }
        }

        if (-not $PSCmdlet.ShouldProcess(($targets -join ', '), "Split image ($Direction)")) {
            return
        }

        for ($i = 0; $i -lt 2; $i++) {
            # Preserve all pixels when the selected dimension is odd.
            $offset = if ($i -eq 0) { 0 } else { $half }
            $size = if ($i -eq 0) { $half } else { $length - $half }
            $rect = if ($horizontal) {
                [System.Drawing.Rectangle]::new(0, $offset, $source.Width, $size)
            } else {
                [System.Drawing.Rectangle]::new($offset, 0, $size, $source.Height)
            }

            $crop = $source.Clone($rect, $source.PixelFormat)
            $stream = $null
            try {
                # CreateNew also prevents overwrites if a file appears after validation.
                $stream = [System.IO.File]::Open($targets[$i], [System.IO.FileMode]::CreateNew)
                $crop.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
            }
            finally {
                if ($stream) { $stream.Dispose() }
                $crop.Dispose()
            }
        }
        Write-Verbose "Split '$($file.FullName)' into: $($targets -join ', ')"
    }
    finally {
        $source.Dispose()
    }

    Get-Item -LiteralPath $targets -ErrorAction Stop
}

function Get-IpInfo {
    <#
.SYNOPSIS
    Prints the command to query ipregistry.co for a given IP address using curl-like User-Agent.
.DESCRIPTION
    Outputs the exact Invoke-RestMethod command for the user to copy and run manually.
.EXAMPLE
    PS C:\> Get-IpInfo 1.1.1.1
    Prints the command to query ipregistry.co for 1.1.1.1
.INPUTS
    IP address as string.
.OUTPUTS
    String: PowerShell command to run manually.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2025-06
#>
    param(
        [Parameter(Mandatory = $true)]
        [string]$Ip
    )
    $cmd = "Invoke-RestMethod -Uri 'https://api.ipregistry.co/${Ip}?key=tryout' -Headers @{ 'User-Agent' = 'curl/7.68.0' }"
    Write-Host "Run this command manually in your shell:" -ForegroundColor Yellow
    Write-Host $cmd -ForegroundColor Cyan
}

function Test-IsAdministrator {
    <#
.SYNOPSIS
Tests if the current PowerShell session is running with administrator privileges.

.DESCRIPTION
Returns $true if running as administrator, $false otherwise.

.EXAMPLE
if (Test-IsAdministrator) { Write-Host "Running as admin" }

.NOTES
Author: jjw(@thejjw)
Last Edit: Aug 2025
#>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-DeviceIdentity {
    <#
.SYNOPSIS
Retrieves per-Windows-install identifiers: the Microsoft GDID and the crypto MachineGuid.

.DESCRIPTION
Reads two identifiers that persist across OS updates but change on a clean Windows
reinstall, so they identify an installation rather than the hardware:

- GDID: derived from the per-user Microsoft identity LID at
  HKCU\SOFTWARE\Microsoft\IdentityCRL\ExtendedProperties. The LID is a 64-bit hex
  value; the GDID is 'g:' + its decimal form (the format seen in Microsoft's device
  graph / court filings). Absent when no Microsoft Account has provisioned the profile.
- MachineGuid: the documented, always-present installation GUID at
  HKLM\SOFTWARE\Microsoft\Cryptography. Used as the fallback when GDID is absent.

Both registry values are readable with normal user rights; no elevation is required.

.PARAMETER AsString
Returns a single string (the GDID if present, otherwise the MachineGuid) instead of an
object. Convenient when you just want one stable ID for the current install.

.EXAMPLE
Get-DeviceIdentity
# Returns an object with Gdid, LidHex, MachineGuid, and Primary.

.EXAMPLE
Get-DeviceIdentity -AsString
# g:6755494590140176   (falls back to the MachineGuid if no GDID exists)

.OUTPUTS
PSCustomObject (default) or String (with -AsString).

.NOTES
Author: jjw(@thejjw)
Last Edit: Jul 2026
#>
    [CmdletBinding()]
    [OutputType([PSCustomObject], [string])]
    param(
        [switch] $AsString
    )

    # GDID: read the per-user LID (hex) and convert to the 'g:<decimal>' form.
    # Missing key/value or an unparseable LID all collapse to $null (GDID simply absent).
    $gdid = $null
    $lidHex = $null
    try {
        $lid = (Get-ItemProperty -Path 'HKCU:\SOFTWARE\Microsoft\IdentityCRL\ExtendedProperties' -ErrorAction Stop).LID
        if (-not [string]::IsNullOrWhiteSpace($lid)) {
            $lidHex = $lid
            $gdid = 'g:' + [System.Convert]::ToUInt64($lid, 16)
        }
    } catch {
        Write-Verbose "GDID unavailable: $($_.Exception.Message)"
    }

    # MachineGuid: documented installation GUID, present on every Windows install.
    $machineGuid = $null
    try {
        $machineGuid = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -ErrorAction Stop).MachineGuid
    } catch {
        Write-Verbose "MachineGuid unavailable: $($_.Exception.Message)"
    }

    # Primary = GDID when present, else fall back to MachineGuid.
    $primary = if ($gdid) { $gdid } else { $machineGuid }

    if ($AsString) {
        return $primary
    }

    return [PSCustomObject]@{
        Gdid        = $gdid
        LidHex      = $lidHex
        MachineGuid = $machineGuid
        Primary     = $primary
    }
}

function Install-ServerCertificateTrust {
    <#
.SYNOPSIS
Connects to an HTTPS server, retrieves its certificate chain, and installs selected certificates into Windows trust stores.

.DESCRIPTION
Useful for trusting dev servers, internal hosts, or self-signed certs so that browsers and clients stop complaining. 
By default, installs into CurrentUser; use -MachineStore for system-wide trust with elevation. 
You can choose to install Root, Intermediate, Leaf, or all certificates.

Supports two installation methods:
- X509Store: Direct .NET API installation (default)
- Certutil: Uses certutil.exe for installation

.PARAMETER Url
The full HTTPS URL of the server (e.g. https://localhost:8443).

.PARAMETER WhatToInstall
Selects certificate level: 'Root', 'Intermediate', 'Leaf', or 'All'.

.PARAMETER InstallMethod
Method to use for certificate installation: 'X509Store' (default) or 'Certutil'.

.PARAMETER MachineStore
If set, installs to LocalMachine stores (requires admin).

.PARAMETER SaveToFiles
If set, exports selected certificates to disk for inspection.

.PARAMETER OutDir
Folder where exported certificates go. Defaults to '.\certs'.

.PARAMETER SNIHost
Optional override for the hostname sent during TLS handshake.

.PARAMETER SkipCertValidation
Skip certificate validation during TLS connection (allows self-signed/invalid certs).

.PARAMETER WhatIfOnly
Fetch and export certificates, but skip installation steps.

.PARAMETER InstallEndEntity
Also installs the server certificate (end-entity) into the Personal (My) store. 
Only applies when using Certutil method.

.PARAMETER Force
Overwrites existing certificate files in OutDir if SaveToFiles is used.

.EXAMPLE
Install-ServerCertificateTrust -Url https://dev.local -WhatToInstall All -MachineStore

.EXAMPLE
Install-ServerCertificateTrust -Url https://api.example.com -InstallMethod Certutil -WhatIfOnly

.NOTES
Author: jjw(@thejjw)
Last Edit: Aug 2025
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $Url,

        [ValidateSet('Root', 'Intermediate', 'Leaf', 'All')]
        [string] $WhatToInstall = 'Root',

        [ValidateSet('X509Store', 'Certutil')]
        [string] $InstallMethod = 'X509Store',

        [switch] $MachineStore,
        [switch] $SaveToFiles,
        [string] $OutDir = (Join-Path $PWD 'certs'),
        [string] $SNIHost,
        [switch] $SkipCertValidation,
        [switch] $WhatIfOnly,
        [switch] $InstallEndEntity,
        [switch] $Force
    )

    # --- Internal helper functions ---
    # HashSet-based dedup by thumbprint; SslStream can return duplicate
    # chain elements depending on the server's chain configuration.
    function Get-UniqueByThumbprint {
        param([System.Collections.IEnumerable] $Certificates)
        $certList = @($Certificates)
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($cert in $certList) {
            if ($null -ne $cert -and $seen.Add($cert.Thumbprint)) { $cert }
        }
    }

    function Test-SelfSignedCertificate {
        param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)
        return ($Certificate.Subject -eq $Certificate.Issuer)
    }

    function Get-CertificateType {
        param(
            [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
            [bool] $IsFirstInChain = $false,
            [bool] $IsLastInChain = $false
        )
        
        $isSelfSigned = Test-SelfSignedCertificate -Certificate $Certificate
        
        # Check basic constraints extension for CA status
        $isCA = $false
        foreach ($ext in $Certificate.Extensions) {
            if ($ext -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
                $isCA = $ext.CertificateAuthority
                break
            }
        }
        
        # Position-based classification takes precedence
        if ($IsFirstInChain -and -not $isSelfSigned) { return "Leaf" }
        elseif ($IsLastInChain -or $isSelfSigned) { return "Root" }
        elseif ($isCA) { return "Intermediate" }
        else { return "Leaf" }
    }

    # Maps a certificate to the correct Windows store name (Root/CA/My)
    # for X509Store-based installation. Falls through to 'My' (Personal) for
    # end-entity certs that lack BasicConstraints.
    function Get-CertificateStoreName {
        param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)

        if (Test-SelfSignedCertificate -Certificate $Certificate) { return 'Root' }

        $bc = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' } | Select-Object -First 1
        if ($bc -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
            if ($bc.CertificateAuthority) { return 'CA' }
        }

        return 'My'
    }

    # Separate classification for certutil install planning -- uses
    # 'CA'/'EndEntity' labels instead of 'Intermediate'/'Leaf' to align
    # with certutil's own store naming (Root, CA, My).
    function Resolve-CertificateKind {
        param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)

        $isSelfSigned = Test-SelfSignedCertificate -Certificate $Certificate
        $isCA = $false
        
        foreach ($ext in $Certificate.Extensions) {
            if ($ext -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
                $isCA = $ext.CertificateAuthority
            }
        }

        if ($isCA -and $isSelfSigned) { return 'Root' }
        if ($isCA -and -not $isSelfSigned) { return 'CA' }
        return 'EndEntity'
    }

    function Save-CertificateAsFile {
        param(
            [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
            [string] $Directory,
            [switch] $Overwrite
        )
        
        # Improved CN extraction with better handling of escaped characters
        $subjectParts = $Certificate.Subject -split '(?<!\\),' | ForEach-Object { $_.Trim() }
        $cnPart = $subjectParts | Where-Object { $_ -like 'CN=*' } | Select-Object -First 1
        $cn = if ($cnPart) { $cnPart -replace '^CN=', '' -replace '\\(.)', '$1' } else { $null }
        
        if ([string]::IsNullOrWhiteSpace($cn)) { 
            $cn = $Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) 
        }
        if ([string]::IsNullOrWhiteSpace($cn)) { $cn = 'Unknown' }

        # Double-underscore separates human-readable name from thumbprint so
        # filenames stay unique across renewals without collisions.
        $safeName = $_ProfileHelpers.NewSafeFileNameFromCertificateName($cn, "cert")
        $thumb = $Certificate.Thumbprint -replace '\s', ''
        $fileBase = "{0}__{1}" -f $safeName, $thumb
        $path = Join-Path $Directory ($fileBase + '.cer')

        if ((-not $Overwrite) -and (Test-Path -LiteralPath $path)) {
            return $path
        }

        $bytes = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
        [IO.File]::WriteAllBytes($path, $bytes)
        return $path
    }

    function Format-CertutilArgument {
        param([string] $Argument)
        if ($Argument -match '\s') { return "`"$Argument`"" }
        return $Argument
    }

    # Launches certutil.exe via System.Diagnostics.Process instead of
    # direct invocation so we can capture stdout/stderr and check the exit
    # code -- certutil returns non-zero on failure but still writes to stderr
    # on partial success, so we need both streams.
    function Invoke-CertutilAddStore {
        param(
            [string] $StoreName,
            [string] $CertificatePath,
            [switch] $MachineStore
        )
        
        $certutil = $_ProfileHelpers.GetCertutilPath()
        $certutilArgs = @()
        if (-not $MachineStore) { $certutilArgs += '-user' }
        $certutilArgs += '-addstore'
        $certutilArgs += $StoreName
        $certutilArgs += $CertificatePath

        # Properly escape arguments that contain spaces
        $escapedArgs = $certutilArgs | ForEach-Object { Format-CertutilArgument $_ }
        $argumentString = $escapedArgs -join ' '

        Write-Verbose ("certutil {0}" -f $argumentString)
        
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $certutil
        $psi.Arguments = $argumentString
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $p = New-Object System.Diagnostics.Process
        $p.StartInfo = $psi
        
        try {
            [void]$p.Start()
            $stdout = $p.StandardOutput.ReadToEnd()
            $stderr = $p.StandardError.ReadToEnd()
            $p.WaitForExit()

            if ($p.ExitCode -ne 0) {
                throw "certutil failed (exit $($p.ExitCode)) for $CertificatePath to $StoreName. Error: $stderr`nOutput: $stdout"
            }
            else {
                Write-Verbose $stdout.Trim()
            }
        }
        finally {
            if ($p) { $p.Dispose() }
        }
    }

    # --- Permission validation ---
    if ($MachineStore -and -not (Test-IsAdministrator)) {
        throw "Must run PowerShell as Administrator to use -MachineStore."
    }

    $storeLocation = if ($MachineStore) { 'LocalMachine' } else { 'CurrentUser' }

    # --- Parse URL ---
    if ($Url -notmatch '^\w+://') { $Url = "https://${Url}" }
    $uri = [Uri]$Url
    $targetHost = $uri.Host
    $targetPort = if ($uri.IsDefaultPort) { 443 } else { $uri.Port }
    if (-not $SNIHost) { $SNIHost = $targetHost }

    Write-Verbose "Connecting to ${targetHost}:${targetPort} with SNI '${SNIHost}'"

    # --- TLS connection and cert retrieval ---
    $tcp = $null; $ssl = $null; $leaf = $null
    try {
        Write-Verbose "Establishing TCP connection to ${targetHost}:${targetPort}..."
        $tcp = [System.Net.Sockets.TcpClient]::new()
        $tcp.ReceiveTimeout = 10000
        $tcp.SendTimeout = 10000
        $tcp.Connect($targetHost, $targetPort)
        
        # Certificate validation callback configuration
        # GetNewClosure() captures $serverChainElements by reference so both
        # branches of the callback can populate it during the TLS handshake.
        # We always return $true to let the handshake complete even with
        # invalid certs -- the user explicitly opted in via -SkipCertValidation
        # or wants to inspect chain issues via -WhatIfOnly.
        $serverChainElements = [System.Collections.ArrayList]::new()
        $certCallback = if ($SkipCertValidation) {
            { param($s, $c, $chain, $errors)
                if ($chain) { foreach ($e in $chain.ChainElements) { [void]$serverChainElements.Add($e.Certificate) } }
                return $true 
            }.GetNewClosure()
        }
        else {
            { param($s, $c, $chain, $errors) 
                if ($chain) { foreach ($e in $chain.ChainElements) { [void]$serverChainElements.Add($e.Certificate) } }
                if ($errors -ne [System.Net.Security.SslPolicyErrors]::None) {
                    Write-Warning "TLS certificate validation errors: $errors"
                }
                return $true  # Still proceed but warn about issues
            }.GetNewClosure()
        }
        
        $ssl = [System.Net.Security.SslStream]::new($tcp.GetStream(), $false, $certCallback)
        $ssl.AuthenticateAsClient($SNIHost)
        $leaf = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
        Write-Verbose "Successfully retrieved server certificate: $($leaf.Subject)"
    }
    catch {
        throw "Failed to retrieve certificate from ${targetHost}:${targetPort}. $_"
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        if ($tcp) { $tcp.Dispose() }
    }

    # --- Chain building ---
    # Prefer certs collected by the validation callback (they reflect what the
    # server actually sent). Fall back to X509Chain.Build() when the callback
    # didn't capture anything -- e.g. on older .NET Framework where the chain
    # parameter may be null in the callback.
    if ($serverChainElements.Count -gt 0) {
        $chainCertsRaw = $serverChainElements.ToArray()
    } else {
        $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
        $chain.ChainPolicy.RevocationMode = 'NoCheck'

        if ($InstallMethod -eq 'Certutil') {
            # More extensive verification flags for certutil method
            $chain.ChainPolicy.RevocationFlag = [System.Security.Cryptography.X509Certificates.X509RevocationFlag]::EndCertificateOnly
            $chain.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(20)
            $chain.ChainPolicy.VerificationFlags = `
                [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreCertificateAuthorityRevocationUnknown `
                -bor [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreCtlSignerRevocationUnknown `
                -bor [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreEndRevocationUnknown `
                -bor [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreRootRevocationUnknown
        }
        else {
            $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
        }
        
        $buildResult = $chain.Build($leaf)
        if (-not $buildResult -and $InstallMethod -eq 'Certutil') {
            Write-Warning "Certificate chain building incomplete. Some intermediate certificates may be missing. Chain status: $($chain.ChainStatus | ForEach-Object { $_.Status })"
        }
        $chainCertsRaw = @($chain.ChainElements | ForEach-Object { $_.Certificate })
    }
    $elements = @(Get-UniqueByThumbprint -Certificates $chainCertsRaw)

    if (-not $elements -or $elements.Count -eq 0) {
        $elements = @($leaf)
        Write-Warning "Server did not provide a certificate chain. Using only leaf certificate."
    }

    # Chain is ordered leaf-first from the TLS handshake, so root is the
    # last element. Intermediates are everything between leaf and root.
    # --- Certificate selection helpers ---
    function Get-RootCert { param($e) if ($e.Count -gt 0) { $e[-1] } }
    function Get-Intermediates { param($e) if ($e.Count -gt 2) { $e[1..($e.Count - 2)] } else { @() } }

    # --- Select certificates to work with ---
    $toInstall = switch ($WhatToInstall) {
        'Root' { @(Get-RootCert $elements) | Where-Object { $_ } }
        'Intermediate' { @(Get-Intermediates $elements) | Where-Object { $_ } }
        'Leaf' { @($leaf) | Where-Object { $_ } }
        'All' { $elements | Where-Object { $_ } }
    }

    if (-not $toInstall -or $toInstall.Count -eq 0) {
        throw "No certificates selected for '${WhatToInstall}'."
    }

    # --- Optional export to files ---
    if ($SaveToFiles) {
        if (-not (Test-Path $OutDir)) { 
            $null = New-Item -ItemType Directory -Path $OutDir -Force
            Write-Verbose "Created output directory: ${OutDir}"
        }
        
        foreach ($cert in $toInstall) {
            if ($InstallMethod -eq 'Certutil') {
                # Certutil method uses Save-CertificateAsFile
                $path = Save-CertificateAsFile -Certificate $cert -Directory $OutDir -Overwrite:$Force
                Write-Verbose "Exported: ${path}"
            }
            else {
                # X509Store method uses simpler export
                $safeName = $_ProfileHelpers.NewSafeFileNameFromCertificateName($cert.Subject)
                $filePath = Join-Path $OutDir ("${safeName}-${cert.Thumbprint}.cer")
                [IO.File]::WriteAllBytes($filePath, $cert.Export('Cert'))
                Write-Verbose "Exported: ${filePath}"
            }
        }
        
        Write-Host "Exported $($toInstall.Count) certificate(s) to: ${OutDir}"
    }

    # --- Installation planning (for Certutil method) ---
    if ($InstallMethod -eq 'Certutil') {
        $plan = @()
        foreach ($cert in $toInstall) {
            $type = Resolve-CertificateKind -Certificate $cert
            $path = if ($SaveToFiles) {
                # Already saved, just get the path
                $safeName = $_ProfileHelpers.NewSafeFileNameFromCertificateName($cert.Subject)
                Join-Path $OutDir ("${safeName}-${cert.Thumbprint}.cer")
            }
            else {
                # Need to save to temp for certutil
                $tempDir = if (-not (Test-Path $OutDir)) {
                    $null = New-Item -ItemType Directory -Path $OutDir -Force
                    $OutDir
                }
                else { $OutDir }
                Save-CertificateAsFile -Certificate $cert -Directory $tempDir -Overwrite:$Force
            }

            $store = switch ($type) {
                'Root' { 'Root' }
                'CA' { 'CA' }
                'EndEntity' {
                    if ($InstallEndEntity) { 'My' } else { $null }
                }
                default { $null }
            }

            $plan += [pscustomobject]@{
                Subject     = $cert.Subject
                Thumbprint  = $cert.Thumbprint -replace '\s', ''
                Type        = $type
                Path        = $path
                Store       = $store
                Certificate = $cert
            }
        }

        # Display plan
        Write-Host "`nCertificate installation plan:"
        foreach ($item in $plan) {
            $storeLabel = if ($item.Store) { $item.Store } else { '(skip install)' }
            Write-Host (" - {0} [{1}] -> {2}" -f $item.Subject, $item.Type, $storeLabel)
        }

        if ($WhatIfOnly) {
            Write-Host "`nWhatIfOnly specified: no installation attempted."
            Write-Host "`n--- Certificate Chain Summary ---"
            Write-Host "Target server: ${targetHost}:${targetPort}"
            Write-Host "Leaf:   ${leaf.Subject} [${leaf.Thumbprint}]"
            Write-Host "Chain:"
            for ($i = 0; $i -lt $elements.Count; $i++) {
                $tag = if ($i -eq 0) { '[Leaf]' } elseif ($i -eq $elements.Count - 1) { '[Root]' } else { '[Interm]' }
                Write-Host ("  ${tag} ${elements[$i].Subject} [${elements[$i].Thumbprint}]")
            }
            return $plan
        }

        # Install using certutil
        foreach ($item in $plan | Where-Object { $_.Store }) {
            try {
                Invoke-CertutilAddStore -StoreName $item.Store -CertificatePath $item.Path -MachineStore:$MachineStore
                Write-Host ("Installed via certutil: {0} -> {1}" -f (Split-Path -Leaf $item.Path), $item.Store)
            }
            catch {
                Write-Warning "Failed to install $($item.Path) into store $($item.Store): $($_.Exception.Message)"
            }
        }
    }
    else {
        # Install using X509Store method
        if ($WhatIfOnly) {
            Write-Host "`nWhatIfOnly specified: no installation attempted (X509Store method)."
        }
        else {
            foreach ($cert in $toInstall) {
                if ($WhatToInstall -eq 'Leaf' -and -not (Test-SelfSignedCertificate -Certificate $cert)) {
                    Write-Warning "Skipping non-self-signed leaf certificate. Install its issuer instead."
                    continue
                }

                $storeName = Get-CertificateStoreName -Certificate $cert
                
                # Skip end-entity certs unless explicitly requested -- installing
                # a server cert into the Personal store is rarely needed for
                # trust and can cause confusion with SChannel cert selection.
                if ($storeName -eq 'My' -and -not $InstallEndEntity -and $WhatToInstall -ne 'Leaf') {
                    Write-Verbose "Skipping end-entity certificate (use -InstallEndEntity to include)"
                    continue
                }

                $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, $storeLocation)
                $store.Open('ReadWrite')
                try {
                    $existing = $store.Certificates.Find('FindByThumbprint', $cert.Thumbprint, $false)
                    if ($existing.Count -eq 0) {
                        $store.Add($cert)
                        Write-Host ("Installed via X509Store: ${cert.Subject} => ${storeLocation}\${storeName}")
                    }
                    else {
                        Write-Host ("Already present: ${cert.Subject} in ${storeLocation}\${storeName}")
                    }
                }
                finally {
                    $store.Close()
                }
            }
        }
    }

    # --- Summary ---
    Write-Host "`n--- Certificate Chain Summary ---"
    Write-Host "Target server: ${targetHost}:${targetPort}"
    Write-Host "Leaf:   ${leaf.Subject} [${leaf.Thumbprint}]"
    Write-Host "Chain:"
    for ($i = 0; $i -lt $elements.Count; $i++) {
        $tag = if ($i -eq 0) { '[Leaf]' } elseif ($i -eq $elements.Count - 1) { '[Root]' } else { '[Intermediate]' }
        Write-Host ("  ${tag} ${elements[$i].Subject} [${elements[$i].Thumbprint}]")
    }
}

function Export-TlsCertificates {
    <#
.SYNOPSIS
Retrieves and exports TLS certificates from a remote server without installing them.

.DESCRIPTION
Connects to a remote server via TLS, retrieves the certificate chain, and exports
selected certificates to files in PEM and/or DER format. Does not modify the 
Windows certificate store. Useful for certificate analysis, backup, or 
importing into other systems.

.PARAMETER TargetHost
The hostname or IP address of the target server to retrieve certificates from.

.PARAMETER TargetPort
The TCP port to connect to. Defaults to 443 (HTTPS).

.PARAMETER SNIHost
The Server Name Indication (SNI) hostname to use during TLS handshake.
Defaults to the same value as TargetHost. Useful for servers hosting 
multiple certificates.

.PARAMETER WhatToExport
Specifies which certificates from the chain to export:
- 'Root': Only the root CA certificate
- 'Intermediate': Only intermediate CA certificates  
- 'Leaf': Only the server certificate
- 'All': All certificates in the chain (default)

.PARAMETER OutDir
Directory path where exported certificate files will be saved.
Defaults to ".\certificates". Directory will be created if it doesn't exist.

.PARAMETER Format
Certificate export format:
- 'PEM': Base64 encoded with BEGIN/END markers
- 'DER': Binary format
- 'Both': Export in both formats (default)

.PARAMETER NoExport
Switch to only display certificate information without exporting files.
Useful for certificate analysis and troubleshooting.

.OUTPUTS
PSCustomObject with properties:
- LeafCertificate: The server certificate
- CertificateChain: Array of all certificates in chain
- ExportedCertificates: Array of certificates that were exported
- OutputDirectory: Path where files were saved (null if -NoExport)

.EXAMPLE
Export-TlsCertificates -TargetHost "google.com"

Exports all certificates from google.com:443 in both PEM and DER formats
to the .\certificates directory.

.EXAMPLE
Export-TlsCertificates -TargetHost "github.com" -WhatToExport "Intermediate" -Format "PEM"

Exports only intermediate CA certificates from github.com in PEM format.

.EXAMPLE
Export-TlsCertificates -TargetHost "example.com" -NoExport

Retrieves and displays certificate information from example.com without
saving any files.

.EXAMPLE
Export-TlsCertificates -TargetHost "internal.company.com" -TargetPort 8443 -SNIHost "api.company.com"

Connects to internal.company.com:8443 using SNI hostname api.company.com
and exports all certificates.

.EXAMPLE
$result = Export-TlsCertificates -TargetHost "microsoft.com" -OutDir "C:\temp\certs"
$result.LeafCertificate.Subject

Exports certificates to custom directory and examines the leaf certificate.

.NOTES
Requires .NET Framework with System.Net.Security.SslStream support.
Certificate validation is bypassed during retrieval to allow analysis of
invalid or self-signed certificates.

Author: jjw(@thejjw)
Last Edit: Aug 2025

.LINK
https://docs.microsoft.com/en-us/dotnet/api/system.net.security.sslstream
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetHost,
        
        [Parameter(Mandatory = $false)]
        [int]$TargetPort = 443,
        
        [Parameter(Mandatory = $false)]
        [string]$SNIHost = $TargetHost,
        
        [Parameter(Mandatory = $false)]
        [ValidateSet('Root', 'Intermediate', 'Leaf', 'All')]
        [string]$WhatToExport = 'All',
        
        [Parameter(Mandatory = $false)]
        [string]$OutDir = ".\certificates",
        
        [Parameter(Mandatory = $false)]
        [ValidateSet('PEM', 'DER', 'Both')]
        [string]$Format = 'Both',
        
        [Parameter(Mandatory = $false)]
        [switch]$NoExport
    )
    
    # --- Internal helper functions ---
    function Get-UniqueByThumbprint {
        param([System.Collections.IEnumerable] $Certificates)
        $certList = @($Certificates)
        $seen = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($cert in $certList) {
            if ($null -ne $cert -and $seen.Add($cert.Thumbprint)) { $cert }
        }
    }

    function Test-SelfSignedCertificate {
        param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate)
        return ($Certificate.Subject -eq $Certificate.Issuer)
    }

    function Get-CertificateType {
        param(
            [System.Security.Cryptography.X509Certificates.X509Certificate2] $Certificate,
            [bool] $IsFirstInChain = $false,
            [bool] $IsLastInChain = $false
        )
        
        $isSelfSigned = Test-SelfSignedCertificate -Certificate $Certificate
        
        # Check basic constraints extension for CA status
        $isCA = $false
        foreach ($ext in $Certificate.Extensions) {
            if ($ext -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
                $isCA = $ext.CertificateAuthority
                break
            }
        }
        
        # Position-based classification takes precedence
        if ($IsFirstInChain -and -not $isSelfSigned) { return "Leaf" }
        elseif ($IsLastInChain -or $isSelfSigned) { return "Root" }
        elseif ($isCA) { return "Intermediate" }
        else { return "Leaf" }
    }
    
    Write-Host "Connecting to ${TargetHost}:${TargetPort} (SNI: ${SNIHost})"
    Write-Verbose "Target server: ${TargetHost}:${TargetPort}"
    
    # --- TLS connection and cert retrieval ---
    $tcp = $null; $ssl = $null; $leaf = $null
    try {
        Write-Verbose "Establishing TCP connection to ${TargetHost}:${TargetPort}..."
        $tcp = [System.Net.Sockets.TcpClient]::new()
        $tcp.Connect($TargetHost, $TargetPort)
        $serverChainElements = [System.Collections.ArrayList]::new()
        $ssl = [System.Net.Security.SslStream]::new(
            $tcp.GetStream(), $false,
            { param($sslSender, $cert, $chain, $errors)
                if ($chain) { foreach ($e in $chain.ChainElements) { [void]$serverChainElements.Add($e.Certificate) } }
                return $true
            }.GetNewClosure()
        )
        $ssl.AuthenticateAsClient($SNIHost)
        $leaf = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($ssl.RemoteCertificate)
        Write-Verbose "Successfully retrieved server certificate from ${TargetHost}:${TargetPort}"
    }
    catch {
        throw "Failed to retrieve certificate from ${TargetHost}:${TargetPort}. $_"
    }
    finally {
        if ($ssl) { $ssl.Dispose() }
        if ($tcp) { $tcp.Dispose() }
    }

    # --- Chain building ---
    if ($serverChainElements.Count -gt 0) {
        $chainCertsRaw = $serverChainElements.ToArray()
    } else {
        $chain = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
        $chain.ChainPolicy.RevocationMode = 'NoCheck'
        $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
        $null = $chain.Build($leaf)
        $chainCertsRaw = @($chain.ChainElements | ForEach-Object { $_.Certificate })
    }
    $elements = @(Get-UniqueByThumbprint -Certificates $chainCertsRaw)

    if (-not $elements -or $elements.Count -eq 0) {
        $elements = @($leaf)
        Write-Warning "Server did not provide a certificate chain. Using only leaf certificate."
    }

    # --- Helper functions for certificate selection ---
    function Get-RootCert { param($e) if ($e.Count -gt 0) { $e[-1] } }
    function Get-Intermediates { param($e) if ($e.Count -gt 2) { $e[1..($e.Count - 2)] } else { @() } }

    # --- Certificate selection and filtering ---
    $toExport = switch ($WhatToExport) {
        'Root' { @(Get-RootCert $elements) | Where-Object { $_ } }
        'Intermediate' { @(Get-Intermediates $elements) | Where-Object { $_ } }
        'Leaf' { @($leaf) | Where-Object { $_ } }
        'All' { $elements | Where-Object { $_ } }
    }

    if (-not $toExport -or $toExport.Count -eq 0) {
        throw "No certificates were obtained from ${TargetHost}:${TargetPort} for export type '${WhatToExport}'."
    }

    # --- File export operations ---
    if (-not $NoExport) {
        if (-not (Test-Path $OutDir)) { 
            $null = New-Item -ItemType Directory -Path $OutDir -Force
            Write-Host "Created output directory: ${OutDir}"
        }
        
        foreach ($cert in $toExport) {
            # Safe filename generation
            $safeName = $_ProfileHelpers.NewSafeFileNameFromCertificateName($cert.Subject)
            $certType = Get-CertificateType -Certificate $cert `
                -IsFirstInChain ($cert -eq $elements[0]) `
                -IsLastInChain ($cert -eq $elements[-1])
            $thumbprint = $cert.Thumbprint.Substring(0, 8)  # First 8 chars of thumbprint
            $baseFileName = "${safeName}_${certType}_${thumbprint}"
            
            # Format-specific export
            if ($Format -eq 'DER' -or $Format -eq 'Both') {
                $derPath = Join-Path $OutDir "${baseFileName}.cer"
                [IO.File]::WriteAllBytes($derPath, $cert.Export('Cert'))
                Write-Host "Exported DER: ${derPath}"
            }
            
            if ($Format -eq 'PEM' -or $Format -eq 'Both') {
                $pemPath = Join-Path $OutDir "${baseFileName}.pem"
                # Explicit CRLF line endings match what most tools (OpenSSL, certutil)
                # expect on Windows; .NET's InsertLineBreaks produces LF-only.
                $pemContent = @(
                    "-----BEGIN CERTIFICATE-----"
                    [Convert]::ToBase64String($cert.Export('Cert'), 'InsertLineBreaks')
                    "-----END CERTIFICATE-----"
                ) -join "`r`n"
                [IO.File]::WriteAllText($pemPath, $pemContent)
                Write-Host "Exported PEM: ${pemPath}"
            }
        }
        
        Write-Host "`nExported $($toExport.Count) certificate(s) to: ${OutDir}"
    }

    # --- Certificate chain summary display ---
    Write-Host "`n--- Certificate Chain Summary ---"
    Write-Host "Target server: ${TargetHost}:${TargetPort}"
    Write-Host "Leaf Certificate:"
    Write-Host "  Subject: $($leaf.Subject)"
    Write-Host "  Issuer:  $($leaf.Issuer)"
    Write-Host "  Thumbprint: $($leaf.Thumbprint)"
    Write-Host "  Valid From: $($leaf.NotBefore)"
    Write-Host "  Valid To:   $($leaf.NotAfter)"
    
    Write-Host "`nComplete Chain:"
    for ($i = 0; $i -lt $elements.Count; $i++) {
        $cert = $elements[$i]
        $type = Get-CertificateType -Certificate $cert `
            -IsFirstInChain ($i -eq 0) `
            -IsLastInChain ($i -eq $elements.Count - 1)
        $tag = if ($i -eq 0) { '[Leaf]' } elseif ($i -eq $elements.Count - 1) { '[Root]' } else { '[Intermediate]' }
        Write-Host "  ${tag} [${type}] $($cert.Subject) [$($cert.Thumbprint)]"
    }
    
    # --- Return certificate objects for further processing ---
    return [PSCustomObject]@{
        LeafCertificate      = $leaf
        CertificateChain     = $elements
        ExportedCertificates = $toExport
        OutputDirectory      = if (-not $NoExport) { $OutDir } else { $null }
        TargetHost           = $TargetHost
        TargetPort           = $TargetPort
        SNIHost              = $SNIHost
    }
}

function Lock-File {
    <#
.SYNOPSIS
Completely locks down a file by removing all explicit and inherited access rules.

.DESCRIPTION
The Lock-File function disables inheritance on the specified file and removes
all access control entries (ACEs). This leaves the file with no access rules,
effectively preventing all users (including Administrators) from accessing it
until permissions are explicitly restored.

.PARAMETER Path
The full path to the file you want to lock down.

.EXAMPLE
Lock-File -Path "C:\Path\To\Secret.txt"

Locks down the file Secret.txt so that no one has access.

.NOTES
- You may need to run PowerShell as Administrator if the file is in a protected location.
- To restore access, you must take ownership and reapply permissions manually

Author: jjw(@thejjw)
Last Edit: Sept 2025
#>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path $Path)) {
        Write-Error "The file '$Path' does not exist."
        return
    }

    try {
        # Get current ACL
        $acl = Get-Acl $Path

        # Disable inheritance and remove inherited rules
        $acl.SetAccessRuleProtection($true, $false)

        # Remove any explicit rules that might remain
        $acl.Access | ForEach-Object {
            $acl.RemoveAccessRule($_) | Out-Null
        }

        # Apply the stripped ACL back to the file
        Set-Acl -Path $Path -AclObject $acl

        Write-Output "File '$Path' has been locked down. Current access rules:"

        $rules = (Get-Acl $Path).Access
        if ($rules.Count -eq 0) {
            Write-Output "  [Empty: no access rules](expected result)"
        }
        else {
            $rules
            Write-Error "some access rules are detected(unexpected result)"
        }
    }
    catch {
        Write-Error "Failed to lock down file '$Path'. Error: $_"
    }
}

function Convert-VideoWithTransposeIntelQuickSync {
    <#
.SYNOPSIS
Rotates a video 90 degrees using Intel Quick Sync hardware acceleration.

.DESCRIPTION
Transposes (rotates) video files 90 degrees clockwise or counter-clockwise using Intel Quick Sync
encoding. Outputs an HEVC-encoded MKV file with AAC audio. Hardware acceleration via Intel QSV
significantly speeds up transcoding compared to software processing.

.PARAMETER InputFile
The full path to the input video file to rotate.

.PARAMETER CounterClockwise
If specified, rotates the video 90 degrees counter-clockwise. By default, rotates clockwise.

.PARAMETER Quality
HEVC quality level (0-51). Lower values mean higher quality. Defaults to 15.

.EXAMPLE
Convert-VideoWithTransposeIntelQuickSync -InputFile "C:\Videos\input.mp4"

Rotates input.mp4 90 degrees clockwise and saves as input_v.mkv.

.EXAMPLE
Convert-VideoWithTransposeIntelQuickSync -InputFile "C:\Videos\video.mov" -CounterClockwise

Rotates video.mov 90 degrees counter-clockwise and saves as video_v.mkv.

.EXAMPLE
Convert-VideoWithTransposeIntelQuickSync -InputFile "C:\Videos\video.mp4" -Quality 20

Rotates video.mp4 with quality level 20 (lower quality, faster encoding).

.NOTES
Requires ffmpeg with Intel QSV support and compatible Intel GPU hardware.
Output file is appended with "_v.mkv" suffix and saved in the same directory as the input.

Quality Presets (HEVC 0-51 scale, lower = better quality):
- 0-10:   Very high quality (slow encoding, ~0.5x speed)
- 11-18:  High quality (medium speed, ~1-2x speed) - DEFAULT RANGE (15)
- 19-28:  Medium/Normal quality (good balance, ~3-5x speed)
- 29-38:  Lower quality (fast encoding, ~5-10x speed)
- 39-51:  Very low quality (very fast, ~10x+ speed)

Quality 8 for archival/high-quality use cases
Quality 20 for balanced quality/speed
Quality 32 for fast encoding with acceptable quality loss

Author: jjw(@thejjw)
Last Edit: Mar 2026
#>
    param (
        [Parameter(Mandatory = $true)]
        [string]$InputFile,
        [switch]$CounterClockwise,
        [Parameter(Mandatory = $false)]
        [ValidateRange(0, 51)]
        [int]$Quality = 15,
        [switch]$Enhance
    )
    # Strip backtick escapes before [ and ] (PowerShell tab-completion artifact)
    $InputFile = $InputFile -replace '`(?=[\[\]])', ''
    $ResolvedInput = (Get-Item -LiteralPath $InputFile).FullName
    # Build output filename by appending "_v.mkv"
    $BaseName = [System.IO.Path]::GetFileNameWithoutExtension($ResolvedInput)
    $Directory = [System.IO.Path]::GetDirectoryName($ResolvedInput)
    if ([string]::IsNullOrEmpty($Directory)) {
        $Directory = "."
    }
    $OutputFile = Join-Path $Directory ($BaseName + "_v.mkv")
    # QSV vpp_qsv transpose operates in the GPU's video pipeline, avoiding CPU decode/encode
    if ($CounterClockwise) {
        $Mode = "vpp_qsv=transpose=cclock"
    }
    else {
        $Mode = "vpp_qsv=transpose=clock"
    }
    # Add detail enhancement if requested
    if ($Enhance) {
        $Mode = "${Mode}:detail=30"
    }
    # Pipe input through QSV hardware pipeline: decode -> transpose -> HEVC encode
    # -hwaccel qsv and -hwaccel_output_format qsv keep frames on the GPU throughout
    $ffmpegArgs = @(
        "-hwaccel", "qsv",
        "-hwaccel_output_format", "qsv",
        "-i", $ResolvedInput,
        "-vf", $Mode,
        "-c:v", "hevc_qsv",
        "-global_quality", $Quality,
        "-c:a", "aac",
        "-b:a", "192k",
        $OutputFile
    )
    Write-Host "Running ffmpeg on $ResolvedInput..."
    & ffmpeg @ffmpegArgs
}

function New-RandomDir {
    <#
.SYNOPSIS
Creates a new directory (random name by default) and changes into it.

.DESCRIPTION
New-RandomDir creates a directory inside the specified BasePath. If -Name is
not provided, a random human-readable name is generated. The command then
changes the current location to the newly created directory.

Random names prefer a leading color that no direct child directory of the base
path already uses. After three duplicate draws the last draw is accepted, and
both the rejected draws and that fallback are printed.

Optional switches allow initializing a git repository with a synthetic local
identity and writing the canonical AGENTS.md file. With both -Git and -Agents,
the generated AGENTS.md is recorded as the repository's initial commit.

.PARAMETER BasePath
The parent directory where the new directory will be created.
Defaults to the current location.

.PARAMETER Name
Explicit name for the directory. If omitted, a random name is generated.
Must be a simple directory name: path separators and trailing dots/spaces
are rejected so the new directory stays a direct child of the base path.

.PARAMETER Git
Initializes a git repository in the new directory and configures a local
identity using the format: username@hostname.local.

.PARAMETER Agents
Creates canonical AGENTS.md template file in the directory and records it as
the repository's first commit.
Requires -Git.

.PARAMETER Temp
Uses the user temp directory ($env:TEMP) as the base path instead of
the current location. Takes precedence over -BasePath.

.PARAMETER MaxAttempts
Maximum number of attempts (1-500) when generating a random directory name.

.EXAMPLE
nrd
Creates a randomly named directory in the current location and changes into it.

.EXAMPLE
nrd -Git
Creates a random directory, initializes git, and sets a synthetic local identity.

.EXAMPLE
nrd -Name scratch-api
Creates a directory with the specified name and changes into it.

.EXAMPLE
nrd -Temp -Git
Creates a random directory under $env:TEMP, initializes git.

.EXAMPLE
nrd -Git -Agents -Verbose
Creates a random directory, initializes git, creates agent templates,
and prints verbose output.

.NOTES
Alias: nrd
Author: jjw(@thejjw)
Last Edit: 2026-10

#>
    [CmdletBinding()]
    param(
        [string]$BasePath = (Get-Location).Path,
        [string]$Name,
        [switch]$Git,
        [switch]$Agents,
        [switch]$Temp,
        [ValidateRange(1, 500)]
        [int]$MaxAttempts = 50
    )

    if ($Agents -and -not $Git) {
        throw "-Agents requires -Git."
    }

    # Override base path to user temp directory when -Temp is specified
    if ($Temp) { $BasePath = $env:TEMP }

    # Retrieve randomized elements from global internal configuration
    $colors = $_NrdInternal.Colors
    $adjectives = $_NrdInternal.Adjectives
    $nouns = $_NrdInternal.Nouns

    if (-not (Test-Path -LiteralPath $BasePath)) {
        throw "Base path does not exist: $BasePath"
    }

    $BasePath = (Resolve-Path -LiteralPath $BasePath).Path
    Write-Verbose "Base path: $BasePath"

    if (-not $Name) {
        # Leading colors already used by direct child directories, so a fresh
        # scratch dir does not look like a sibling. Only tokens that are actual
        # colors count; "src-api" must not look like a color collision.
        $usedColors = @{}
        foreach ($entry in @(Get-ChildItem -LiteralPath $BasePath -Directory -ErrorAction SilentlyContinue)) {
            $prefix = ($entry.Name -split '-', 2)[0]
            if ($prefix -and $colors -contains $prefix.ToLowerInvariant()) {
                $usedColors[$prefix.ToLowerInvariant()] = $true
            }
        }

        # Up to three draws for an unused color; accept a duplicate afterwards
        # so creation still succeeds when the color pool is exhausted.
        $colorAttempts = 3
        $color = $null
        for ($c = 1; $c -le $colorAttempts; $c++) {
            $pick = $colors[(Get-Random -Minimum 0 -Maximum $colors.Count)]
            $color = $pick
            if (-not $usedColors.ContainsKey($pick)) { break }
            Write-Host ("Color '{0}' already leads an existing directory; retrying ({1}/{2})." -f $pick, $c, $colorAttempts) -ForegroundColor DarkGray
        }
        if ($usedColors.ContainsKey($color)) {
            Write-Host ("All {0} color draws are in use; using '{1}' anyway." -f $colorAttempts, $color) -ForegroundColor Yellow
        }

        for ($i = 1; $i -le $MaxAttempts; $i++) {
            $Name = '{0}-{1}-{2}' -f
            $color,
            $adjectives[(Get-Random -Minimum 0 -Maximum $adjectives.Count)],
            $nouns[(Get-Random -Minimum 0 -Maximum $nouns.Count)]

            $candidate = Join-Path $BasePath $Name
            Write-Verbose "Attempt ${i}: $candidate"

            if (-not (Test-Path -LiteralPath $candidate)) { break }
            $Name = $null
        }

        if (-not $Name) {
            throw "Failed to generate a unique directory name after $MaxAttempts attempts."
        }
    }

    $Path = Join-Path $BasePath $Name

    # Keep the directory a direct child of BasePath: reject separators ("a/b"),
    # parent hops ("../x"), and Windows-reserved trailing dots/spaces.
    if ($Name -match '[\\/:]' -or $Name -match '[. ]$') {
        throw "Name must be a simple directory name: $Name"
    }

    if (Test-Path -LiteralPath $Path) {
        throw "Directory already exists: $Path"
    }
    Write-Verbose "Creating directory: $Path"
    # New-Item uses -Path for literal names; stop before git if creation fails.
    $null = New-Item -ItemType Directory -Path $Path -ErrorAction Stop

    # A throw below (e.g. git setup failure) leaves the created directory in
    # place for inspection; the working directory only changes once every step
    # has succeeded.

    if ($Git) {
        $gitCmd = Get-Command git -ErrorAction SilentlyContinue
        if (-not $gitCmd) {
            Write-Warning "git not found on PATH. Skipping git setup."
        }
        else {
            $user = $env:USERNAME
            $hostName = $env:COMPUTERNAME
            $email = '{0}@{1}.local' -f $user.ToLower(), $hostName.ToLower()

            Write-Verbose "Initializing git repository"
            & git -C $Path init | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "git init failed for: $Path"
            }

            # Confirm the repository exists before writing repository-local config.
            & git -C $Path rev-parse --is-inside-work-tree *> $null
            if ($LASTEXITCODE -ne 0) {
                throw "git init did not create a repository at: $Path"
            }

            & git -C $Path config --local user.name $user
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to set local git user.name for: $Path"
            }

            & git -C $Path config --local user.email $email
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to set local git user.email for: $Path"
            }

            Write-Host ("Git identity: {0} <{1}>" -f $user, $email)
        }
    }

    if ($Agents) {
        Write-Verbose "Creating AGENTS.md (canonical)"

        # Write canonical AGENTS.md using the template defined in global internal
        # configuration. Windows PowerShell 5.1's -Encoding UTF8 emits a BOM, so
        # write BOM-free to match the profile's other file writers; the trailing
        # newline preserves the previous Set-Content line ending.
        [System.IO.File]::WriteAllText(
            (Join-Path $Path 'AGENTS.md'),
            $_NrdInternal.AgentsMarkdown + [Environment]::NewLine,
            [System.Text.UTF8Encoding]::new($false)
        )
    }

    # Record the scaffold as the repository's first commit so the generated
    # AGENTS.md is tracked from the start; the template tells agents never to
    # commit agent-context files, so it would otherwise stay untracked.
    if ($Git -and $Agents -and $gitCmd -and (Test-Path -LiteralPath (Join-Path $Path 'AGENTS.md'))) {
        & git -C $Path add -- AGENTS.md | Out-Null
        if ($LASTEXITCODE -eq 0) {
            & git -C $Path commit -q -m 'chore: scaffold with AGENTS.md' | Out-Null
        }
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Initial commit: chore: scaffold with AGENTS.md"
        }
        else {
            Write-Warning "Initial commit failed: $Path"
        }
    }

    Write-Verbose "Changing location to: $Path"
    Set-Location -LiteralPath $Path

    Get-Item -LiteralPath $Path
}

Set-Alias nrd New-RandomDir

function Invoke-LoginAudit {
    <#
.SYNOPSIS
  Audits Windows login activity for the last N hours and writes a Markdown report.

.DESCRIPTION
  Reads the Security event log for logon-related events, summarizes them, and
  produces a human-readable Markdown file you can skim yourself and raw event
  data for further analysis. Raw event data is saved alongside as CSV so
  you can drill into specific rows.

.EXAMPLE
    Invoke-LoginAudit
    Invoke-LoginAudit -Hours 168 -OutDir C:\audits

.PARAMETER Hours
  How many hours back to look. Default 48.

.PARAMETER OutDir
  Where to write the report and CSVs. Default: cwd

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-04

    Tip: you can add the function declaration to $PROFILE then call it on future shell sessions with ease
    (note that script execution policy should allow local script execution at least, i.e. RemoteSigned)
#>
    [CmdletBinding()]
    param(
        [int]$Hours = 48,
        [string]$OutDir = (Get-Location).Path
    )

    $ErrorActionPreference = 'Stop'

    # Fail fast if not elevated - Security event log read requires admin
    $currentPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Invoke-LoginAudit requires an elevated PowerShell session (reading the Security event log needs Administrator rights).'
    }

    if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir | Out-Null }

    $since = (Get-Date).AddHours(-$Hours)
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $reportMd = Join-Path $OutDir "login-audit-$stamp.md"
    $successCsv = Join-Path $OutDir "4624-success-$stamp.csv"
    $failCsv = Join-Path $OutDir "4625-failed-$stamp.csv"

    $logonTypeMap = @{
        2  = 'Interactive'
        3  = 'Network'
        4  = 'Batch'
        5  = 'Service'
        7  = 'Unlock'
        8  = 'NetworkCleartext'
        9  = 'NewCredentials'
        10 = 'RemoteInteractive(RDP)'
        11 = 'CachedInteractive'
    }

    # 4625 sub-status codes -> plain English (common ones)
    $subStatusMap = @{
        '0xC0000064' = 'User does not exist'
        '0xC000006A' = 'Bad password'
        '0xC000006D' = 'Bad username or password'
        '0xC000006F' = 'Outside allowed hours'
        '0xC0000070' = 'Workstation restriction'
        '0xC0000071' = 'Password expired'
        '0xC0000072' = 'Account disabled'
        '0xC0000193' = 'Account expired'
        '0xC0000224' = 'Password must change'
        '0xC0000234' = 'Account locked out'
        '0xC000015B' = 'Logon type not granted'
    }

    function Get-Events($id) {
        try {
            Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = $id; StartTime = $since } -ErrorAction Stop
        }
        catch [System.Exception] {
            if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { @() } else { throw }
        }
    }

    function Format-MdTable($rows, $columns) {
        if (-not $rows) { return "_(none)_`n" }
        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.AppendLine('| ' + ($columns -join ' | ') + ' |')
        [void]$sb.AppendLine('|' + (($columns | ForEach-Object { '---' }) -join '|') + '|')
        foreach ($r in $rows) {
            $cells = $columns | ForEach-Object {
                $v = $r.$_
                if ($null -eq $v -or $v -eq '') { '-' } else { ($v -replace '\|', '\|') }
            }
            [void]$sb.AppendLine('| ' + ($cells -join ' | ') + ' |')
        }
        $sb.ToString()
    }

    Write-Host "Collecting events since $since ..." -ForegroundColor Cyan

    $raw4624 = Get-Events 4624
    $raw4625 = Get-Events 4625
    $raw4634 = Get-Events 4634
    $raw4647 = Get-Events 4647
    $raw4740 = try {
        Get-WinEvent -FilterHashtable @{LogName = 'Security'; Id = 4740; StartTime = (Get-Date).AddDays(-30) } -ErrorAction Stop
    }
    catch { @() }
    $raw4800 = Get-Events 4800
    $raw4801 = Get-Events 4801

    $ok = $raw4624 | ForEach-Object {
        $lt = [int]$_.Properties[8].Value
        [PSCustomObject]@{
            Time          = $_.TimeCreated
            User          = $_.Properties[5].Value
            Domain        = $_.Properties[6].Value
            LogonType     = $lt
            LogonTypeName = $logonTypeMap[$lt]
            Workstation   = $_.Properties[11].Value
            IP            = $_.Properties[18].Value
            LogonProcess  = $_.Properties[9].Value
            AuthPackage   = $_.Properties[10].Value
            ProcessName   = $_.Properties[17].Value
        }
    }

    $fail = $raw4625 | ForEach-Object {
        $lt = [int]$_.Properties[10].Value
        $sub = ('0x{0:X}' -f [int64]$_.Properties[9].Value)
        [PSCustomObject]@{
            Time          = $_.TimeCreated
            User          = $_.Properties[5].Value
            Domain        = $_.Properties[6].Value
            LogonType     = $lt
            LogonTypeName = $logonTypeMap[$lt]
            Status        = ('0x{0:X}' -f [int64]$_.Properties[7].Value)
            SubStatus     = $sub
            Reason        = $subStatusMap[$sub]
            Workstation   = $_.Properties[13].Value
            IP            = $_.Properties[19].Value
            ProcessName   = $_.Properties[18].Value
        }
    }

    if ($ok) { $ok   | Export-Csv -NoTypeInformation -Path $successCsv }
    if ($fail) { $fail | Export-Csv -NoTypeInformation -Path $failCsv }

    # Logon types that indicate a real person at a keyboard (interactive, unlock, RDP, cached)
    $humanTypes = 2, 7, 10, 11
    $human = $ok | Where-Object { $_.LogonType -in $humanTypes }
    # Network (type 3) logons from real user accounts are worth reviewing -- these represent
    # remote access to this machine via SMB, WinRM, etc.
    $netNonSys = $ok | Where-Object {
        $_.LogonType -eq 3 -and
        $_.User -notin 'SYSTEM', 'ANONYMOUS LOGON', 'LOCAL SERVICE', 'NETWORK SERVICE' -and
        $_.IP -and $_.IP -ne '-'
    }

    # Flag non-loopback IPs on interactive/unlock events - unusual for console sign-in
    $remoteHumanFlags = $human | Where-Object { $_.IP -and $_.IP -ne '-' -and $_.IP -ne '127.0.0.1' -and $_.IP -ne '::1' }

    # Flag human logons outside business hours -- often worth investigating for compromised accounts
    $offHours = $human | Where-Object { $_.Time.Hour -lt 6 -or $_.Time.Hour -ge 22 }

    $userBreakdown = $ok | Group-Object User, LogonTypeName |
    Sort-Object Count -Descending |
    ForEach-Object {
        [PSCustomObject]@{
            Count = $_.Count
            Group = $_.Name
        }
    }

    $computer = $env:COMPUTERNAME
    $now = Get-Date
    $windowEnd = $now.ToString('yyyy-MM-dd HH:mm:ss')
    $windowStart = $since.ToString('yyyy-MM-dd HH:mm:ss')

    $md = @()
    $md += "# Login Activity Report - $computer"
    $md += ""
    $md += "- **Window:** $windowStart -> $windowEnd  (last $Hours hours)"
    $md += "- **Generated:** $now"
    $md += "- **Generated by:** ``Invoke-LoginAudit``"
    $csvRefs = @()
    if (Test-Path $successCsv) { $csvRefs += "``$successCsv``" }
    if (Test-Path $failCsv) { $csvRefs += "``$failCsv``" }
    if ($csvRefs) { $md += "- **Raw CSVs:** " + ($csvRefs -join ', ') }
    $md += ""
    $md += "## Totals"
    $md += ""
    $md += "| Event | Count | Meaning |"
    $md += "|---|---:|---|"
    $md += "| 4624 Successful logon | $($ok.Count) | All successful session creations |"
    $md += "| 4625 Failed logon | $($fail.Count) | Bad passwords / rejected auth |"
    $md += "| 4634 Logoff | $(($raw4634 | Measure-Object).Count) | Session teardowns |"
    $md += "| 4647 User-initiated logoff | $(($raw4647 | Measure-Object).Count) | Explicit sign-outs |"
    $md += "| 4740 Lockouts (last 30d) | $(($raw4740 | Measure-Object).Count) | Account lockouts |"
    $md += "| 4800 Lock | $(($raw4800 | Measure-Object).Count) | Workstation locks |"
    $md += "| 4801 Unlock | $(($raw4801 | Measure-Object).Count) | Workstation unlocks |"
    $md += ""

    $md += "## Automatic flags"
    $md += ""
    $flags = @()
    if ($fail.Count -gt 0) { $flags += "- **$($fail.Count) failed logon attempts** - see the failures table below." }
    if ((($raw4740 | Measure-Object).Count) -gt 0) { $flags += "- **Account lockouts occurred** in the last 30 days." }
    if ($remoteHumanFlags) { $flags += "- **$($remoteHumanFlags.Count) human-type logons recorded a non-loopback source IP** - unusual for a console sign-in." }
    if ($offHours) { $flags += "- **$($offHours.Count) human-type logons outside 06:00-22:00** - double-check these are yours." }
    if ($netNonSys) { $flags += "- **$($netNonSys.Count) non-SYSTEM network logons** from remote hosts - confirm each source is expected." }
    if (-not $flags) { $flags += "_No automatic flags raised. Still eyeball the tables below._" }
    $md += $flags
    $md += ""

    $md += "## Breakdown by user + logon type (4624)"
    $md += ""
    $md += (Format-MdTable $userBreakdown @('Count', 'Group'))

    $md += "## Human-type logons (Interactive / Unlock / RDP / CachedInteractive)"
    $md += ""
    $md += "Logon types 2, 7, 10, 11. These are the events that represent a real person signing in."
    $md += ""
    $md += (Format-MdTable ($human | Sort-Object Time -Descending) @('Time', 'User', 'Domain', 'LogonTypeName', 'Workstation', 'IP'))

    $md += "## Network logons from non-SYSTEM accounts (type 3)"
    $md += ""
    $md += "Remote access to this machine (SMB shares, WinRM, etc.) that used a real user credential."
    $md += ""
    $md += (Format-MdTable ($netNonSys | Sort-Object Time -Descending) @('Time', 'User', 'Domain', 'IP', 'Workstation'))

    $md += "## Failed logons (4625)"
    $md += ""
    $md += (Format-MdTable ($fail | Sort-Object Time -Descending) @('Time', 'User', 'Domain', 'LogonTypeName', 'Reason', 'SubStatus', 'IP', 'Workstation'))

    $md += "## Account lockouts (4740, last 30 days)"
    $md += ""
    $lockoutRows = $raw4740 | ForEach-Object {
        [PSCustomObject]@{
            Time           = $_.TimeCreated
            LockedAccount  = $_.Properties[0].Value
            CallerComputer = $_.Properties[1].Value
        }
    }
    $md += (Format-MdTable $lockoutRows @('Time', 'LockedAccount', 'CallerComputer'))

    $md += "## Logon type reference"
    $md += ""
    $md += "| Type | Name | Meaning |"
    $md += "|---:|---|---|"
    $md += "| 2 | Interactive | Signed in at the console (keyboard) |"
    $md += "| 3 | Network | Accessed a share / WinRM / remote API |"
    $md += "| 4 | Batch | Scheduled task |"
    $md += "| 5 | Service | Service account starting |"
    $md += "| 7 | Unlock | Unlocked a locked session |"
    $md += "| 8 | NetworkCleartext | Network logon with cleartext creds (!) |"
    $md += "| 9 | NewCredentials | RunAs /netonly |"
    $md += "| 10 | RemoteInteractive | RDP |"
    $md += "| 11 | CachedInteractive | Cached domain creds (offline) |"
    $md += ""

    $md += "## What to do next"
    $md += ""
    $md += "1. Skim the **Human-type logons** table - do you recognize every row?"
    $md += "2. For any flagged non-loopback IP on an interactive/unlock event, check whether an RDP / remote-management tool was running at that time."
    $md += "3. For **Network logons**, confirm each source hostname/IP is a device you own."
    $md += "4. If something looks off, run again with a longer window: ``-Hours 168`` for a week."
    $md += "5. Paste this Markdown file back to other tools for further analysis - include the raw CSVs if you want row-level drilldown."
    $md += ""

    $md -join "`r`n" | Set-Content -Encoding UTF8 -Path $reportMd

    Write-Host ""
    Write-Host "Report written: $reportMd" -ForegroundColor Green
    if (Test-Path $successCsv) { Write-Host "Success CSV:    $successCsv" } else { Write-Host "Success CSV:    (not created - no 4624 events)" -ForegroundColor DarkGray }
    if (Test-Path $failCsv) { Write-Host "Failed CSV:     $failCsv" }    else { Write-Host "Failed CSV:     (not created - no 4625 events)" -ForegroundColor DarkGray }
    Write-Host ""
    Write-Host "Open the report:" -ForegroundColor Cyan
    Write-Host "  notepad `"$reportMd`""
}

function Invoke-RebootAudit {
    <#
.SYNOPSIS
  Audits recent Windows shutdown/reboot events and writes a Markdown diagnosis.

.DESCRIPTION
  Reads System event log reboot markers, planned-shutdown records, unexpected
  shutdown records, Kernel-Power bugcheck fields, and nearby update/service
  context. Produces a short Markdown report plus raw CSV data, with search
  hints for bugcheck codes and other evidence that is useful for follow-up
  diagnosis.

.EXAMPLE
    Invoke-RebootAudit
    Invoke-RebootAudit -Hours 336 -ContextMinutes 90 -OutDir C:\audits

.PARAMETER Hours
  How many hours back to look. Default 168.

.PARAMETER ContextMinutes
  How many minutes around the current boot time to use for the main diagnosis.
  Default 60.

.PARAMETER OutDir
  Where to write the report and CSV. Default: cwd

.PARAMETER IncludeReliability
  Also query Reliability Monitor WMI records for nearby Windows failures.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-06

    References:
    - https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs
    - https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart
    - https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-code-reference2
#>
    [CmdletBinding()]
    param(
        [int]$Hours = 168,
        [int]$ContextMinutes = 60,
        [string]$OutDir = (Get-Location).Path,
        [switch]$IncludeReliability
    )

    $ErrorActionPreference = 'Stop'

    if (-not (Test-Path -LiteralPath $OutDir)) {
        New-Item -ItemType Directory -Path $OutDir | Out-Null
    }

    $since = (Get-Date).AddHours(-$Hours)
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $reportMd = Join-Path $OutDir "reboot-audit-$stamp.md"
    $eventsCsv = Join-Path $OutDir "reboot-events-$stamp.csv"
    $reliabilityCsv = Join-Path $OutDir "reboot-reliability-$stamp.csv"

    $eventNames = @{
        12   = 'OS start'
        13   = 'OS shutdown'
        19   = 'Windows Update install'
        41   = 'Kernel-Power unexpected restart'
        1001 = 'Bugcheck / WER'
        1074 = 'Planned restart/shutdown'
        6005 = 'Event Log service started'
        6006 = 'Event Log service stopped'
        6008 = 'Previous shutdown unexpected'
        6009 = 'OS version at boot'
        7045 = 'Service installed'
    }

    $bugcheckNames = @{
        '0x1A'  = 'MEMORY_MANAGEMENT'
        '0x3B'  = 'SYSTEM_SERVICE_EXCEPTION'
        '0x50'  = 'PAGE_FAULT_IN_NONPAGED_AREA'
        '0x7A'  = 'KERNEL_DATA_INPAGE_ERROR'
        '0x7B'  = 'INACCESSIBLE_BOOT_DEVICE'
        '0x7E'  = 'SYSTEM_THREAD_EXCEPTION_NOT_HANDLED'
        '0x9C'  = 'MACHINE_CHECK_EXCEPTION'
        '0xA'   = 'IRQL_NOT_LESS_OR_EQUAL'
        '0xD1'  = 'DRIVER_IRQL_NOT_LESS_OR_EQUAL'
        '0xEF'  = 'CRITICAL_PROCESS_DIED'
        '0xF4'  = 'CRITICAL_OBJECT_TERMINATION'
        '0x101' = 'CLOCK_WATCHDOG_TIMEOUT'
        '0x116' = 'VIDEO_TDR_FAILURE'
        '0x124' = 'WHEA_UNCORRECTABLE_ERROR'
        '0x133' = 'DPC_WATCHDOG_VIOLATION'
        '0x139' = 'KERNEL_SECURITY_CHECK_FAILURE'
        '0x154' = 'UNEXPECTED_STORE_EXCEPTION'
        '0x1E'  = 'KMODE_EXCEPTION_NOT_HANDLED'
        '0x1F7' = 'KERNEL_MODE_HEAP_CORRUPTION'
    }

    function Get-RebootEvents {
        param([int[]]$Ids)
        try {
            Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = $Ids; StartTime = $since } -ErrorAction Stop
        }
        catch [System.Exception] {
            if ($_.FullyQualifiedErrorId -match 'NoMatchingEventsFound') { @() } else { throw }
        }
    }

    function Get-EventDataMap {
        param([System.Diagnostics.Eventing.Reader.EventRecord]$EventRecord)
        $map = @{}
        try {
            [xml]$xml = $EventRecord.ToXml()
            foreach ($data in $xml.Event.EventData.Data) {
                $name = [string]$data.Name
                if (-not $name) { continue }
                $map[$name] = [string]$data.'#text'
            }
        }
        catch {
            return @{}
        }
        return $map
    }

    function Convert-BugcheckCode {
        param([object]$Value)
        if ($null -eq $Value -or [string]$Value -eq '') { return $null }

        $text = [string]$Value
        try {
            if ($text.StartsWith('0x', [System.StringComparison]::OrdinalIgnoreCase)) {
                $decimal = [convert]::ToInt64($text.Substring(2), 16)
            }
            else {
                $decimal = [int64]$text
            }

            return [pscustomobject]@{
                Decimal = $decimal
                Hex     = ('0x{0:X}' -f $decimal)
                Name    = $bugcheckNames[('0x{0:X}' -f $decimal)]
            }
        }
        catch {
            return [pscustomobject]@{
                Decimal = $null
                Hex     = $text
                Name    = $null
            }
        }
    }

    function Get-WerDetails {
        param([System.Diagnostics.Eventing.Reader.EventRecord]$EventRecord)

        $code = $null
        $dump = $null
        if ($EventRecord.Message -match '(?i)bugcheck was:\s+(0x[0-9a-f]+)') { $code = $Matches[1].ToUpperInvariant() }
        if ($EventRecord.Message -match '(?i)dump was saved in:\s+([^\r\n]+)') { $dump = $Matches[1].Trim() }

        return [pscustomobject]@{
            BugcheckCode = $code
            DumpPath     = $dump
        }
    }

    function Format-SearchHint {
        param([string]$Query)
        if (-not $Query) { return $null }
        return "Search: $Query"
    }

    function Format-MdTable {
        param(
            [object[]]$Rows,
            [string[]]$Columns
        )
        if (-not $Rows -or $Rows.Count -eq 0) { return "_(none)_`n" }

        $sb = [System.Text.StringBuilder]::new()
        [void]$sb.AppendLine('| ' + ($Columns -join ' | ') + ' |')
        [void]$sb.AppendLine('|' + (($Columns | ForEach-Object { '---' }) -join '|') + '|')
        foreach ($row in $Rows) {
            $cells = $Columns | ForEach-Object {
                $value = $row.$_
                if ($null -eq $value -or $value -eq '') { '-' } else { ([string]$value -replace '\|', '\|') }
            }
            [void]$sb.AppendLine('| ' + ($cells -join ' | ') + ' |')
        }
        return $sb.ToString()
    }

    Write-Host "Collecting reboot events since $since ..." -ForegroundColor Cyan

    $rawEvents = Get-RebootEvents -Ids ([int[]]$eventNames.Keys)
    $lastBootSource = 'Win32_OperatingSystem.LastBootUpTime'
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $lastBoot = $os.LastBootUpTime
    }
    catch {
        $lastBootSource = 'latest System boot marker event'
        $lastBootEvent = $rawEvents |
            Where-Object { $_.Id -in 12, 6005, 6009 } |
            Sort-Object TimeCreated -Descending |
            Select-Object -First 1
        if (-not $lastBootEvent) {
            throw "Could not determine last boot time from CIM or System boot marker events: $($_.Exception.Message)"
        }
        $lastBoot = $lastBootEvent.TimeCreated
    }
    $contextStart = $lastBoot.AddMinutes(-1 * $ContextMinutes)
    $contextEnd = $lastBoot.AddMinutes($ContextMinutes)
    $events = $rawEvents | Sort-Object TimeCreated | ForEach-Object {
        $data = Get-EventDataMap $_
        $bugcheck = $null
        $bugcheckName = $null
        $powerButton = $null
        $sleepInProgress = $null
        $dumpPath = $null
        $hint = $null

        if ($_.Id -eq 41 -and $data.ContainsKey('BugcheckCode')) {
            $bugcheck = Convert-BugcheckCode $data.BugcheckCode
            $bugcheckName = $bugcheck.Name
            $powerButton = $data.PowerButtonTimestamp
            $sleepInProgress = $data.SleepInProgress
            if ($bugcheck.Decimal -and $bugcheck.Decimal -ne 0) {
                $query = if ($bugcheck.Name) { "Windows bugcheck $($bugcheck.Hex) $($bugcheck.Name)" } else { "Windows bugcheck $($bugcheck.Hex)" }
                $hint = Format-SearchHint $query
            }
        }
        elseif ($_.Id -eq 1001) {
            $wer = Get-WerDetails $_
            if ($wer.BugcheckCode) {
                $bugcheck = Convert-BugcheckCode $wer.BugcheckCode
                $bugcheckName = $bugcheck.Name
                $query = if ($bugcheck.Name) { "Windows bugcheck $($bugcheck.Hex) $($bugcheck.Name)" } else { "Windows bugcheck $($bugcheck.Hex)" }
                $hint = Format-SearchHint $query
            }
            $dumpPath = $wer.DumpPath
        }
        elseif ($_.Id -eq 1074) {
            $hint = Format-SearchHint 'Windows Event ID 1074 shutdown reason code process user'
        }
        elseif ($_.Id -eq 6008) {
            $hint = Format-SearchHint 'Windows Event ID 6008 previous shutdown was unexpected'
        }

        [pscustomobject]@{
            Time            = $_.TimeCreated
            Id              = $_.Id
            Event           = $eventNames[$_.Id]
            Provider        = $_.ProviderName
            Level           = $_.LevelDisplayName
            BugcheckCode    = if ($bugcheck) { $bugcheck.Hex } else { $null }
            BugcheckName    = $bugcheckName
            PowerButtonTime = $powerButton
            SleepInProgress = $sleepInProgress
            DumpPath        = $dumpPath
            SearchHint      = $hint
            Message         = ($_.Message -replace '\s+', ' ').Trim()
        }
    }

    if ($events) {
        $events | Export-Csv -NoTypeInformation -Path $eventsCsv
    }

    $nearBoot = @($events | Where-Object { $_.Time -ge $contextStart -and $_.Time -le $contextEnd })
    $planned = @($nearBoot | Where-Object { $_.Id -eq 1074 } | Sort-Object Time -Descending)
    $unexpected = @($nearBoot | Where-Object { $_.Id -in 41, 6008 } | Sort-Object Time -Descending)
    $bugchecks = @($nearBoot | Where-Object { $_.BugcheckCode -and $_.BugcheckCode -ne '0x0' } | Sort-Object Time -Descending)
    $werBugchecks = @($nearBoot | Where-Object { $_.Id -eq 1001 -and $_.BugcheckCode } | Sort-Object Time -Descending)
    $updateContext = @($events | Where-Object { $_.Id -in 19, 7045 -and $_.Time -ge $lastBoot.AddHours(-6) -and $_.Time -le $lastBoot } | Sort-Object Time -Descending)
    $lastKernelPower = @($nearBoot | Where-Object { $_.Id -eq 41 } | Sort-Object Time -Descending | Select-Object -First 1)
    $lastUnexpected = @($nearBoot | Where-Object { $_.Id -eq 6008 } | Sort-Object Time -Descending | Select-Object -First 1)

    $likelyType = 'Inconclusive'
    $interpretation = 'No planned shutdown, unexpected shutdown, or bugcheck marker was found near the current boot window.'
    if ($bugchecks -or $werBugchecks) {
        $likelyType = 'Unexpected reboot with bugcheck / BSOD evidence'
        $firstBugcheck = @($bugchecks + $werBugchecks | Sort-Object Time -Descending | Select-Object -First 1)[0]
        $label = if ($firstBugcheck.BugcheckName) { "$($firstBugcheck.BugcheckCode) $($firstBugcheck.BugcheckName)" } else { $firstBugcheck.BugcheckCode }
        $interpretation = "Windows recorded a non-zero bugcheck code near boot: $label."
    }
    elseif ($unexpected) {
        $likelyType = 'Unexpected reboot without captured bugcheck'
        $kp = @($lastKernelPower)[0]
        if ($kp -and $kp.PowerButtonTime -and $kp.PowerButtonTime -ne '0' -and $kp.PowerButtonTime -ne '0x0') {
            $interpretation = 'Kernel-Power recorded a power-button timestamp, so a long power-button press is plausible.'
        }
        else {
            $interpretation = 'Windows did not record a clean shutdown or a non-zero bugcheck. Suspect power loss, hard hang, reset, firmware, thermal, storage, or PSU causes.'
        }
    }
    elseif ($planned) {
        $likelyType = 'Planned restart/shutdown'
        $interpretation = 'A USER32/Event ID 1074 planned shutdown or restart event was found near the current boot.'
    }

    $reliabilityRows = @()
    if ($IncludeReliability) {
        try {
            $reliabilityRows = @(Get-CimInstance -ClassName Win32_ReliabilityRecords -ErrorAction Stop |
                ForEach-Object {
                    $time = [System.Management.ManagementDateTimeConverter]::ToDateTime($_.TimeGenerated)
                    if ($time -lt $since) { return }
                    [pscustomobject]@{
                        Time    = $time
                        Source  = $_.SourceName
                        Product = $_.ProductName
                        EventId = $_.EventIdentifier
                        Message = ($_.Message -replace '\s+', ' ').Trim()
                    }
                } |
                Sort-Object Time -Descending)

            if ($reliabilityRows) {
                $reliabilityRows | Export-Csv -NoTypeInformation -Path $reliabilityCsv
            }
        }
        catch {
            $reliabilityRows = @([pscustomobject]@{
                    Time    = Get-Date
                    Source  = 'Invoke-RebootAudit'
                    Product = 'Reliability Monitor'
                    EventId = ''
                    Message = "Reliability records unavailable: $($_.Exception.Message)"
                })
        }
    }

    $computer = $env:COMPUTERNAME
    $now = Get-Date
    $windowStart = $since.ToString('yyyy-MM-dd HH:mm:ss')
    $windowEnd = $now.ToString('yyyy-MM-dd HH:mm:ss')

    $evidence = @()
    if ($planned) { $evidence += "- Planned shutdown/restart events near boot: $($planned.Count)" }
    if ($unexpected) { $evidence += "- Unexpected shutdown/restart events near boot: $($unexpected.Count)" }
    if ($bugchecks -or $werBugchecks) {
        foreach ($row in @($bugchecks + $werBugchecks | Sort-Object Time -Descending | Select-Object -First 3)) {
            $codeLabel = if ($row.BugcheckName) { "$($row.BugcheckCode) $($row.BugcheckName)" } else { $row.BugcheckCode }
            $evidence += "- Bugcheck evidence: $codeLabel at $($row.Time)"
        }
    }
    if ($lastKernelPower) {
        $kp = @($lastKernelPower)[0]
        $evidence += "- Kernel-Power 41: BugcheckCode=$($kp.BugcheckCode), PowerButtonTimestamp=$($kp.PowerButtonTime), SleepInProgress=$($kp.SleepInProgress)"
    }
    if ($lastUnexpected) { $evidence += "- EventLog 6008 reports the previous shutdown was unexpected." }
    if (-not $evidence) { $evidence += "_No direct evidence found in the current boot context window._" }

    $hints = @()
    foreach ($row in @($nearBoot | Where-Object SearchHint | Select-Object -ExpandProperty SearchHint -Unique)) {
        $hints += "- $row"
    }
    foreach ($row in @($bugchecks + $werBugchecks | Where-Object DumpPath | Select-Object -First 3)) {
        $hints += "- Dump file to inspect with WinDbg: ``$($row.DumpPath)``"
    }
    $hints += "- Reference: Microsoft Bug Check Code Reference - https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/bug-check-code-reference2"
    $hints += "- Reference: Kernel-Power Event ID 41 - https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart"

    $md = @()
    $md += "# Reboot Cause Report - $computer"
    $md += ""
    $md += "- **Window:** $windowStart -> $windowEnd  (last $Hours hours)"
    $md += "- **Generated:** $now"
    $md += "- **Generated by:** ``Invoke-RebootAudit``"
    $md += "- **Last boot:** $lastBoot  ($lastBootSource)"
    $md += "- **Diagnosis context:** $($contextStart.ToString('yyyy-MM-dd HH:mm:ss')) -> $($contextEnd.ToString('yyyy-MM-dd HH:mm:ss'))"
    if (Test-Path -LiteralPath $eventsCsv) { $md += "- **Raw event CSV:** ``$eventsCsv``" }
    if (Test-Path -LiteralPath $reliabilityCsv) { $md += "- **Reliability CSV:** ``$reliabilityCsv``" }
    $md += ""
    $md += "## Likely cause"
    $md += ""
    $md += "- **Type:** $likelyType"
    $md += "- **Interpretation:** $interpretation"
    $md += ""
    $md += "## Evidence"
    $md += ""
    $md += $evidence
    $md += ""
    $md += "## Search hints"
    $md += ""
    $md += ($hints | Select-Object -Unique)
    $md += ""
    $md += "## Events around current boot"
    $md += ""
    $md += (Format-MdTable ($nearBoot | Sort-Object Time -Descending | Select-Object Time, Id, Event, Provider, BugcheckCode, BugcheckName, PowerButtonTime, SearchHint) @('Time', 'Id', 'Event', 'Provider', 'BugcheckCode', 'BugcheckName', 'PowerButtonTime', 'SearchHint'))
    $md += "## Planned shutdown/restart records"
    $md += ""
    $md += (Format-MdTable ($planned | Select-Object Time, Id, Event, Provider, Message) @('Time', 'Id', 'Event', 'Provider', 'Message'))
    $md += "## Nearby update/service context"
    $md += ""
    $md += (Format-MdTable ($updateContext | Select-Object Time, Id, Event, Provider, Message) @('Time', 'Id', 'Event', 'Provider', 'Message'))
    if ($IncludeReliability) {
        $md += "## Reliability Monitor records"
        $md += ""
        $md += (Format-MdTable ($reliabilityRows | Select-Object -First 30) @('Time', 'Source', 'Product', 'EventId', 'Message'))
    }
    $md += "## What to do next"
    $md += ""
    $md += "1. If a bugcheck code is listed, search the exact code plus the bugcheck name and inspect the dump path with WinDbg."
    $md += "2. If Kernel-Power 41 has BugcheckCode 0 and PowerButtonTimestamp 0, prioritize power loss, hard hang, thermal, firmware, PSU, and storage checks."
    $md += "3. If Event ID 1074 is present, inspect the process/user in the planned shutdown table to see what initiated the restart."
    $md += "4. If update or service-install events appear shortly before the reboot, correlate those packages or drivers with the failure time."
    $md += "5. Run with ``-IncludeReliability`` for Reliability Monitor records, or extend the range with ``-Hours 336``."
    $md += ""

    $md -join "`r`n" | Set-Content -Encoding UTF8 -Path $reportMd

    Write-Host ""
    Write-Host "Likely type: $likelyType" -ForegroundColor Yellow
    Write-Host "Last boot:   $lastBoot"
    Write-Host "Report:      $reportMd" -ForegroundColor Green
    if (Test-Path -LiteralPath $eventsCsv) { Write-Host "Events CSV:  $eventsCsv" }
    if (Test-Path -LiteralPath $reliabilityCsv) { Write-Host "Reliability: $reliabilityCsv" }
    Write-Host ""
    Write-Host "Open the report:" -ForegroundColor Cyan
    Write-Host "  notepad `"$reportMd`""

    [pscustomobject]@{
        LastBoot       = $lastBoot
        LikelyType     = $likelyType
        Interpretation = $interpretation
        ReportPath     = $reportMd
        EventsCsv      = if (Test-Path -LiteralPath $eventsCsv) { $eventsCsv } else { $null }
    }
}

function Install-GlobalClaudeMd {
    <#
.SYNOPSIS
    Creates the global ~/.claude/CLAUDE.md with multi-model MCP tool preferences.

.DESCRIPTION
    Idempotent - skips creation if the file already exists.
    Shared by all Claude Code provider setup functions (claudez, claudemm, etc.).

.EXAMPLE
    Install-GlobalClaudeMd

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-05
#>
    [CmdletBinding()]
    param()

    $claudeDir = Join-Path $HOME '.claude'
    $globalMd = Join-Path $claudeDir 'CLAUDE.md'
    # Retrieve template from internal configuration
    $prefText = $_ClaudeInternal.GlobalClaudeMd

    if (-not (Test-Path -LiteralPath $claudeDir)) {
        $null = New-Item -ItemType Directory -Path $claudeDir -Force
    }

    if (Test-Path -LiteralPath $globalMd) {
        Write-Host "global CLAUDE.md: $globalMd already exists -- skipping"
        Write-Verbose 'global CLAUDE.md: edit it manually to include multi-model MCP preferences'
    }
    else {
        Set-Content -LiteralPath $globalMd -Value $prefText -Encoding UTF8
        Write-Host "global CLAUDE.md: created $globalMd" -ForegroundColor Green
    }
}

function Install-ClaudeGlobalSettings {
    <#
.SYNOPSIS
    Ensures ~/.claude/settings.json has attribution disabled (no Co-Authored-By).

.DESCRIPTION
    One-shot: after successful update, drops a sentinel file (.claude/.no_attribution)
    so subsequent calls skip immediately. Uses native PowerShell JSON handling (no jq).
    Shared by all Claude Code provider setup functions (claudez, claudemm, etc.).

.EXAMPLE
    Install-ClaudeGlobalSettings

.EXAMPLE
    Install-ClaudeGlobalSettings -Force

.PARAMETER Force
    Bypass the sentinel check and reapply settings even if setup was previously completed.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-06
#>
    [CmdletBinding()]
    param(
        [switch]$Force
    )

    $claudeDir = Join-Path $HOME '.claude'
    $claudeBinDir = Join-Path $claudeDir 'bin'
    $sentinel = Join-Path $claudeDir '.config_setup_done'

    if ((Test-Path -LiteralPath $sentinel) -and -not $Force) {
        Write-Host "claude: global config setup already done -- skipping"
        return
    }

    if (-not (Test-Path -LiteralPath $claudeBinDir)) {
        $null = New-Item -ItemType Directory -Path $claudeBinDir -Force
    }

    $targetStatusLine = Join-Path $claudeBinDir 'cc_statusline.sh'

    try {
        Invoke-RestMethod -Uri $_AiToolsInternal.Urls.CcStatusline -OutFile $targetStatusLine
    } catch {
        Write-Warning "claude: download failure caused setup to stop ($($_)). Please check internet availability and run the command again."
        return
    }

    $settingsJson = Join-Path $claudeDir 'settings.json'

    if (Test-Path -LiteralPath $settingsJson) {
        $settings = Get-Content -LiteralPath $settingsJson -Raw | ConvertFrom-Json
    }
    else {
        $settings = [pscustomobject]@{}
    }

    $settings | Add-Member -NotePropertyName 'attribution' -NotePropertyValue ([pscustomobject]@{ commit = ''; pr = ''; sessionUrl = $false }) -Force

    # Prefer PowerShell tool over Bash on Windows
    $settings | Add-Member -NotePropertyName 'env' -NotePropertyValue ([pscustomobject]@{ CLAUDE_CODE_USE_POWERSHELL_TOOL = '1' }) -Force

    if (Test-Path -LiteralPath $targetStatusLine) {
        # On Windows, .sh files are not directly executable; locate Git bash and
        # write a .cmd wrapper so Claude Code can invoke the script without PATH issues.
        $bashExe = $null
        foreach ($candidate in @('C:\Program Files\Git\bin\bash.exe', 'C:\Program Files\Git\usr\bin\bash.exe')) {
            if (Test-Path $candidate) { $bashExe = $candidate; break }
        }
        if (-not $bashExe) {
            $bashCmd = Get-Command bash.exe -ErrorAction SilentlyContinue
            if ($bashCmd) { $bashExe = $bashCmd.Source }
        }

        if ($bashExe) {
            $wrapperPath = Join-Path $claudeBinDir 'statusline.cmd'
            $wrapperContent = "@echo off`r`n`"$bashExe`" `"$targetStatusLine`"`r`n"
            [IO.File]::WriteAllText($wrapperPath, $wrapperContent, [Text.Encoding]::ASCII)
            $statusLineCommand = $wrapperPath -replace '\\', '/'
        } else {
            # No bash found; fall back to raw .sh (may not work on Windows)
            $statusLineCommand = $targetStatusLine -replace '\\', '/'
            Write-Warning "claude: bash.exe not found; statusline may not work. Install Git for Windows and re-run."
        }
        $settings | Add-Member -NotePropertyName 'statusLine' -NotePropertyValue ([pscustomobject]@{ type = 'command'; command = $statusLineCommand; refreshInterval = 2 }) -Force
    }

    [IO.File]::WriteAllText($settingsJson, ($settings | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    $null = New-Item -ItemType File -Path $sentinel -Force
    Write-Host "claude: config setup complete" -ForegroundColor Green
}

function Install-AgySettings {
    <#
.SYNOPSIS
    Configures the Antigravity CLI status line and safe tool permissions.

.DESCRIPTION
    Ensures ~/.gemini/antigravity-cli/settings.json has the custom status line
    and managed read, web, and read-only Git permissions configured. Existing
    unrelated permission rules and settings are preserved.

.PARAMETER Force
    Bypass the sentinel check and reapply settings even if setup was previously completed.
#>
    [CmdletBinding()]
    param(
        [switch]$Force
    )

    $agyDir = Join-Path $HOME '.gemini\antigravity-cli'
    $agyBinDir = Join-Path $agyDir 'bin'
    $sentinel = Join-Path $agyDir '.config_setup_done'

    if ((Test-Path -LiteralPath $sentinel) -and -not $Force) {
        Write-Host "agy: config setup already done -- skipping"
        return
    }

    if (-not (Test-Path -LiteralPath $agyBinDir)) {
        $null = New-Item -ItemType Directory -Path $agyBinDir -Force
    }

    $targetStatusLine = Join-Path $agyBinDir 'agy_statusline.ps1'

    try {
        Invoke-RestMethod -Uri $_AiToolsInternal.Urls.AgyStatusline -OutFile $targetStatusLine
    } catch {
        if (-not (Test-Path -LiteralPath $targetStatusLine)) {
            Write-Warning "agy: download failure caused setup to stop ($($_)). Please check internet availability and run the command again."
            return
        }
        Write-Warning "agy: unable to update agy_statusline.ps1 script ($($_)), using existing file."
    }

    $settingsJson = Join-Path $agyDir 'settings.json'

    if (Test-Path -LiteralPath $settingsJson) {
        $settings = Get-Content -LiteralPath $settingsJson -Raw | ConvertFrom-Json
    }
    else {
        $settings = [pscustomobject]@{}
    }

    # Use the current Antigravity permission resource names. Migrate only the
    # legacy Git rules managed here, preserving every unrelated user rule.
    $managedPermissionAllow = @(
        'read_file(*)',
        'read_url(*)',
        'command(git status)',
        'command(git log)',
        'command(git diff)'
    )
    $permissionsProperty = $settings.PSObject.Properties['permissions']
    if ($permissionsProperty -and $settings.permissions -isnot [pscustomobject]) {
        Write-Warning 'agy: permissions must be a JSON object; settings were not changed.'
        return
    }
    if ($permissionsProperty) {
        $permissions = $settings.permissions
    }
    else {
        $permissions = [pscustomobject]@{
            allow = [object[]]@()
            ask   = [object[]]@()
            deny  = [object[]]@()
        }
        $settings | Add-Member -NotePropertyName 'permissions' -NotePropertyValue $permissions -Force
    }

    $mergedAllow = @()
    foreach ($rule in @($permissions.allow)) {
        $normalizedRule = switch -CaseSensitive ([string]$rule) {
            'command(git status*)' { 'command(git status)'; break }
            'command(git log*)' { 'command(git log)'; break }
            'command(git diff*)' { 'command(git diff)'; break }
            default { $rule }
        }
        if ($mergedAllow -cnotcontains $normalizedRule) {
            $mergedAllow += $normalizedRule
        }
    }
    foreach ($rule in $managedPermissionAllow) {
        if ($mergedAllow -cnotcontains $rule) {
            $mergedAllow += $rule
        }
    }
    $permissions | Add-Member -NotePropertyName 'allow' -NotePropertyValue ([object[]]@($mergedAllow)) -Force
    foreach ($permissionList in @('ask', 'deny')) {
        if (-not $permissions.PSObject.Properties[$permissionList]) {
            $permissions | Add-Member -NotePropertyName $permissionList -NotePropertyValue ([object[]]@())
        }
    }

    if (Test-Path -LiteralPath $targetStatusLine) {
        # Create a .cmd wrapper to bypass Go's space-tokenization/quoting bugs on Windows
        $cmdWrapperPath = Join-Path $agyBinDir 'agy_statusline.cmd'
        $cmdWrapperContent = "@echo off`r`npowershell -NoProfile -ExecutionPolicy Bypass -File `"%~dp0agy_statusline.ps1`"`r`n"
        [IO.File]::WriteAllText($cmdWrapperPath, $cmdWrapperContent, [Text.Encoding]::ASCII)

        $statusLineCommand = $cmdWrapperPath -replace '\\', '/'
        $settings | Add-Member -NotePropertyName 'statusLine' -NotePropertyValue ([pscustomobject]@{ type = 'command'; command = $statusLineCommand }) -Force
    }

    # Set-Content -Encoding UTF8 writes a BOM in WinPS 5.1; use WriteAllText
    # with an explicit no-BOM encoder so JSON parsers don't choke on it.
    [IO.File]::WriteAllText($settingsJson, ($settings | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    $null = New-Item -ItemType File -Path $sentinel -Force
    Write-Host "agy: config setup complete" -ForegroundColor Green
}

function Install-CodexSettings {
    <#
.SYNOPSIS
    Ensures ~/.codex/config.toml has the custom status line array.
    Removes the unsupported legacy commit_attribution setting.

.PARAMETER Force
    Bypass the sentinel check and reapply settings even if setup was previously completed.
#>
    [CmdletBinding()]
    param(
        [switch]$Force
    )

    $codexDir = Join-Path $HOME '.codex'
    $sentinel = Join-Path $codexDir '.config_setup_done'

    if (-not (Test-Path -LiteralPath $codexDir)) {
        $null = New-Item -ItemType Directory -Path $codexDir -Force
    }

    $sentinelExists = Test-Path -LiteralPath $sentinel
    if ($sentinelExists -and -not $Force) {
        Write-Host "codex: config setup already done -- skipping"
        return
    }

    $configToml = Join-Path $codexDir 'config.toml'
    if (-not (Test-Path -LiteralPath $configToml)) {
        New-Item -ItemType File -Path $configToml -Force | Out-Null
    }

    # Explicit UTF-8: bare Get-Content on 5.1 decodes the BOMless TOML as ANSI.
    $content = [IO.File]::ReadAllText($configToml, [Text.Encoding]::UTF8)
    $newline = if ($content -match "`r`n") { "`r`n" } else { "`n" }
    $lines = if ([string]::IsNullOrEmpty($content)) {
        [string[]]@()
    }
    else {
        [string[]]($content -split "`r?`n")
    }

    $statusLineBlock = [string[]]@(
        'status_line = ['
        '    "model-with-reasoning",'
        '    "git-branch",'
        '    "current-dir",'
        '    "context-used",'
        '    "total-output-tokens",'
        '    "five-hour-limit",'
        '    "weekly-limit",'
        '    "fast-mode"'
        ']'
    )

    $updated = [System.Collections.Generic.List[string]]::new()
    # Remove the unsupported key written by earlier versions of this installer.
    foreach ($line in $lines) {
        if ($line -notmatch '^\s*commit_attribution\s*=') {
            $updated.Add($line)
        }
    }

    while ($updated.Count -gt 0 -and [string]::IsNullOrWhiteSpace($updated[0])) {
        $updated.RemoveAt(0)
    }

    $tuiStart = -1
    for ($i = 0; $i -lt $updated.Count; $i++) {
        if ($updated[$i] -match '^\s*\[tui\]\s*(?:#.*)?$') {
            $tuiStart = $i
            break
        }
    }

    if ($tuiStart -lt 0) {
        while ($updated.Count -gt 0 -and [string]::IsNullOrWhiteSpace($updated[$updated.Count - 1])) {
            $updated.RemoveAt($updated.Count - 1)
        }
        if ($updated.Count -gt 0) {
            $updated.Add('')
        }
        $updated.Add('[tui]')
        foreach ($line in $statusLineBlock) {
            $updated.Add($line)
        }
    }
    else {
        $tuiEnd = $updated.Count
        for ($i = $tuiStart + 1; $i -lt $updated.Count; $i++) {
            if ($updated[$i] -match '^\s*\[') {
                $tuiEnd = $i
                break
            }
        }

        for ($i = $tuiStart + 1; $i -lt $tuiEnd; $i++) {
            if ($updated[$i] -match '^\s*status_line\s*=') {
                $arrayDepth = 0
                $removeEnd = $i
                do {
                    $arrayDepth += ([regex]::Matches($updated[$removeEnd], '\[')).Count
                    $arrayDepth -= ([regex]::Matches($updated[$removeEnd], '\]')).Count
                    $removeEnd++
                } while ($removeEnd -lt $tuiEnd -and $arrayDepth -gt 0)

                $updated.RemoveRange($i, $removeEnd - $i)
                $tuiEnd -= ($removeEnd - $i)
                break
            }
        }

        $updated.InsertRange($tuiStart + 1, $statusLineBlock)
    }

    [IO.File]::WriteAllText($configToml, (($updated -join $newline).TrimEnd() + $newline), [Text.UTF8Encoding]::new($false))
    if ($sentinelExists -and $Force) {
        Write-Host "codex: config setup sentinel exists -- reapplied due to -Force" -ForegroundColor Yellow
    }
    Write-Host "codex: statusline preset configured"

    $null = New-Item -ItemType File -Path $sentinel -Force
    Write-Host "codex: config setup complete" -ForegroundColor Green
}

function Install-KimiSettings {
    <#
.SYNOPSIS
    Configures user-level defaults for Kimi Code CLI.

.DESCRIPTION
    Disables anonymous telemetry persistently for the current user and immediately
    for the current PowerShell process.
#>
    [CmdletBinding()]
    param()

    [Environment]::SetEnvironmentVariable('KIMI_DISABLE_TELEMETRY', '1', 'User')
    $env:KIMI_DISABLE_TELEMETRY = '1'
    Write-Host "kimi: telemetry disabled for the current user" -ForegroundColor Green
}

function Install-QwenSettings {
    <#
.SYNOPSIS
    Configures user-level privacy defaults for Qwen Code.

.DESCRIPTION
    Creates or updates ~/.qwen/settings.json while preserving unrelated settings.
    Disables usage statistics, user feedback prompts, and telemetry. After a
    successful update, creates a sentinel so later calls skip configuration.

.PARAMETER Force
    Bypass the sentinel check and reapply the settings.

.NOTES
    Settings reference (review when updating these defaults):
    https://qwenlm.github.io/qwen-code-docs/en/users/configuration/settings/
#>
    [CmdletBinding()]
    param(
        [switch]$Force
    )

    $qwenDir = Join-Path $HOME '.qwen'
    $settingsJson = Join-Path $qwenDir 'settings.json'
    $sentinel = Join-Path $qwenDir '.config_setup_done'

    if ((Test-Path -LiteralPath $sentinel) -and -not $Force) {
        Write-Host "qwen: config setup already done -- skipping"
        return
    }

    if (-not (Test-Path -LiteralPath $qwenDir)) {
        $null = New-Item -ItemType Directory -Path $qwenDir -Force
    }

    if (Test-Path -LiteralPath $settingsJson) {
        try {
            $settings = Get-Content -LiteralPath $settingsJson -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        }
        catch {
            throw "qwen: unable to parse settings file '$settingsJson': $($_.Exception.Message)"
        }
    }
    else {
        $settings = [pscustomobject]@{}
    }

    if ($null -eq $settings -or $settings -isnot [pscustomobject]) {
        throw "qwen: settings file '$settingsJson' must contain a JSON object."
    }

    foreach ($sectionName in @('privacy', 'ui', 'telemetry')) {
        $section = $settings.PSObject.Properties[$sectionName]
        if ($null -eq $section -or $null -eq $section.Value -or $section.Value -isnot [pscustomobject]) {
            $settings | Add-Member -NotePropertyName $sectionName -NotePropertyValue ([pscustomobject]@{}) -Force
        }
    }

    $settings.privacy | Add-Member -NotePropertyName 'usageStatisticsEnabled' -NotePropertyValue $false -Force
    $settings.ui | Add-Member -NotePropertyName 'enableUserFeedback' -NotePropertyValue $false -Force
    $settings.telemetry | Add-Member -NotePropertyName 'enabled' -NotePropertyValue $false -Force

    [IO.File]::WriteAllText($settingsJson, ($settings | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    $null = New-Item -ItemType File -Path $sentinel -Force
    Write-Host "qwen: privacy and telemetry settings configured" -ForegroundColor Green
}

function Install-GrokSettings {
    <#
.SYNOPSIS
    Configures Grok CLI settings, disabling telemetry, feedback, and trace uploads.

.PARAMETER Force
    Bypass the sentinel check and reapply settings even if setup was previously completed.
#>
    [CmdletBinding()]
    param(
        [switch]$Force
    )

    $grokDir = Join-Path $HOME '.grok'
    $sentinel = Join-Path $grokDir '.config_setup_done'

    if (-not (Test-Path -LiteralPath $grokDir)) {
        $null = New-Item -ItemType Directory -Path $grokDir -Force
    }

    $sentinelExists = Test-Path -LiteralPath $sentinel
    if ($sentinelExists -and -not $Force) {
        Write-Host "grok: config setup already done -- skipping"
        return
    }

    # Set user environment variables persistently
    $envVars = @{
        'GROK_TELEMETRY_ENABLED' = 'false'
        'GROK_FEEDBACK_ENABLED'  = 'false'
        'GROK_TRACE_UPLOAD'      = 'false'
    }

    foreach ($key in $envVars.Keys) {
        $val = $envVars[$key]
        [Environment]::SetEnvironmentVariable($key, $val, 'Process')
        [Environment]::SetEnvironmentVariable($key, $val, 'User')
        Write-Host "grok: env var $key set to $val" -ForegroundColor Gray
    }

    # Configure ~/.grok/config.toml
    $configToml = Join-Path $grokDir 'config.toml'
    if (-not (Test-Path -LiteralPath $configToml)) {
        New-Item -ItemType File -Path $configToml -Force | Out-Null
    }

    # Explicit UTF-8: bare Get-Content on 5.1 decodes the BOMless TOML as ANSI.
    $content = [IO.File]::ReadAllText($configToml, [Text.Encoding]::UTF8)
    $newline = if ($content -match "`r`n") { "`r`n" } else { "`n" }
    
    $lines = if ([string]::IsNullOrEmpty($content)) {
        [string[]]@()
    } else {
        [string[]]($content -split "`r?`n")
    }

    $updated = [System.Collections.Generic.List[string]]::new()
    $hasFeaturesSection = $false
    $hasTelemetrySection = $false

    $currentSection = ""
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[\s*([a-zA-Z0-9_\.-]+)\s*\]$') {
            $currentSection = $Matches[1]
            $updated.Add($line)
            if ($currentSection -eq 'features') { $hasFeaturesSection = $true }
            if ($currentSection -eq 'telemetry') { $hasTelemetrySection = $true }
        }
        else {
            if ($currentSection -eq 'features' -and $trimmed -match '^(telemetry|feedback)\s*=') {
                continue
            }
            if ($currentSection -eq 'telemetry' -and $trimmed -match '^trace_upload\s*=') {
                continue
            }
            $updated.Add($line)
        }
    }

    if ($hasFeaturesSection) {
        $idx = -1
        for ($i = 0; $i -lt $updated.Count; $i++) {
            if ($updated[$i].Trim() -match '^\[\s*features\s*\]$') {
                $idx = $i
                break
            }
        }
        $updated.Insert($idx + 1, 'feedback = false')
        $updated.Insert($idx + 1, 'telemetry = false')
    } else {
        if ($updated.Count -gt 0 -and $updated[$updated.Count - 1].Trim() -ne "") {
            $updated.Add("")
        }
        $updated.Add("[features]")
        $updated.Add("telemetry = false")
        $updated.Add("feedback = false")
    }

    if ($hasTelemetrySection) {
        $idx = -1
        for ($i = 0; $i -lt $updated.Count; $i++) {
            if ($updated[$i].Trim() -match '^\[\s*telemetry\s*\]$') {
                $idx = $i
                break
            }
        }
        $updated.Insert($idx + 1, 'trace_upload = false')
    } else {
        if ($updated.Count -gt 0 -and $updated[$updated.Count - 1].Trim() -ne "") {
            $updated.Add("")
        }
        $updated.Add("[telemetry]")
        $updated.Add("trace_upload = false")
    }

    [IO.File]::WriteAllText($configToml, (($updated -join $newline).TrimEnd() + $newline), [Text.UTF8Encoding]::new($false))
    Write-Host "grok: configuration file ($configToml) updated" -ForegroundColor Green

    $null = New-Item -ItemType File -Path $sentinel -Force
    Write-Host "grok: config setup complete" -ForegroundColor Green
}

function Install-OpenCodeSettings {
    <#
.SYNOPSIS
    Installs or refreshes the oc-advisor OpenCode plugin from the thejjw repository.
.DESCRIPTION
    Fetches only the plugin directory with a shallow, sparse, blobless clone into
    a temporary directory, runs the plugin's own Node installer in its default
    copy mode, reports the installed state and verifies the copied files by hash,
    then removes the temporary clone unless -KeepClone is supplied.
    Idempotent: the installer compares file contents, so re-running is safe.
.PARAMETER Ref
    Branch or tag to clone. Defaults to 'main'.
.PARAMETER CloneDir
    Directory the temporary clone is created in, replaced on every run. Defaults
    to %TEMP%\opencode\oc-advisor-clone.
.PARAMETER DryRun
    Pass --dry-run to the installer: report what would change and write nothing.
.PARAMETER SkipValidate
    Pass --skip-validate to the installer (skips its `opencode --version` check).
    Applied automatically when the opencode CLI is not on PATH.
.PARAMETER KeepClone
    Keep the temporary clone after the run for inspection.
.EXAMPLE
    Install-OpenCodeSettings
.EXAMPLE
    Install-OpenCodeSettings -Ref v0.2.0 -KeepClone
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
#>
    [CmdletBinding()]
    param(
        [string]$Ref = $_OpenCodeInternal.DefaultRef,
        [string]$CloneDir = $_OpenCodeInternal.DefaultCloneDir,
        [switch]$DryRun,
        [switch]$SkipValidate,
        [switch]$KeepClone
    )

    # git fetches the plugin; node runs the plugin's own installer.
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw 'git is required to install the oc-advisor plugin but was not found in PATH.'
    }
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        throw 'node is required to install the oc-advisor plugin but was not found in PATH.'
    }

    $nodeVersion = (& node --version 2>$null)
    if ($nodeVersion -match '^v(\d+)\.' -and [int]$Matches[1] -lt 18) {
        Write-Warning "oc-advisor declares Node.js 18 or newer in package.json engines; found $nodeVersion."
    }

    # install.mjs validates itself by running `opencode --version` and fails when
    # the CLI is absent, which is expected on a machine that installs the plugin
    # before the CLI. Skip that step instead of surfacing a confusing exit code.
    if (-not $SkipValidate -and -not (Get-Command opencode -ErrorAction SilentlyContinue)) {
        Write-Host 'opencode CLI not found; passing --skip-validate to the installer.' -ForegroundColor DarkGray
        $SkipValidate = $true
    }

    $pluginDir = Join-Path $CloneDir ($_OpenCodeInternal.PluginPath -replace '/', '\')
    $installerPath = Join-Path $pluginDir $_OpenCodeInternal.InstallerRel
    $cloneParent = Split-Path -Parent $CloneDir
    if ($cloneParent -and -not (Test-Path -LiteralPath $cloneParent)) {
        $null = New-Item -ItemType Directory -Path $cloneParent -Force
    }

    # Never reuse a previous clone: a fresh clone guarantees a single commit and
    # makes the run idempotent whatever happened last time.
    if (Test-Path -LiteralPath $CloneDir) {
        Write-Verbose "Removing previous clone: $CloneDir"
        Remove-Item -LiteralPath $CloneDir -Recurse -Force
    }

    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@('GIT_TERMINAL_PROMPT'))
    $env:GIT_TERMINAL_PROMPT = '0'
    try {
        # Full (blobless) history is kept so the plugin's own last-change commit
        # can be resolved below; --filter=blob:none keeps it from downloading any
        # file content, and --sparse still materializes only the plugin subtree.
        $cloneArgs = @(
            'clone', '--single-branch', '--no-tags', '--branch', $Ref,
            '--filter=blob:none', '--sparse', $_OpenCodeInternal.RepoUrl, $CloneDir
        )
        Write-Host ("git {0}" -f ($cloneArgs -join ' ')) -ForegroundColor DarkGray
        & git @cloneArgs
        if ($LASTEXITCODE -ne 0) {
            # Servers without partial-clone support reject --filter; retry plain.
            Write-Host 'Clone with --filter=blob:none failed; retrying without --filter.' -ForegroundColor Yellow
            if (Test-Path -LiteralPath $CloneDir) {
                Remove-Item -LiteralPath $CloneDir -Recurse -Force -ErrorAction SilentlyContinue
            }
            & git clone --depth 1 --single-branch --no-tags --branch $Ref --sparse $_OpenCodeInternal.RepoUrl $CloneDir
            if ($LASTEXITCODE -ne 0) {
                throw "git clone failed for $($_OpenCodeInternal.RepoUrl) (ref '$Ref')."
            }
        }

        # --no-cone keeps the checkout to exactly the plugin subtree; cone mode
        # would also materialize files sitting directly under the repo root.
        & git -C $CloneDir sparse-checkout set --no-cone $_OpenCodeInternal.PluginPath
        if ($LASTEXITCODE -ne 0) {
            throw "git sparse-checkout failed for '$($_OpenCodeInternal.PluginPath)'."
        }

        foreach ($required in @('index.ts', $_OpenCodeInternal.InstallerRel, 'src\advisor.ts', 'commands\advisor.md')) {
            if (-not (Test-Path -LiteralPath (Join-Path $pluginDir $required))) {
                throw "Clone is missing '$required' under '$($_OpenCodeInternal.PluginPath)'."
            }
        }
        # The index always lists the whole tree, so `ls-files -t` marks
        # non-materialized paths 'S' (skip-worktree); the rest is what actually
        # landed on disk, which is the plugin subtree only.
        $sparsePattern = @(& git -C $CloneDir sparse-checkout list) -join ', '
        Write-Host ("sparse-checkout: {0}" -f $sparsePattern) -ForegroundColor DarkGray
        $materialized = @(
            & git -C $CloneDir ls-files -t |
                Where-Object { $_ -and $_ -notmatch '^S ' } |
                ForEach-Object { $_ -replace '^[A-Z]+\s+', '' }
        )
        Write-Host ("clone materialized {0} file(s):" -f $materialized.Count) -ForegroundColor DarkGray
        foreach ($file in $materialized) { Write-Host "  $file" -ForegroundColor DarkGray }

        # Report the last commit that touched the plugin subtree (date, short
        # hash, subject). Reuses Update-Profile's trailer wording; a pathspec is
        # required, otherwise git reports the branch tip rather than the plugin.
        $commitInfo = & git -C $CloneDir log -1 --format="Remote commit at %cs, [%h]  %s" -- $_OpenCodeInternal.PluginPath 2>$null
        if (-not $commitInfo) {
            # The plain fallback clone (retry without --filter) is still --depth 1
            # and may lack the history to resolve the path; degrade to the tip.
            $commitInfo = & git -C $CloneDir log -1 --format="Remote commit at %cs, [%h]  %s" 2>$null
        }
        if ($commitInfo) { Write-Host $commitInfo -ForegroundColor DarkGray }

        $installerArgs = @($installerPath)
        if ($DryRun) { $installerArgs += '--dry-run' }
        if ($SkipValidate) { $installerArgs += '--skip-validate' }
        Write-Host ("node {0}" -f ($installerArgs -join ' ')) -ForegroundColor DarkGray
        & node @installerArgs
        if ($LASTEXITCODE -ne 0) {
            throw "The oc-advisor installer failed with exit code $LASTEXITCODE."
        }

        if (-not $DryRun) {
            Write-Host '-- installed state --' -ForegroundColor DarkGray
            & node $installerPath --status

            $installedAdvisor = Join-Path $env:USERPROFILE (Join-Path $_OpenCodeInternal.CopyRel 'src\advisor.ts')
            $clonedAdvisor = Join-Path $pluginDir 'src\advisor.ts'
            if (Test-Path -LiteralPath $installedAdvisor) {
                $cloneHash = (Get-FileHash -LiteralPath $clonedAdvisor -Algorithm SHA256).Hash
                $installedHash = (Get-FileHash -LiteralPath $installedAdvisor -Algorithm SHA256).Hash
                $verdict = if ($cloneHash -eq $installedHash) { 'MATCH' } else { 'DIFFERS' }
                $verdictColor = if ($cloneHash -eq $installedHash) { 'Green' } else { 'Yellow' }
                Write-Host ("advisor.ts: {0}" -f $verdict) -ForegroundColor $verdictColor
                Write-Host ("  clone:     {0}" -f $clonedAdvisor) -ForegroundColor DarkGray
                Write-Host ("  installed: {0}" -f $installedAdvisor) -ForegroundColor DarkGray
            }
            else {
                Write-Host ("advisor.ts: not installed at {0}" -f $installedAdvisor) -ForegroundColor Yellow
            }
        }
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
        if ($KeepClone) {
            Write-Host "Clone kept: $CloneDir" -ForegroundColor Cyan
        }
        elseif (Test-Path -LiteralPath $CloneDir) {
            Write-Verbose "Removing temporary clone: $CloneDir"
            Remove-Item -LiteralPath $CloneDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

function Install-OmpSettings {
    <#
.SYNOPSIS
    Configures omp (oh-my-pi): local judge and title models via llama.cpp, plus base settings.

.DESCRIPTION
    Seals the judge fallback chain in ~/.omp/agent/config.yml to prevent unexpected cloud
    fallthrough, enables the 'find' tool, adds the qwencloud-payg provider to models.yml, and
    provisions the tok/s readout extension (extensions/tps.ts) from this repository, tracking
    upstream updates while preserving local edits. Preserves existing user settings (themes,
    composers, and active default/advisor roles).

    Then runs Set-OmpJudgeLocalLlamaCpp, which installs a self-managed llama-server running
    LFM3-1.7B under ~\llama-cpp-tiny and points the judge and tiny roles at it. That script
    confirms before it downloads, probes the server, and changes omp only after the probes
    pass; the previous tiny model becomes tiny's fallback.

    Checks total system RAM and prompts for confirmation if total RAM is under 16GB
    (defaults to No). A failed llama.cpp setup leaves the sentinel unwritten so the next
    run retries it.

.PARAMETER Force
    Bypass the sentinel check and the <16GB RAM prompt. Re-runs the llama.cpp setup, which
    restarts llama-server and picks up a newer llama.cpp release when one exists.

.PARAMETER NoPrompt
    Suppress interactive confirmation prompts (the <16GB RAM check and the llama.cpp setup's
    own prompt) during automated runs.

.PARAMETER SkipDownload
    Skip the llama.cpp setup, so no model is downloaded and the judge/tiny roles are left as
    they are. Run Set-OmpJudgeLocalLlamaCpp to configure them later.

.PARAMETER OmpDir
    Override the omp agent config directory (default ~/.omp/agent). The llama.cpp setup always
    targets the agent directory omp itself reports.
#>
    [CmdletBinding()]
    param(
        [switch]$Force,
        [switch]$NoPrompt,
        [switch]$SkipDownload,
        [string]$OmpDir = (Join-Path $HOME '.omp\agent')
    )

    $sentinel = Join-Path $OmpDir '.config_setup_done'

    if (-not (Test-Path -LiteralPath $OmpDir)) {
        $null = New-Item -ItemType Directory -Path $OmpDir -Force -Verbose
    }

    $sentinelExists = Test-Path -LiteralPath $sentinel
    if ($sentinelExists -and -not $Force) {
        Write-Host "omp: config setup already done -- skipping"
        return
    }

    # Hardware RAM Gate: Check total physical memory
    $totalRamGb = [Math]::Round(((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB), 1)
    if ($totalRamGb -lt 16 -and -not $Force -and -not $NoPrompt -and -not $SkipDownload) {
        Write-Warning "System RAM is ${totalRamGb}GB (< 16GB)."
        Write-Host "Running a local llama-server for the judge and tiny models keeps their model resident in memory while it is in use." -ForegroundColor Yellow
        $confirm = Read-Host "Do you want to continue with local model setup anyway? [y/N]"
        if ($confirm -notmatch '^(?i:y|yes)$') {
            Write-Host "omp: local model setup aborted by user (RAM < 16GB)" -ForegroundColor Gray
            return
        }
    }

    $configFile = Join-Path $OmpDir 'config.yml'
    if (-not (Test-Path -LiteralPath $configFile)) {
        New-Item -ItemType File -Path $configFile -Force -Verbose | Out-Null
    }

    $content = Get-Content -LiteralPath $configFile -Raw
    $newline = if ($content -match "`r`n") { "`r`n" } else { "`n" }
    $lines = if ([string]::IsNullOrEmpty($content)) {
        [string[]]@()
    } else {
        [string[]]($content -split "`r?`n")
    }

    $updated = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $lines) {
        $updated.Add($line)
    }

    # 1. Ensure retry.fallbackChains.judge: []
    $retryIdx = -1
    for ($i = 0; $i -lt $updated.Count; $i++) {
        if ($updated[$i] -match '^\s*retry\s*:\s*$') { $retryIdx = $i; break }
    }

    if ($retryIdx -lt 0) {
        if ($updated.Count -gt 0 -and $updated[$updated.Count - 1].Trim() -ne '') {
            $updated.Add('')
        }
        $updated.Add('retry:')
        $updated.Add('  fallbackChains:')
        $updated.Add('    judge: []')
    } else {
        $retryEnd = $updated.Count
        for ($i = $retryIdx + 1; $i -lt $updated.Count; $i++) {
            if ($updated[$i] -match '^\S') { $retryEnd = $i; break }
        }

        $fcIdx = -1
        for ($i = $retryIdx + 1; $i -lt $retryEnd; $i++) {
            if ($updated[$i] -match '^\s{2,4}fallbackChains\s*:\s*$') { $fcIdx = $i; break }
        }

        if ($fcIdx -lt 0) {
            $updated.Insert($retryIdx + 1, '  fallbackChains:')
            $updated.Insert($retryIdx + 2, '    judge: []')
        } else {
            $fcEnd = $retryEnd
            for ($i = $fcIdx + 1; $i -lt $retryEnd; $i++) {
                if ($updated[$i] -match '^\s{1,2}\S') { $fcEnd = $i; break }
            }
            $judgeFound = $false
            for ($i = $fcIdx + 1; $i -lt $fcEnd; $i++) {
                if ($updated[$i] -match '^\s{4,6}judge\s*:') {
                    $updated[$i] = '    judge: []'
                    # Inlining the value orphans a following block-sequence `[]`
                    # line, and that leftover is invalid YAML (omp quarantines the
                    # file and falls back to defaults). Drop it when present.
                    if ($i + 1 -lt $fcEnd -and $updated[$i + 1] -match '^\s*\[\]\s*$') {
                        $updated.RemoveAt($i + 1)
                        $fcEnd--
                    }
                    $judgeFound = $true
                    break
                }
            }
            if (-not $judgeFound) {
                $updated.Insert($fcIdx + 1, '    judge: []')
            }
        }
    }

    # 2. Ensure find.enabled: on
    $findIdx = -1
    for ($i = 0; $i -lt $updated.Count; $i++) {
        if ($updated[$i] -match '^\s*find\s*:\s*$') { $findIdx = $i; break }
    }

    if ($findIdx -lt 0) {
        if ($updated.Count -gt 0 -and $updated[$updated.Count - 1].Trim() -ne '') {
            $updated.Add('')
        }
        $updated.Add('find:')
        $updated.Add('  enabled: on')
    } else {
        $findEnd = $updated.Count
        for ($i = $findIdx + 1; $i -lt $updated.Count; $i++) {
            if ($updated[$i] -match '^\S') { $findEnd = $i; break }
        }
        $enabledFound = $false
        for ($i = $findIdx + 1; $i -lt $findEnd; $i++) {
            if ($updated[$i] -match '^\s{2,4}enabled\s*:') {
                $updated[$i] = '  enabled: on'
                $enabledFound = $true
                break
            }
        }
        if (-not $enabledFound) {
            $updated.Insert($findIdx + 1, '  enabled: on')
        }
    }

    [IO.File]::WriteAllText($configFile, (($updated -join $newline).TrimEnd() + $newline), [Text.UTF8Encoding]::new($false))
    Write-Host "omp: configuration updated in $configFile" -ForegroundColor Green

    # 3. Ensure the QwenCloud pay-as-you-go provider exists in models.yml.
    #    Separate provider id from `alibaba-token-plan`: the plan key (sk-sp-) only
    #    authenticates on token-plan.<region>.maas.aliyuncs.com, so the PAYG key
    #    must never be stored under that provider. The models roster is a curated
    #    static list written by Sync-OmpQwenCloudPaygRoster below -- discovered ids
    #    are filtered, not copied verbatim. The key comes
    #    from $env:QWENCLOUD_PAYG_API_KEY (see $_AiKeysInternal.Names); omp treats
    #    the apiKey value as an env-var name first and only falls back to the
    #    literal string, so an unset name shows up as a bare HTTP 401.
    #    Idempotent: existing provider blocks are left untouched.
    $modelsFile = Join-Path $OmpDir 'models.yml'
    if (-not (Test-Path -LiteralPath $modelsFile)) {
        New-Item -ItemType File -Path $modelsFile -Force | Out-Null
    }

    $modelsContent = Get-Content -LiteralPath $modelsFile -Raw
    $modelsNewline = if ($modelsContent -match "`r`n") { "`r`n" } else { "`n" }
    $modelsLines = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrEmpty($modelsContent)) {
        foreach ($existingLine in ($modelsContent -split "`r?`n")) { $modelsLines.Add($existingLine) }
    }

    $paygPresent = $false
    foreach ($line in $modelsLines) {
        if ($line -match '^\s{2}qwencloud-payg\s*:\s*$') { $paygPresent = $true; break }
    }

    if ($paygPresent) {
        Write-Host "omp: qwencloud-payg provider already present in $modelsFile -- skipping" -ForegroundColor DarkGray
    }
    else {
        $modelsStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
        Copy-Item -LiteralPath $modelsFile -Destination "$modelsFile.$modelsStamp.bak" -Force

        # Shell stanza only: the models roster itself is generated by
        # Sync-OmpQwenCloudPaygRoster, invoked right after this block.
        $paygBlock = @'
  # QwenCloud pay-as-you-go channel (sk-ws- key). Separate provider id from
  # `alibaba-token-plan` on purpose: the plan key (sk-sp-) only authenticates on
  # token-plan.<region>.maas.aliyuncs.com, so the PAYG key must never be stored
  # under that provider id. Calls draw the Free Tier token grants first and then
  # pay-as-you-go; the console's "auto-stop when free quota runs out" switch
  # blocks calls instead of billing once a grant is exhausted.
  # Key resolves from the environment variable named below (Load-AiApiKeysFromCS).
  qwencloud-payg:
    baseUrl: https://maas.qwencloudapi.com/compatible-mode/v1
    api: openai-completions
    apiKey: QWENCLOUD_PAYG_API_KEY # env-var name; falls back to this literal string if unset
    authHeader: true
'@

        $hasProvidersRoot = $false
        foreach ($line in $modelsLines) {
            if ($line -match '^\s{0,2}providers\s*:\s*$') { $hasProvidersRoot = $true; break }
        }

        if ($modelsLines.Count -gt 0 -and $modelsLines[$modelsLines.Count - 1].Trim() -ne '') {
            $modelsLines.Add('')
        }
        if (-not $hasProvidersRoot) {
            $modelsLines.Add('providers:')
        }
        foreach ($blockLine in ($paygBlock -split "`r?`n")) {
            $modelsLines.Add($blockLine)
        }

        [IO.File]::WriteAllText($modelsFile, (($modelsLines -join $modelsNewline).TrimEnd() + $modelsNewline), [Text.UTF8Encoding]::new($false))
        Write-Host "omp: qwencloud-payg provider added to $modelsFile (backup: $modelsFile.$modelsStamp.bak)" -ForegroundColor Green
    }

    # Curated static roster for qwencloud-payg (no-op without the PAYG key).
    Sync-OmpQwenCloudPaygRoster -OmpDir $OmpDir | Out-Null

    # 4. Ensure the tok/s readout extension (<agentDir>/extensions/tps.ts).
    #    Fetched from this repository (UTF-8 there, so the profile itself stays
    #    ASCII) and picked up by omp's extensions/ auto-discovery -- no config.yml
    #    entry is needed and composer.tokenRate keeps its default off. The
    #    recorded SHA-256 separates a stale copy of what we installed from a
    #    locally edited one: managed copies track upstream silently, local edits
    #    survive unless -Force is passed (timestamped backup taken first).
    $extDir    = Join-Path $OmpDir 'extensions'
    $extFile   = Join-Path $extDir 'tps.ts'
    $stateFile = Join-Path $OmpDir '.tps-extension.hash'

    $fetched    = Join-Path $env:TEMP ("omp-tps-" + [guid]::NewGuid().ToString('N') + '.ts')
    $fetchedOk  = $false
    $fetchError = ''
    try {
        Invoke-RestMethod -Uri $_AiToolsInternal.Urls.OmpTps -OutFile $fetched -ErrorAction Stop
        # Sanity gate: a 404 or captive-portal body must never land in extensions/.
        if ([IO.File]::ReadAllText($fetched) -match 'export default function tpsExtension') {
            $fetchedOk = $true
        } else {
            $fetchError = 'downloaded content is not the tps extension'
        }
    } catch {
        $fetchError = $_.Exception.Message
    }

    if (-not $fetchedOk) {
        if (Test-Path -LiteralPath $fetched) { Remove-Item -LiteralPath $fetched -Force -ErrorAction SilentlyContinue }
        $why = if ($fetchError) { " ($fetchError)" } else { '' }
        if (-not (Test-Path -LiteralPath $extFile)) {
            Write-Warning "omp: could not fetch tps.ts$why -- tok/s readout extension not installed."
        } else {
            Write-Warning "omp: tps.ts fetch failed$why, keeping the existing file."
        }
    }
    else {
        $fetchedHash = (Get-FileHash -LiteralPath $fetched -Algorithm SHA256).Hash
        $recorded    = if (Test-Path -LiteralPath $stateFile) { (Get-Content -LiteralPath $stateFile -Raw).Trim() } else { $null }
        $currentHash = if (Test-Path -LiteralPath $extFile) { (Get-FileHash -LiteralPath $extFile -Algorithm SHA256).Hash } else { $null }

        if ($null -eq $currentHash) {
            # Fresh machine: create the directory first, then install and record.
            if (-not (Test-Path -LiteralPath $extDir)) { $null = New-Item -ItemType Directory -Path $extDir -Force }
            Move-Item -LiteralPath $fetched -Destination $extFile -Force
            [IO.File]::WriteAllText($stateFile, $fetchedHash)
            Write-Host "omp: tps.ts extension installed at $extFile" -ForegroundColor Green
        }
        elseif ($currentHash -eq $fetchedHash) {
            # Unchanged (also adopts an already-correct install on first run).
            if ($recorded -ne $fetchedHash) { [IO.File]::WriteAllText($stateFile, $fetchedHash) }
            Write-Host "omp: tps.ts extension already current -- skipping" -ForegroundColor DarkGray
        }
        elseif ($currentHash -eq $recorded) {
            # Ours, untouched, upstream moved: silent update.
            Move-Item -LiteralPath $fetched -Destination $extFile -Force
            [IO.File]::WriteAllText($stateFile, $fetchedHash)
            Write-Host "omp: tps.ts extension updated from upstream" -ForegroundColor Green
        }
        elseif ($Force) {
            # Locally modified and diverged from upstream: never clobber silently.
            $extStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
            Copy-Item -LiteralPath $extFile -Destination "$extFile.$extStamp.bak" -Force
            Move-Item -LiteralPath $fetched -Destination $extFile -Force
            [IO.File]::WriteAllText($stateFile, $fetchedHash)
            Write-Host "omp: tps.ts re-provisioned over a local edit (backup: $extFile.$extStamp.bak)" -ForegroundColor Green
        }
        else {
            Write-Host "omp: tps.ts differs from upstream and from the last provisioned copy -- leaving the local edit alone (-Force overwrites, backup first)" -ForegroundColor Yellow
        }
        if (Test-Path -LiteralPath $fetched) { Remove-Item -LiteralPath $fetched -Force -ErrorAction SilentlyContinue }
    }

    # 5. Local judge and tiny models: LFM3-1.7B through a self-managed llama-server.
    #    Set-OmpJudgeLocalLlamaCpp confirms before it downloads, probes the server,
    #    and points judge/tiny at it only after the probes pass. -AutoStart registers
    #    the logon task: a fresh setup has no other model behind these roles.
    #    The wrapper reports a non-zero script exit only through Write-Error (no
    #    throw), so collect that. A failed run leaves the sentinel unwritten, which
    #    makes the next Install-AiTools retry this step.
    $judgeSetup = 'ok'
    if ($SkipDownload) {
        $judgeSetup = 'skipped'
        Write-Host "omp: llama.cpp judge setup skipped (-SkipDownload); run Set-OmpJudgeLocalLlamaCpp to configure it." -ForegroundColor DarkGray
    }
    else {
        $judgeErrors = $null
        try {
            Set-OmpJudgeLocalLlamaCpp -Yes:$NoPrompt -AutoStart -ErrorVariable judgeErrors
        }
        catch {
            $judgeErrors = @($_)
        }
        if ($judgeErrors) {
            $judgeSetup = 'failed'
            Write-Warning "omp: llama.cpp judge setup did not complete. Run Set-OmpJudgeLocalLlamaCpp to retry."
        }
    }

    if ($judgeSetup -eq 'failed') {
        Write-Host "omp: base settings applied; local judge setup is pending (the next run retries it)" -ForegroundColor Yellow
        return
    }
    $null = New-Item -ItemType File -Path $sentinel -Force
    if ($judgeSetup -eq 'skipped') {
        Write-Host "omp: base settings complete; llama.cpp judge setup skipped (-SkipDownload)" -ForegroundColor Green
    }
    else {
        Write-Host "omp: local judge, title, and tok/s readout setup complete" -ForegroundColor Green
    }
}

function Sync-OmpQwenCloudPaygRoster {
    <#
    .SYNOPSIS
        Rebuilds the static qwencloud-payg roster in models.yml from the live QwenCloud pay-as-you-go catalog.

    .DESCRIPTION
        QwenCloud's /models lists every family (image, audio, TTS/ASR, realtime, embeddings)
        with no capability metadata, so omp discovery surfaces all of them as chat models.
        This regenerates a curated static roster instead:

        1. Live roster from the pay-as-you-go endpoint, gated on the PAYG key.
        2. Curated metadata harvested through a throwaway discovery provider, so the shipped
           stanza can stay static; omp's bundled catalog fills the gaps the endpoint leaves.
        3. Non-text denylist: the same prefixes oh-my-pi ships for this catalog family
           (compat/rules/runtime/behavior.kdl exclude-models for alibaba-token-plan) plus the
           non-text families observed live. The 128K/32K fallback and the 500K context floor
           then drop ids unknown to the bundled catalog, so new upstream releases appear once
           the catalog knows them, never as unclassified junk.
        4. Ambiguous remainder: curated ids whose provider prefix is not a known LLM family
           go to one LLM classification call, using the newest qwen chat model the account
           offers (major.minor descending, then plus > max > flash > coder). Only ids that
           call marks non-text are dropped.
        5. Generic aliases: qwen-max, qwen-plus and qwen-flash are live ids unknown to the bundled
           omp catalog, so discovery returns the generic 128K/32K fallback and curation drops them.
           They are appended with curated limits instead (maxTokens re-verified live where quota
           allows; ids retired upstream drop out), never from harvested rows.
        6. Rewrites the qwencloud-payg stanza in models.yml as a static models list carrying
           curated limits, reasoning flag and effort ladder.

        Idempotent: the emitted block is hashed to <agent dir>/.qwencloud-payg.roster.sha256
        and rewriting is skipped when unchanged. Requires $env:QWENCLOUD_PAYG_API_KEY.

    .PARAMETER OmpDir
        omp agent config directory (default ~/.omp/agent).

    .PARAMETER Force
        Rewrite models.yml even when the roster hash is unchanged.

    .EXAMPLE
        Sync-OmpQwenCloudPaygRoster -Verbose
    #>
    [CmdletBinding()]
    param(
        [string]$OmpDir = (Join-Path $HOME '.omp\agent'),
        [switch]$Force
    )

    $providerId = 'qwencloud-payg'
    $baseUrl = 'https://maas.qwencloudapi.com/compatible-mode/v1'
    $modelsFile = Join-Path $OmpDir 'models.yml'
    $stampFile = Join-Path $OmpDir ".$providerId.roster.sha256"

    if (-not (Test-Path -LiteralPath $modelsFile)) {
        Write-Warning "omp: $modelsFile not found; run Install-OmpSettings first."
        return $false
    }
    if ([string]::IsNullOrWhiteSpace($env:QWENCLOUD_PAYG_API_KEY)) {
        Write-Warning "omp: QWENCLOUD_PAYG_API_KEY is not set; run Set-AiApiKeysCS then Load-AiApiKeysFromCS."
        return $false
    }

    $authHeaders = @{ Authorization = "Bearer $env:QWENCLOUD_PAYG_API_KEY" }

    # 1. Live roster from the pay-as-you-go endpoint.
    try {
        $modelsDoc = Invoke-RestMethod -Uri "$baseUrl/models" -Headers $authHeaders -TimeoutSec 30 -ErrorAction Stop
    }
    catch {
        Write-Warning "omp: QwenCloud PAYG roster fetch failed: $_"
        return $false
    }
    $liveIds = @()
    foreach ($entry in @($modelsDoc.data)) {
        if ($entry.id) { $liveIds += "$($entry.id)" }
    }
    if ($liveIds.Count -eq 0) {
        Write-Warning "omp: QwenCloud PAYG roster is empty."
        return $false
    }
    Write-Verbose "omp: fetched $($liveIds.Count) live model ids"

    # 2. Harvest curated metadata through a throwaway discovery provider, so the shipped
    #    stanza can stay static. omp's bundled catalog fills the gaps the endpoint leaves.
    $harvestDir = Join-Path ([IO.Path]::GetTempPath()) ('omp-qwc-roster-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $harvestDir -Force | Out-Null
    $meta = @{}
    try {
        $harvestYml = @"
providers:
  ${providerId}:
    baseUrl: $baseUrl
    api: openai-completions
    apiKey: QWENCLOUD_PAYG_API_KEY
    authHeader: true
    discovery:
      type: openai-models-list
      timeoutMs: 15000
"@
        [IO.File]::WriteAllText((Join-Path $harvestDir 'models.yml'), $harvestYml, [Text.UTF8Encoding]::new($false))
        $prevAgentDir = $env:PI_CODING_AGENT_DIR
        $env:PI_CODING_AGENT_DIR = $harvestDir
        try {
            $rowsJson = (& omp models $providerId --json 2>$null | Out-String)
        }
        finally {
            $env:PI_CODING_AGENT_DIR = $prevAgentDir
        }
        if ($rowsJson -and $rowsJson.Trim()) {
            foreach ($row in @(($rowsJson | ConvertFrom-Json).models)) {
                if ($row.id) { $meta["$($row.id)"] = $row }
            }
        }
    }
    catch {
        Write-Verbose "omp: metadata harvest failed: $_"
    }
    finally {
        Remove-Item -LiteralPath $harvestDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Verbose "omp: $($meta.Count) ids carry curated catalog metadata"

    # 3. Deterministic non-text denylist.
    $denyPrefixes = @('fun-asr', 'happyhorse-', 'qwen-audio-', 'qwen-image-', 'text-embedding-', 'wan2.7-')
    $denySubstrings = @('realtime', 'omni', 'livetranslate', '-tts', 'tts-', 'asr', 'embedding', 'image', 'ocr', 'video', 'vd-', '-vc', 'translation', 'rerank', 'speech', 'tingwu')

    $candidates = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $liveIds) {
        $lower = $id.ToLowerInvariant()
        $denied = $false
        foreach ($prefix in $denyPrefixes) { if ($lower.StartsWith($prefix)) { $denied = $true; break } }
        if (-not $denied) {
            foreach ($needle in $denySubstrings) { if ($lower.Contains($needle)) { $denied = $true; break } }
        }
        if ($denied) { continue }
        $row = $meta[$id]
        if (-not $row) { continue }
        # discovery's generic fallback: unknown to the catalog -> skip until catalogued
        if ($row.contextWindow -eq 128000 -and $row.maxTokens -eq 32768) { continue }
        # Long-context floor: current-generation chat models all clear 500K; smaller
        # rows are legacy snapshots, not usable advisor candidates.
        if ($row.contextWindow -lt 500000) { continue }
        $candidates.Add($id)
    }
    Write-Verbose "omp: $($candidates.Count) curated text-LLM candidates after denylist"

    # 4. Known LLM provider prefixes pass through; anything else is ambiguous and gets
    #    classified by one LLM call.
    $llmFamilies = @('qwen', 'deepseek', 'glm', 'kimi', 'qvq', 'qwq', 'tongyi', 'zhipu')
    $drop = [System.Collections.Generic.List[string]]::new()
    $ambiguous = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $candidates) {
        $lower = $id.ToLowerInvariant()
        $known = $false
        foreach ($family in $llmFamilies) { if ($lower.StartsWith($family)) { $known = $true; break } }
        if (-not $known) { $ambiguous.Add($id) }
    }

    if ($ambiguous.Count -gt 0) {
        # Classifier = newest qwen chat model on the account (major.minor desc, then
        # plus > max > flash > coder), falling back to the largest-context candidate.
        $nameRank = [ordered]@{ 'plus' = 0; 'max' = 1; 'flash' = 2; 'coder' = 3; 'turbo' = 4; 'mt' = 5; 'vl' = 6 }
        $pick = $null
        foreach ($id in $candidates) {
            $lower = $id.ToLowerInvariant()
            if (-not $lower.StartsWith('qwen')) { continue }
            $m = [regex]::Match($lower, '^qwen(\d+)\.(\d+)-(.+)$')
            $major = 0; $minor = 0; $suffix = $lower
            if ($m.Success) { $major = [int]$m.Groups[1].Value; $minor = [int]$m.Groups[2].Value; $suffix = $m.Groups[3].Value }
            $rank = 9
            foreach ($key in $nameRank.Keys) { if ($suffix.StartsWith($key)) { $rank = $nameRank[$key]; break } }
            $score = [pscustomobject]@{ Id = $id; Major = $major; Minor = $minor; Rank = $rank }
            if ($null -eq $pick) { $pick = $score; continue }
            if ($score.Major -gt $pick.Major -or
                ($score.Major -eq $pick.Major -and $score.Minor -gt $pick.Minor) -or
                ($score.Major -eq $pick.Major -and $score.Minor -eq $pick.Minor -and $score.Rank -lt $pick.Rank)) {
                $pick = $score
            }
        }
        if ($null -eq $pick) {
            $bestCtx = -1
            foreach ($id in $candidates) { if ($meta[$id].contextWindow -gt $bestCtx) { $bestCtx = $meta[$id].contextWindow; $pick = [pscustomobject]@{ Id = $id } } }
        }

        $classifierId = if ($null -ne $pick) { $pick.Id } else { $candidates[0] }
        $idList = ($ambiguous -join "`n")
        $prompt = @"
You are classifying model IDs offered by an LLM API gateway.

TASK: for each ID below decide whether it is a TEXT LLM (a chat / reasoning / coding language model) or NOT.

Return NOT a text LLM if the ID indicates image generation/understanding, audio (ASR, TTS, realtime voice, omni voice chat), live speech translation, video generation, embeddings, reranking or OCR.

Return text LLM for everything else, including unknown, preview or oddly named IDs whose purpose is not clearly non-text.

IDs (one per line):
$idList

OUTPUT FORMAT: a single JSON array of strings with ONLY the IDs that are NOT text LLMs. No commentary, no markdown fence.
"@
        $body = @{
            model = $classifierId
            messages = @(@{ role = 'user'; content = $prompt })
            temperature = 0
        } | ConvertTo-Json -Depth 6

        try {
            $reply = Invoke-RestMethod -Uri "$baseUrl/chat/completions" -Method Post -Headers $authHeaders -ContentType 'application/json' -Body $body -TimeoutSec 120 -ErrorAction Stop
            $content = "$($reply.choices[0].message.content)"
            $m = [regex]::Match($content, '\[.*\]', 'Singleline')
            if ($m.Success) {
                foreach ($bad in @(($m.Value | ConvertFrom-Json))) {
                    if ($ambiguous -contains "$bad") { $drop.Add("$bad") }
                }
                Write-Host "omp: classifier $classifierId marked $($drop.Count) of $($ambiguous.Count) ambiguous ids as non-text" -ForegroundColor DarkGray
            }
            else {
                Write-Warning "omp: classifier reply carried no JSON array; keeping ambiguous ids unchanged."
            }
        }
        catch {
            Write-Warning "omp: classifier call via $classifierId failed ($_); keeping ambiguous ids unchanged."
        }
    }

    $kept = [System.Collections.Generic.List[string]]::new()
    foreach ($id in $candidates) { if ($drop -notcontains $id) { $kept.Add($id) } }
    if ($kept.Count -eq 0) {
        Write-Warning "omp: roster would be empty; models.yml left untouched."
        return $false
    }

    # 5. Top up the generic aliases the curated pipeline cannot see.
    #    qwen-max / qwen-plus / qwen-flash are live ids omp's bundled catalog does
    #    not know, so discovery hands them back with the generic 128K/32K fallback
    #    and step 3's curated-only rule drops them. They resolve on the gateway, so
    #    they are appended with the curated limits below -- never from the harvested
    #    rows, which carry that junk fallback (measured 2026-10-09: 128000/32768,
    #    reasoning false). maxTokens is re-verified per alias with one out-of-range
    #    max_tokens request: the gateway rejects it with "Range of max_tokens
    #    should be [1, N]" before any token is spent. A gone/retired reply drops the
    #    id, so an alias withdrawn upstream self-heals; every other reply keeps the
    #    curated value but reports whether it was verified. contextWindow has no
    #    cheap probe and stays static; qwen-max mirrors qwen-plus on the max>=plus
    #    assumption because the exhausted free tier blocks its probe. The effort ladders
    #    are assumed too, copied from the versioned Qwen3 siblings (qwen3.8-plus,
    #    qwen3.8-flash) since the gateway exposes no ladder probe.
    $aliasModels = @(
        [pscustomobject]@{ Id = 'qwen-max';   ContextWindow = 1000000; MaxTokens = 32768; Reasoning = $true; Input = 'text, image'; Efforts = @('minimal', 'low', 'medium', 'high') }
        [pscustomobject]@{ Id = 'qwen-plus';  ContextWindow = 1000000; MaxTokens = 32768; Reasoning = $true; Input = 'text, image'; Efforts = @('minimal', 'low', 'medium', 'high') }
        [pscustomobject]@{ Id = 'qwen-flash'; ContextWindow = 1000000; MaxTokens = 32768; Reasoning = $true; Input = 'text';          Efforts = @('minimal', 'low', 'medium', 'high') }
    )
    $aliasSpec = @{}
    foreach ($alias in $aliasModels) {
        if ($kept -contains $alias.Id) { continue }
        $verified = $false
        try {
            $null = Invoke-RestMethod -Uri "$baseUrl/chat/completions" -Method Post -Headers $authHeaders -ContentType 'application/json' -TimeoutSec 60 -ErrorAction Stop -Body (@{
                model      = $alias.Id
                messages   = @(@{ role = 'user'; content = 'x' })
                max_tokens = $alias.MaxTokens + 1
            } | ConvertTo-Json -Depth 6)
            # Accepted: the real cap is at least the requested value, so the static
            # number is only a floor and may be too low.
            Write-Warning "omp: $($alias.Id) accepted max_tokens $($alias.MaxTokens + 1); curated cap $($alias.MaxTokens) is a floor."
        }
        catch {
            # Windows PowerShell 5.1 leaves ErrorDetails empty on a WebException,
            # so the gateway's reason comes off the failed response instead.
            $detail = "$($_.ErrorDetails.Message)"
            if (-not $detail.Trim()) {
                try {
                    $failed = $_.Exception.Response
                    if ($failed) {
                        $stream = $failed.GetResponseStream()
                        if ($stream) {
                            if ($stream.CanSeek) { $stream.Position = 0 }
                            $reader = New-Object System.IO.StreamReader($stream)
                            try { $detail = $reader.ReadToEnd() } finally { $reader.Dispose() }
                        }
                    }
                }
                catch { }
            }
            if (-not $detail.Trim()) { $detail = "$($_.Exception.Message)" }
            if ($detail -match 'model[_ ]not[_ ](found|exist)|does not exist') {
                Write-Warning "omp: $($alias.Id) no longer exists on QwenCloud PAYG; skipped."
                continue
            }
            # Both wordings seen in the wild: the QwenCloud range error and
            # DashScope's "requested > cap" form.
            $cap = [regex]::Match($detail, 'Range of max_tokens should be \[1, (\d+)\]|max_tokens:\s*\d+\s*>\s*(\d+)')
            if ($cap.Success) {
                $capValue = if ($cap.Groups[1].Success) { $cap.Groups[1].Value } else { $cap.Groups[2].Value }
                $alias.MaxTokens = [int]$capValue
                $verified = $true
            }
            elseif ($detail -match '(?i)quota|rate.?limit|timed out|timeout') {
                Write-Verbose "omp: $($alias.Id) cap not probed (quota/rate/transient); keeping curated value."
            }
            else {
                Write-Warning "omp: $($alias.Id) cap could not be read from the gateway reply; keeping curated value $($alias.MaxTokens)."
            }
        }
        $aliasSpec[$alias.Id] = $alias
        $kept.Add($alias.Id)
        Write-Verbose "omp: alias $($alias.Id) topped up (context $($alias.ContextWindow), max $($alias.MaxTokens), verified $verified)"
    }

    # 6. Emit the static provider stanza.
    $block = [System.Collections.Generic.List[string]]::new()
    $block.Add('  # QwenCloud pay-as-you-go channel (sk-ws- key). Separate provider id from')
    $block.Add('  # `alibaba-token-plan` on purpose: the plan key (sk-sp-) only authenticates on')
    $block.Add('  # token-plan.<region>.maas.aliyuncs.com. Roster generated by')
    $block.Add('  # Sync-OmpQwenCloudPaygRoster -- do not edit by hand.')
    $block.Add("  $providerId`:")
    $block.Add("    baseUrl: $baseUrl")
    $block.Add("    api: openai-completions")
    $block.Add("    apiKey: QWENCLOUD_PAYG_API_KEY # env-var name; falls back to this literal string if unset")
    $block.Add("    authHeader: true")
    $block.Add("    models:")
    foreach ($id in $kept) {
        $display = ($id -replace '[-_/]+', ' ').Trim()
        $display = (Get-Culture).TextInfo.ToTitleCase($display.ToLowerInvariant())
        $block.Add("      - id: `"$id`"")
        $block.Add("        name: `"$display`"")
        $alias = $aliasSpec[$id]
        if ($alias) {
            # Aliases carry curated limits from the table above; never read the
            # harvested row, which holds discovery's generic 128K/32K fallback.
            $block.Add("        contextWindow: $($alias.ContextWindow)")
            $block.Add("        maxTokens: $($alias.MaxTokens)")
            $block.Add("        reasoning: $(if ($alias.Reasoning) { 'true' } else { 'false' })")
            $block.Add("        input: [$($alias.Input)]")
            if ($alias.Efforts.Count -gt 0) {
                $ladder = ($alias.Efforts | ForEach-Object { "`"$_`"" }) -join ', '
                $block.Add("        thinking: { mode: effort, efforts: [$ladder] }")
            }
            continue
        }
        $row = $meta[$id]
        $block.Add("        contextWindow: $($row.contextWindow)")
        $block.Add("        maxTokens: $($row.maxTokens)")
        $block.Add("        reasoning: $(if ($row.reasoning) { 'true' } else { 'false' })")
        $inputs = @($row.input | ForEach-Object { "$_" })
        if ($inputs.Count -le 1) {
            $block.Add("        input: [text]")
        }
        else {
            $block.Add("        input: [text, image]")
        }
        $efforts = @()
        if ($row.thinking) {
            $efforts = @($row.thinking | ForEach-Object { "$_" } | Where-Object { $_ -in @('minimal', 'low', 'medium', 'high', 'xhigh', 'max') })
        }
        if ($efforts.Count -gt 0) {
            $ladder = ($efforts | ForEach-Object { "`"$_`"" }) -join ', '
            $block.Add("        thinking: { mode: effort, efforts: [$ladder] }")
        }
    }
    $blockText = ($block -join "`n")
    $hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($blockText))).Replace('-', '')

    if (-not $Force -and (Test-Path -LiteralPath $stampFile)) {
        $previous = (Get-Content -LiteralPath $stampFile -Raw).Trim()
        if ($previous -eq $hash) {
            Write-Host "omp: qwencloud-payg roster unchanged ($($kept.Count) models) -- skipping" -ForegroundColor DarkGray
            return $true
        }
    }

    # Replace the whole qwencloud-payg stanza (or append it when absent).
    $modelsContent = Get-Content -LiteralPath $modelsFile -Raw
    $modelsNewline = if ($modelsContent -match "`r`n") { "`r`n" } else { "`n" }
    $modelsLines = [System.Collections.Generic.List[string]]::new()
    if (-not [string]::IsNullOrEmpty($modelsContent)) {
        foreach ($existingLine in ($modelsContent -split "`r?`n")) { $modelsLines.Add($existingLine) }
    }

    # Replace every qwencloud-payg stanza (plus each one's leading 2-space comment
    # header) with the freshly built block. Duplicate stanzas from an earlier bug are
    # collapsed in the same pass, so the function is self-healing.
    $keyIdxs = [System.Collections.Generic.List[int]]::new()
    for ($i = 0; $i -lt $modelsLines.Count; $i++) {
        if ($modelsLines[$i] -match '^\s{2}qwencloud-payg\s*:\s*$') { $keyIdxs.Add($i) }
    }
    if ($keyIdxs.Count -gt 0) {
        $ranges = [System.Collections.Generic.List[object]]::new()
        foreach ($key in $keyIdxs) {
            $headerStart = $key
            while ($headerStart -gt 0 -and $modelsLines[$headerStart - 1] -match '^\s{2,4}#') { $headerStart-- }
            # Body ends at the next sibling provider key (2-space indent, not a comment).
            $bodyEnd = $modelsLines.Count
            for ($i = $key + 1; $i -lt $modelsLines.Count; $i++) {
                if ($modelsLines[$i] -match '^\s{2}[A-Za-z0-9_.\-]+\s*:\s*$') { $bodyEnd = $i; break }
            }
            if ($ranges.Count -gt 0 -and $headerStart -le $ranges[$ranges.Count - 1].End) {
                $ranges[$ranges.Count - 1].End = [Math]::Max($ranges[$ranges.Count - 1].End, $bodyEnd)
            }
            else {
                $ranges.Add([pscustomobject]@{ Start = $headerStart; End = $bodyEnd })
            }
        }
        $insertAt = $ranges[0].Start
        for ($r = $ranges.Count - 1; $r -ge 0; $r--) {
            $modelsLines.RemoveRange($ranges[$r].Start, $ranges[$r].End - $ranges[$r].Start)
        }
        foreach ($blockLine in ($blockText -split "`r?`n")) { $modelsLines.Insert($insertAt, $blockLine); $insertAt++ }
    }
    else {
        $hasRoot = $false
        foreach ($line in $modelsLines) { if ($line -match '^\s{0,2}providers\s*:\s*$') { $hasRoot = $true; break } }
        if ($modelsLines.Count -gt 0 -and $modelsLines[$modelsLines.Count - 1].Trim() -ne '') { $modelsLines.Add('') }
        if (-not $hasRoot) { $modelsLines.Add('providers:') }
        foreach ($blockLine in ($blockText -split "`r?`n")) { $modelsLines.Add($blockLine) }
    }

    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    Copy-Item -LiteralPath $modelsFile -Destination "$modelsFile.$stamp.bak" -Force
    [IO.File]::WriteAllText($modelsFile, (($modelsLines -join $modelsNewline).TrimEnd() + $modelsNewline), [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($stampFile, $hash, [Text.UTF8Encoding]::new($false))
    Write-Host "omp: qwencloud-payg roster written ($($kept.Count) models, backup: $modelsFile.$stamp.bak)" -ForegroundColor Green
    return $true
}

function Set-OmpJudgeLocalLemonade {
    <#
.SYNOPSIS
    Configures oh-my-pi (omp) to use LiquidAI LFM3-1.7B via Lemonade as judge/tiny model, with memory inheriting tiny.
.DESCRIPTION
    Probes for the local util\Set-OmpJudgeLocalLemonade.ps1 script under the profile directory
    or downloads it from the repository if missing (or when -UpdateScript is supplied).
    Executes the script in an isolated PowerShell process. Setup gates on judge probes shaped like
    omp's own requests; batched judgments such as find fall back to omp's default model. The
    previous tiny model becomes tiny's fallback; the previous judge becomes judge's fallback unless
    it is one of omp's built-in local models.
.PARAMETER Checkpoint
    Hugging Face checkpoint (repo:variant) registered when no LFM3 model exists yet.
.PARAMETER ModelName
    Lemonade model name for a new registration.
.PARAMETER ProviderId
    omp provider id for the Lemonade endpoint.
.PARAMETER ContextWindow
    Context size Lemonade loads the model with, and the window omp budgets for it.
.PARAMETER MinLlamaCppBuild
    Oldest llama.cpp build that supports LFM3.
.PARAMETER NonInteractive
    Suppresses the optional Lemonade installation prompt.
.PARAMETER UpdateScript
    Forces downloading the latest script from the remote repository before running.
.EXAMPLE
    Set-OmpJudgeLocalLemonade
.EXAMPLE
    Set-OmpJudgeLocalLemonade -ContextWindow 65536
.EXAMPLE
    Set-OmpJudgeLocalLemonade -UpdateScript
#>
    [CmdletBinding()]
    param(
        [ValidatePattern('^[^/:\s]+/[^/:\s]+:[^/:\s]+$')]
        [string]$Checkpoint,
        [ValidatePattern('^[A-Za-z0-9._-]+$')]
        [string]$ModelName,
        [ValidatePattern('^[a-z0-9][a-z0-9._-]*$')]
        [string]$ProviderId,
        [ValidateRange(2048, 262144)]
        [int]$ContextWindow,
        [int]$MinLlamaCppBuild,
        [switch]$NonInteractive,
        [switch]$UpdateScript
    )

    # Resolve profile directory and local util script target
    $profileDir = if ($PROFILE -and "$PROFILE" -ne '') {
        $targetProfile = if ($PROFILE -is [System.Management.Automation.PSObject] -and $PROFILE.CurrentUserCurrentHost) {
            $PROFILE.CurrentUserCurrentHost
        } else {
            "$PROFILE"
        }
        Split-Path -Parent $targetProfile
    } else {
        Join-Path $env:USERPROFILE 'Documents\WindowsPowerShell'
    }
    $utilDir = Join-Path $profileDir 'util'
    $scriptPath = Join-Path $utilDir 'Set-OmpJudgeLocalLemonade.ps1'

    if ($UpdateScript -or -not (Test-Path -LiteralPath $scriptPath)) {
        $remoteUrl = $_AiToolsInternal.Urls.OmpJudgeLocalLemonade
        if (-not $remoteUrl) {
            $remoteUrl = 'https://raw.githubusercontent.com/thejjw/thejjw/main/WindowsPowerShell/util/Set-OmpJudgeLocalLemonade.ps1'
        }

        Write-Host "Fetching Set-OmpJudgeLocalLemonade.ps1 from $remoteUrl..." -ForegroundColor Cyan
        $tempFile = [System.IO.Path]::GetTempFileName()
        try {
            $cacheBuster = '?cb={0}' -f [guid]::NewGuid().ToString('N')
            if (Get-Command 'Invoke-WebRequest2' -ErrorAction SilentlyContinue) {
                Invoke-WebRequest2 -Uri ($remoteUrl + $cacheBuster) -OutFile $tempFile -UseBasicParsing | Out-Null
            } else {
                Invoke-RestMethod -Uri ($remoteUrl + $cacheBuster) -OutFile $tempFile
            }

            # Validate downloaded script before installing
            $fileItem = Get-Item -LiteralPath $tempFile -ErrorAction Stop
            if ($fileItem.Length -le 0) {
                throw 'Downloaded script is empty.'
            }

            $errors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($tempFile, [ref]$null, [ref]$errors)
            if ($errors -and $errors.Count -gt 0) {
                throw "Downloaded script contains syntax errors: $($errors[0].Message)"
            }

            if (-not (Test-Path -LiteralPath $utilDir)) {
                New-Item -ItemType Directory -Path $utilDir -Force | Out-Null
            }
            [System.IO.File]::Copy($tempFile, $scriptPath, $true)
            Write-Host "Saved Set-OmpJudgeLocalLemonade.ps1 to $scriptPath." -ForegroundColor Green
        } catch {
            Write-Error "Failed to download Set-OmpJudgeLocalLemonade.ps1: $_"
            if (-not (Test-Path -LiteralPath $scriptPath)) {
                return
            }
            Write-Warning "Falling back to existing local script at $scriptPath."
        } finally {
            if ($tempFile -and (Test-Path -LiteralPath $tempFile)) {
                Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
            }
        }
    }

    if (-not (Test-Path -LiteralPath $scriptPath)) {
        Write-Error "Set-OmpJudgeLocalLemonade.ps1 not found at $scriptPath."
        return
    }

    # Forward parameters explicitly passed by caller
    $cliArgs = [System.Collections.Generic.List[string]]::new()
    $cliArgs.Add('-NoProfile')
    $cliArgs.Add('-ExecutionPolicy')
    $cliArgs.Add('Bypass')
    $cliArgs.Add('-File')
    $cliArgs.Add($scriptPath)

    if ($PSBoundParameters.ContainsKey('Checkpoint')) {
        $cliArgs.Add('-Checkpoint')
        $cliArgs.Add($Checkpoint)
    }
    if ($PSBoundParameters.ContainsKey('ModelName')) {
        $cliArgs.Add('-ModelName')
        $cliArgs.Add($ModelName)
    }
    if ($PSBoundParameters.ContainsKey('ProviderId')) {
        $cliArgs.Add('-ProviderId')
        $cliArgs.Add($ProviderId)
    }
    if ($PSBoundParameters.ContainsKey('ContextWindow')) {
        $cliArgs.Add('-ContextWindow')
        $cliArgs.Add($ContextWindow.ToString())
    }
    if ($PSBoundParameters.ContainsKey('MinLlamaCppBuild')) {
        $cliArgs.Add('-MinLlamaCppBuild')
        $cliArgs.Add($MinLlamaCppBuild.ToString())
    }

    if ($NonInteractive) { $cliArgs.Add('-NonInteractive') }

    $psExe = if ($PSVersionTable.PSVersion.Major -ge 6) { 'pwsh.exe' } else { 'powershell.exe' }
    & $psExe @cliArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Set-OmpJudgeLocalLemonade script exited with code $LASTEXITCODE."
    }
}

function Set-OmpJudgeLocalLlamaCpp {
    <#
.SYNOPSIS
    Configures oh-my-pi (omp) to use LiquidAI LFM3-1.7B via a self-managed llama.cpp server as judge/tiny model, with memory inheriting tiny.
.DESCRIPTION
    Probes for the local util\Set-OmpJudgeLocalLlamaCpp.ps1 script under the profile directory
    or downloads it from the repository if missing (or when -UpdateScript is supplied).
    Executes the script in an isolated PowerShell process. Setup downloads llama.cpp and the
    model into ~\llama-cpp-tiny after printing the machine's resources and asking for
    confirmation, then gates on judge probes shaped like omp's own requests before pointing omp's
    judge/tiny roles at the server (batched judgments such as find fall back to omp's default
    model). The previous tiny model becomes tiny's fallback; the previous judge becomes judge's
    fallback unless it is one of omp's built-in local models. -Start, -Stop and -Status manage the
    server afterwards.
.PARAMETER Checkpoint
    Hugging Face checkpoint (owner/repo:variant) of the GGUF model.
.PARAMETER ModelId
    Model id served by llama-server and used in omp.
.PARAMETER ProviderId
    omp provider id for the llama-server endpoint.
.PARAMETER Backend
    auto, vulkan or cpu.
.PARAMETER ContextWindow
    'auto' (by total RAM) or a context size.
.PARAMETER Port
    Preferred loopback port; when omitted and busy, the next free port is used.
.PARAMETER Build
    latest (stable release's build), nightly, or a b#### tag.
.PARAMETER IdleSleepSeconds
    Seconds of idle time before the model is unloaded; -1 disables.
.PARAMETER AutoStart
    Also register the per-user logon task that starts the server.
.PARAMETER Yes
    Skip the confirmation prompt.
.PARAMETER Start
    Start the configured server.
.PARAMETER Stop
    Stop the configured server.
.PARAMETER Status
    Show the server status.
.PARAMETER RemoveAutoStart
    Remove the logon task.
.PARAMETER InstallService
    (Elevated) Run the server as the Windows service 'llama-cpp-tiny' through shawl.
.PARAMETER ShawlPath
    Path to shawl.exe for -InstallService (default: shawl.exe on PATH).
.PARAMETER RemoveService
    (Elevated) Remove the Windows service.
.PARAMETER UpdateScript
    Forces downloading the latest script from the remote repository before running.
.EXAMPLE
    Set-OmpJudgeLocalLlamaCpp
.EXAMPLE
    Set-OmpJudgeLocalLlamaCpp -Backend cpu -AutoStart
.EXAMPLE
    Set-OmpJudgeLocalLlamaCpp -Status
#>
    [CmdletBinding()]
    param(
        [ValidatePattern('^[^/:\s]+/[^/:\s]+:[^/:\s]+$')]
        [string]$Checkpoint,
        [ValidatePattern('^[A-Za-z0-9._-]+$')]
        [string]$ModelId,
        [ValidatePattern('^[a-z0-9][a-z0-9._-]*$')]
        [string]$ProviderId,
        [ValidateSet('auto', 'vulkan', 'cpu')]
        [string]$Backend,
        [ValidatePattern('^(auto|\d+)$')]
        [string]$ContextWindow,
        [ValidateRange(1024, 65535)]
        [int]$Port,
        [ValidatePattern('^(latest|nightly|b\d+)$')]
        [string]$Build,
        [ValidateRange(-1, 604800)]
        [int]$IdleSleepSeconds,
        [switch]$AutoStart,
        [switch]$Yes,
        [switch]$Start,
        [switch]$Stop,
        [switch]$Status,
        [switch]$RemoveAutoStart,
        [switch]$InstallService,
        [string]$ShawlPath,
        [switch]$RemoveService,
        [switch]$UpdateScript
    )

    # Resolve profile directory and local util script target
    $profileDir = if ($PROFILE -and "$PROFILE" -ne '') {
        $targetProfile = if ($PROFILE -is [System.Management.Automation.PSObject] -and $PROFILE.CurrentUserCurrentHost) {
            $PROFILE.CurrentUserCurrentHost
        } else {
            "$PROFILE"
        }
        Split-Path -Parent $targetProfile
    } else {
        Join-Path $env:USERPROFILE 'Documents\WindowsPowerShell'
    }
    $utilDir = Join-Path $profileDir 'util'
    $scriptPath = Join-Path $utilDir 'Set-OmpJudgeLocalLlamaCpp.ps1'

    if ($UpdateScript -or -not (Test-Path -LiteralPath $scriptPath)) {
        $remoteUrl = $_AiToolsInternal.Urls.OmpJudgeLocalLlamaCpp
        if (-not $remoteUrl) {
            $remoteUrl = 'https://raw.githubusercontent.com/thejjw/thejjw/main/WindowsPowerShell/util/Set-OmpJudgeLocalLlamaCpp.ps1'
        }

        Write-Host "Fetching Set-OmpJudgeLocalLlamaCpp.ps1 from $remoteUrl..." -ForegroundColor Cyan
        $tempFile = [System.IO.Path]::GetTempFileName()
        try {
            $cacheBuster = '?cb={0}' -f [guid]::NewGuid().ToString('N')
            if (Get-Command 'Invoke-WebRequest2' -ErrorAction SilentlyContinue) {
                Invoke-WebRequest2 -Uri ($remoteUrl + $cacheBuster) -OutFile $tempFile -UseBasicParsing | Out-Null
            } else {
                Invoke-RestMethod -Uri ($remoteUrl + $cacheBuster) -OutFile $tempFile
            }

            # Validate downloaded script before installing
            $fileItem = Get-Item -LiteralPath $tempFile -ErrorAction Stop
            if ($fileItem.Length -le 0) {
                throw 'Downloaded script is empty.'
            }

            $errors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($tempFile, [ref]$null, [ref]$errors)
            if ($errors -and $errors.Count -gt 0) {
                throw "Downloaded script contains syntax errors: $($errors[0].Message)"
            }

            if (-not (Test-Path -LiteralPath $utilDir)) {
                New-Item -ItemType Directory -Path $utilDir -Force | Out-Null
            }
            [System.IO.File]::Copy($tempFile, $scriptPath, $true)
            Write-Host "Saved Set-OmpJudgeLocalLlamaCpp.ps1 to $scriptPath." -ForegroundColor Green
        } catch {
            Write-Error "Failed to download Set-OmpJudgeLocalLlamaCpp.ps1: $_"
            if (-not (Test-Path -LiteralPath $scriptPath)) {
                return
            }
            Write-Warning "Falling back to existing local script at $scriptPath."
        } finally {
            if ($tempFile -and (Test-Path -LiteralPath $tempFile)) {
                Remove-Item -LiteralPath $tempFile -Force -ErrorAction SilentlyContinue
            }
        }
    }

    if (-not (Test-Path -LiteralPath $scriptPath)) {
        Write-Error "Set-OmpJudgeLocalLlamaCpp.ps1 not found at $scriptPath."
        return
    }

    # Forward parameters explicitly passed by caller (values as name/value pairs, switches by name)
    $cliArgs = [System.Collections.Generic.List[string]]::new()
    $cliArgs.AddRange([string[]]@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $scriptPath))
    foreach ($name in 'Checkpoint', 'ModelId', 'ProviderId', 'Backend', 'ContextWindow', 'Port', 'Build', 'IdleSleepSeconds', 'ShawlPath') {
        if ($PSBoundParameters.ContainsKey($name)) {
            $cliArgs.Add("-$name")
            $cliArgs.Add([string]$PSBoundParameters[$name])
        }
    }
    foreach ($name in 'AutoStart', 'Yes', 'Start', 'Stop', 'Status', 'RemoveAutoStart', 'InstallService', 'RemoveService') {
        if ($PSBoundParameters.ContainsKey($name) -and $PSBoundParameters[$name].IsPresent) {
            $cliArgs.Add("-$name")
        }
    }

    # The child inherits this console, so the script's confirmation prompt works here.
    $psExe = if ($PSVersionTable.PSVersion.Major -ge 6) { 'pwsh.exe' } else { 'powershell.exe' }
    & $psExe @cliArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Set-OmpJudgeLocalLlamaCpp script exited with code $LASTEXITCODE."
    }
}

function Install-ClaudezSetup {
    <#
.SYNOPSIS
    Configures claudez MCP servers for Z.AI.

.DESCRIPTION
    Configures claude MCP servers for Z.AI.
    Uses a flag file under ~/.claude to skip duplicate MCP setup runs unless -Force is specified.

.PARAMETER Token
    Z.AI API token used for MCP server configuration.

.PARAMETER Force
    Re-runs MCP setup even if the setup flag already exists.

.EXAMPLE
    Install-ClaudezSetup -Token "<token>"

.EXAMPLE
    Install-ClaudezSetup -Token "<token>" -Force

.NOTES
    for delete/cleanup of existing MCP servers (if you want to start fresh):
    claude mcp list | ForEach-Object {
        $name = ($_ -split ':')[0].Trim()
        if ($name) { claude mcp remove $name }
    }

    Author: jjw(@thejjw)
    Last Edit: 2026-04
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Token,
        [switch]$Force
    )

    $claudeDir = Join-Path $HOME '.claude'
    $setupFlag = Join-Path $claudeDir '.claudez_setup_complete'

    $claudeCmd = Get-Command claude -ErrorAction SilentlyContinue
    if ($null -eq $claudeCmd) {
        Write-Host 'WARNING: claude CLI not found, skipping MCP server configuration' -ForegroundColor Yellow
        return $false
    }

    if ((Test-Path -LiteralPath $setupFlag) -and -not $Force) {
        Write-Host "claudez: MCP setup already completed (flag: $setupFlag) -- skipping"
        Write-Host 'claudez: use Install-ClaudezSetup -Force to reconfigure MCP servers' -ForegroundColor DarkGray
        return $true
    }

    Write-Host "claudez: configuring MCP servers..." -ForegroundColor Cyan

    # Check-before-add pattern: 'claude mcp list' is slow but idempotent; avoids duplicate entries
    # web-search-prime
    # https://docs.z.ai/devpack/mcp/search-mcp-server
    if (& claude mcp list | Select-String -Pattern 'web-search-prime' -Quiet) {
        Write-Host "claudez: web-search-prime already exists -- skipping" -ForegroundColor DarkGray
    }
    else {
        & claude mcp add -s user -t http web-search-prime https://api.z.ai/api/mcp/web_search_prime/mcp --header "Authorization: Bearer $Token" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "claudez: added web-search-prime" -ForegroundColor Green
        }
        else {
            Write-Warning "claudez: failed to add web-search-prime"
        }
    }

    # web-reader
    # https://docs.z.ai/devpack/mcp/reader-mcp-server
    if (& claude mcp list | Select-String -Pattern 'web-reader' -Quiet) {
        Write-Host "claudez: web-reader already exists -- skipping" -ForegroundColor DarkGray
    }
    else {
        & claude mcp add -s user -t http web-reader https://api.z.ai/api/mcp/web_reader/mcp --header "Authorization: Bearer $Token" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "claudez: added web-reader" -ForegroundColor Green
        }
        else {
            Write-Warning "claudez: failed to add web-reader"
        }
    }

    # zread
    # https://docs.z.ai/devpack/mcp/zread-mcp-server
    if (& claude mcp list | Select-String -Pattern 'zread' -Quiet) {
        Write-Host "claudez: zread already exists -- skipping" -ForegroundColor DarkGray
    }
    else {
        & claude mcp add -s user -t http zread https://api.z.ai/api/mcp/zread/mcp --header "Authorization: Bearer $Token" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "claudez: added zread" -ForegroundColor Green
        }
        else {
            Write-Warning "claudez: failed to add zread"
        }
    }

    # zai-mcp-server runs locally via npx (stdio transport), unlike the HTTP-based servers above
    # zai-mcp-server
    # https://docs.z.ai/devpack/mcp/vision-mcp-server
    if (& claude mcp list | Select-String -Pattern 'zai-mcp-server' -Quiet) {
        Write-Host "claudez: zai-mcp-server already exists -- skipping" -ForegroundColor DarkGray
    }
    else {
        & claude mcp add -s user zai-mcp-server --env Z_AI_API_KEY=$Token Z_AI_MODE=ZAI -- cmd /c npx -y "@z_ai/mcp-server" 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "claudez: added zai-mcp-server" -ForegroundColor Green
        }
        else {
            Write-Warning "claudez: failed to add zai-mcp-server"
        }
    }

    # Write a sentinel flag with metadata so future runs can detect and skip re-setup
    $flagInfo = @(
        "configuredAt=$(Get-Date -Format o)",
        "user=$env:USERNAME",
        'mode=ZAI'
    ) -join "`r`n"
    Set-Content -LiteralPath $setupFlag -Value $flagInfo -Encoding UTF8
    Write-Host 'claudez: MCP setup complete' -ForegroundColor Green
    return $true
}

# Briefly warn when Z.AI's UTC+8 peak window is active.
# Peak-hours and quota policy: https://docs.z.ai/devpack/overview
function Show-ZaiPeakWarning {
    param(
        [DateTime]$UtcNow = [DateTime]::UtcNow,
        [int]$DelaySeconds = 3
    )

    $UtcNow = $UtcNow.ToUniversalTime()
    if ($UtcNow.DayOfWeek -in [DayOfWeek]::Saturday, [DayOfWeek]::Sunday) {
        return
    }

    $peakStart = $UtcNow.Date.AddHours(6)
    $peakEnd = $UtcNow.Date.AddHours(10)
    if ($UtcNow -lt $peakStart -or $UtcNow -ge $peakEnd) {
        return
    }

    # Ceiling preserves a visible final minute until the peak window ends.
    $minutesLeft = [int][Math]::Ceiling(($peakEnd - $UtcNow).TotalMinutes)
    Write-Host ("Z.AI peak hours are active (14:00-18:00 UTC+8, Mon-Fri); ends in {0}h {1}m. Launching in 3 seconds..." -f [int][Math]::Floor($minutesLeft / 60), ($minutesLeft % 60)) -ForegroundColor Yellow
    Start-Sleep -Seconds $DelaySeconds
}

function claudez {
    <#
.SYNOPSIS
    Launches Claude Code through the Z.AI-backed profile helper.

.DESCRIPTION
    Reads the Z.AI API key from the ZAI_API_KEY environment variable
    (current session first, then User scope), runs one-time claudez setup,
    configures runtime environment, then invokes claude with the supplied arguments.
    If ZAI_API_KEY is not set, the function aborts and prints setup guidance.
    about supported models:
        "All plans support GLM-5.4, GLM-5.3 and GLM-5.3-Flash." (https://docs.z.ai/devpack/overview)
        See https://docs.z.ai/devpack/latest-model for the current lineup.
    about 1M context:
        GLM-5.4 supports a 1M context window (request via the [1m] suffix on the model name, e.g. glm-5.4[1m]).
        Z.AI also requires CLAUDE_CODE_AUTO_COMPACT_WINDOW=1000000 to actually exercise the 1M window
        (this profile sets it for you). GLM-5.3 and GLM-5.3-Flash also support 1M; legacy
        GLM models cap at 200K (GLM-5-Turbo, GLM-4.7) or 128K (GLM-4.5-Air).

.EXAMPLE
    claudez

.EXAMPLE
    claudez "Explain the current repository"

.EXAMPLE
    [Environment]::SetEnvironmentVariable('ZAI_API_KEY', '<your_token>', 'User')
    # Restart PowerShell, then run:
    claudez

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    # Read token using GetAiApiKey helper (process first, then Credential Manager, then legacy User env)
    $token = $_ProfileHelpers.GetAiApiKey('ZAI_API_KEY')

    if (-not $token) {
        Write-Host "ZAI_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@(
        'ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN', 'API_TIMEOUT_MS',
        'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'CLAUDE_CODE_AUTO_COMPACT_WINDOW',
        'CLAUDE_CODE_USE_POWERSHELL_TOOL', 'ANTHROPIC_DEFAULT_HAIKU_MODEL',
        'ANTHROPIC_DEFAULT_SONNET_MODEL', 'ANTHROPIC_DEFAULT_OPUS_MODEL',
        'CLAUDE_CODE_SUBAGENT_MODEL', 'CLAUDE_CODE_EFFORT_LEVEL',
        'ENABLE_PROMPT_CACHING_1H'
    ))

    $env:ANTHROPIC_BASE_URL = "https://api.z.ai/api/anthropic"
    $env:ANTHROPIC_AUTH_TOKEN = $token
    $env:API_TIMEOUT_MS = "3000000"
    $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1"
    # Request 1-hour prompt-cache TTL (API-key backends default to 5m; opt in explicitly)
    $env:ENABLE_PROMPT_CACHING_1H = "1"
    # GLM-5.4 supports 1M context (suffix [1m] on the model name); see https://docs.z.ai/devpack/latest-model
    $env:CLAUDE_CODE_AUTO_COMPACT_WINDOW = "1000000"
    $env:CLAUDE_CODE_USE_POWERSHELL_TOOL = "1"

    # Map Anthropic model slots to Z.AI equivalents; remove once Claude Code auto-detects these
    $env:ANTHROPIC_DEFAULT_HAIKU_MODEL = "glm-5.3-flash"
    $env:ANTHROPIC_DEFAULT_SONNET_MODEL = "glm-5.3-flash"
    $env:ANTHROPIC_DEFAULT_OPUS_MODEL = "glm-5.4[1m]"

    $env:CLAUDE_CODE_SUBAGENT_MODEL = "glm-5.3-flash"
    # "For coding tasks, we recommend switching to `max` effort" (https://docs.z.ai/devpack/latest-model)
    $env:CLAUDE_CODE_EFFORT_LEVEL = "max"

    try {
        Install-GlobalClaudeMd
        Install-ClaudeGlobalSettings
        [void](Install-ClaudezSetup -Token $token)

        Show-ZaiPeakWarning
        claude @args
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
    }
}

function claudezm {
    <#
.SYNOPSIS
    Launches Claude Code with Z.AI settings and GLM model overrides. (Max plan compatibility mode)

.DESCRIPTION
    Performs the same setup as claudez, then temporarily sets the default Anthropic model variables
    to GLM-backed values before invoking claude.

.EXAMPLE
    claudezm

.EXAMPLE
    claudezm "Summarize the changed files"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    # Read token using GetAiApiKey helper (process first, then Credential Manager, then legacy User env)
    $token = $_ProfileHelpers.GetAiApiKey('ZAI_API_KEY')

    if (-not $token) {
        Write-Host "ZAI_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@(
        'ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN', 'API_TIMEOUT_MS',
        'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'CLAUDE_CODE_AUTO_COMPACT_WINDOW',
        'CLAUDE_CODE_USE_POWERSHELL_TOOL', 'ANTHROPIC_DEFAULT_HAIKU_MODEL',
        'ANTHROPIC_DEFAULT_SONNET_MODEL', 'ANTHROPIC_DEFAULT_OPUS_MODEL',
        'CLAUDE_CODE_SUBAGENT_MODEL', 'CLAUDE_CODE_EFFORT_LEVEL',
        'ENABLE_PROMPT_CACHING_1H'
    ))

    $env:ANTHROPIC_BASE_URL = "https://api.z.ai/api/anthropic"
    $env:ANTHROPIC_AUTH_TOKEN = $token
    $env:API_TIMEOUT_MS = "3000000"
    $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1"
    # Request 1-hour prompt-cache TTL (API-key backends default to 5m; opt in explicitly)
    $env:ENABLE_PROMPT_CACHING_1H = "1"
    # GLM-5.4 supports 1M context (suffix [1m] on the model name); see https://docs.z.ai/devpack/latest-model
    $env:CLAUDE_CODE_AUTO_COMPACT_WINDOW = "1000000"
    $env:CLAUDE_CODE_USE_POWERSHELL_TOOL = "1"

    # Max plan compatibility mode uses different default model routing.
    $env:ANTHROPIC_DEFAULT_HAIKU_MODEL = "glm-5.3-flash"
    $env:ANTHROPIC_DEFAULT_SONNET_MODEL = "glm-5.3-flash[1m]"
    $env:ANTHROPIC_DEFAULT_OPUS_MODEL = "glm-5.4[1m]"

    $env:CLAUDE_CODE_SUBAGENT_MODEL = "glm-5.3-flash"
    # "For coding tasks, we recommend switching to `max` effort" (https://docs.z.ai/devpack/latest-model)
    $env:CLAUDE_CODE_EFFORT_LEVEL = "max"

    try {
        Install-GlobalClaudeMd
        Install-ClaudeGlobalSettings
        [void](Install-ClaudezSetup -Token $token)

        Show-ZaiPeakWarning
        claude @args
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
    }
}

function claudezd {
    <#
.SYNOPSIS
    Launches claudez with permissions skipped.

.DESCRIPTION
    Forwards all arguments to claudez and appends --dangerously-skip-permissions.

.EXAMPLE
    claudezd

.EXAMPLE
    claudezd "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-04
#>
    $claudeArgs = $args + '--dangerously-skip-permissions'
    claudez @claudeArgs
}

function claudezmd {
    <#
.SYNOPSIS
    Launches claudezm with permissions skipped.

.DESCRIPTION
    Forwards all arguments to claudezm and appends --dangerously-skip-permissions.

.EXAMPLE
    claudezmd

.EXAMPLE
    claudezmd "Summarize the changed files"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-04
#>
    $claudeArgs = $args + '--dangerously-skip-permissions'
    claudezm @claudeArgs
}

# Briefly warn when DeepSeek's weekday peak windows (01:00-04:00, 06:00-10:00 UTC / 09:00-12:00, 14:00-18:00 UTC+8) are active.
# Weekends (Beijing time) bill uniformly at off-peak rates. Pricing & peak-hours policy: https://api-docs.deepseek.com/quick_start/pricing
function Show-DeepseekPeakWarning {
    param(
        [DateTime]$UtcNow = [DateTime]::UtcNow,
        [int]$DelaySeconds = 3
    )

    $UtcNow = $UtcNow.ToUniversalTime()
    # Weekends are uniformly off-peak (Beijing time; effective 2026-08-23),
    # so peak warnings apply only to Beijing Monday-Friday.
    $beijingNow = $UtcNow.AddHours(8)
    if ($beijingNow.DayOfWeek -in [DayOfWeek]::Saturday, [DayOfWeek]::Sunday) {
        return
    }

    $w1Start = $UtcNow.Date.AddHours(1)
    $w1End   = $UtcNow.Date.AddHours(4)
    $w2Start = $UtcNow.Date.AddHours(6)
    $w2End   = $UtcNow.Date.AddHours(10)

    $inWindow = $false
    $activeEnd = $null
    $windowLabel = ''

    if ($UtcNow -ge $w1Start -and $UtcNow -lt $w1End) {
        $inWindow = $true
        $activeEnd = $w1End
        $windowLabel = '01:00-04:00 UTC (09:00-12:00 UTC+8)'
    } elseif ($UtcNow -ge $w2Start -and $UtcNow -lt $w2End) {
        $inWindow = $true
        $activeEnd = $w2End
        $windowLabel = '06:00-10:00 UTC (14:00-18:00 UTC+8)'
    }

    if (-not $inWindow) {
        return
    }

    $minutesLeft = [int][Math]::Ceiling(($activeEnd - $UtcNow).TotalMinutes)
    Write-Host ("DeepSeek peak hours are active ({0}); 2x rates apply; ends in {1}h {2}m. Launching in {3} seconds..." -f $windowLabel, [int][Math]::Floor($minutesLeft / 60), ($minutesLeft % 60), $DelaySeconds) -ForegroundColor Yellow
    Start-Sleep -Seconds $DelaySeconds
}

function claudeds {
    <#
.SYNOPSIS
    Launches Claude Code through the DeepSeek endpoint.

.DESCRIPTION
    Reads the DeepSeek API key from the DEEPSEEK_API_KEY environment variable
    (current session first, then User scope), configures runtime environment,
    then invokes claude with the supplied arguments.
    If DEEPSEEK_API_KEY is not set, the function aborts and prints setup guidance.

.EXAMPLE
    claudeds

.EXAMPLE
    claudeds "Explain the current repository"

.EXAMPLE
    [Environment]::SetEnvironmentVariable('DEEPSEEK_API_KEY', '<your_key>', 'User')
    # Restart PowerShell, then run:
    claudeds

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    # Read key using GetAiApiKey helper (process first, then Credential Manager, then legacy User env)
    $key = $_ProfileHelpers.GetAiApiKey('DEEPSEEK_API_KEY')

    if (-not $key) {
        Write-Host "DEEPSEEK_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@(
        'ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_MODEL',
        'ANTHROPIC_DEFAULT_HAIKU_MODEL', 'ANTHROPIC_DEFAULT_SONNET_MODEL',
        'ANTHROPIC_DEFAULT_OPUS_MODEL', 'CLAUDE_CODE_SUBAGENT_MODEL',
        'CLAUDE_CODE_EFFORT_LEVEL', 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC',
        'CLAUDE_CODE_USE_POWERSHELL_TOOL', 'ENABLE_PROMPT_CACHING_1H',
        'CLAUDE_CODE_AUTO_COMPACT_WINDOW'
    ))

    $env:ANTHROPIC_BASE_URL = "https://api.deepseek.com/anthropic"
    $env:ANTHROPIC_AUTH_TOKEN = $key
    # [1m] suffix requests 1M context window from DeepSeek's Anthropic-compatible endpoint
    $env:ANTHROPIC_MODEL = "deepseek-v4-pro[1m]"
    $env:ANTHROPIC_DEFAULT_HAIKU_MODEL = "deepseek-flash"
    $env:ANTHROPIC_DEFAULT_SONNET_MODEL = "deepseek-v4-pro[1m]"
    $env:ANTHROPIC_DEFAULT_OPUS_MODEL = "deepseek-v4-pro[1m]"
    # Use flash for subagents -- fast tool routing
    $env:CLAUDE_CODE_SUBAGENT_MODEL = "deepseek-flash"
    $env:CLAUDE_CODE_EFFORT_LEVEL = "max"
    $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1"
    # Request 1-hour prompt-cache TTL (API-key backends default to 5m; opt in explicitly)
    $env:ENABLE_PROMPT_CACHING_1H = "1"
    $env:CLAUDE_CODE_USE_POWERSHELL_TOOL = "1"
    # 768K compaction threshold for 1M context window
    $env:CLAUDE_CODE_AUTO_COMPACT_WINDOW = "786432"
    try {
        Show-DeepseekPeakWarning
        claude @args
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
    }
}

function claudedsd {
    <#
.SYNOPSIS
    Launches claudeds with permissions skipped.

.DESCRIPTION
    Forwards all arguments to claudeds and appends --dangerously-skip-permissions.

.EXAMPLE
    claudedsd

.EXAMPLE
    claudedsd "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-05
#>
    $claudeArgs = $args + '--dangerously-skip-permissions'
    claudeds @claudeArgs
}

function claudeds2 {
    <#
.SYNOPSIS
    Launches Claude Code through the cheaper DeepSeek endpoint profile.

.DESCRIPTION
    Reads the DeepSeek API key from the DEEPSEEK_API_KEY environment variable
    (current session first, then User scope), configures a cheaper routing profile
    where Sonnet uses deepseek-flash and only Opus uses deepseek-v4-pro, then
    invokes claude with the supplied arguments.
    If DEEPSEEK_API_KEY is not set, the function aborts and prints setup guidance.

.EXAMPLE
    claudeds2

.EXAMPLE
    claudeds2 "Explain the current repository"

.EXAMPLE
    [Environment]::SetEnvironmentVariable('DEEPSEEK_API_KEY', '<your_key>', 'User')
    # Restart PowerShell, then run:
    claudeds2

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-09
#>
    # Read key using GetAiApiKey helper (process first, then Credential Manager, then legacy User env)
    $key = $_ProfileHelpers.GetAiApiKey('DEEPSEEK_API_KEY')

    if (-not $key) {
        Write-Host "DEEPSEEK_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@(
        'ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_MODEL',
        'ANTHROPIC_DEFAULT_HAIKU_MODEL', 'ANTHROPIC_DEFAULT_SONNET_MODEL',
        'ANTHROPIC_DEFAULT_OPUS_MODEL', 'CLAUDE_CODE_SUBAGENT_MODEL',
        'CLAUDE_CODE_EFFORT_LEVEL', 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC',
        'CLAUDE_CODE_USE_POWERSHELL_TOOL', 'ENABLE_PROMPT_CACHING_1H',
        'CLAUDE_CODE_AUTO_COMPACT_WINDOW'
    ))

    $env:ANTHROPIC_BASE_URL = "https://api.deepseek.com/anthropic"
    $env:ANTHROPIC_AUTH_TOKEN = $key
    $env:ANTHROPIC_MODEL = "deepseek-flash[1m]"
    $env:ANTHROPIC_DEFAULT_HAIKU_MODEL = "deepseek-flash"
    $env:ANTHROPIC_DEFAULT_SONNET_MODEL = "deepseek-flash[1m]"
    $env:ANTHROPIC_DEFAULT_OPUS_MODEL = "deepseek-v4-pro[1m]"
    $env:CLAUDE_CODE_SUBAGENT_MODEL = "deepseek-flash"
    $env:CLAUDE_CODE_EFFORT_LEVEL = "high"
    $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1"
    # Request 1-hour prompt-cache TTL (API-key backends default to 5m; opt in explicitly)
    $env:ENABLE_PROMPT_CACHING_1H = "1"
    $env:CLAUDE_CODE_USE_POWERSHELL_TOOL = "1"
    # 768K compaction threshold for 1M context window
    $env:CLAUDE_CODE_AUTO_COMPACT_WINDOW = "786432"

    try {
        Show-DeepseekPeakWarning
        claude @args
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
    }
}

function claudeds2d {
    <#
.SYNOPSIS
    Launches claudeds2 with permissions skipped.

.DESCRIPTION
    Forwards all arguments to claudeds2 and appends --dangerously-skip-permissions.

.EXAMPLE
    claudeds2d

.EXAMPLE
    claudeds2d "Summarize the changed files"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-05
#>
    $claudeArgs = $args + '--dangerously-skip-permissions'
    claudeds2 @claudeArgs
}

function Invoke-RemoteClaudeCodeBase {
    <#
.SYNOPSIS
Runs Claude Code on a remote SSH endpoint with temporary remote state.

.DESCRIPTION
Base64-encodes a bash launcher and delivers it via the SSH command argument,
keeping stdin free for the interactive Claude Code TUI. Sets the Anthropic
environment variables inline and starts claude on the remote host with a
temporary HOME, npm prefix, and workspace. When tmux with per-window
environment support is available, Claude runs in an isolated detachable tmux
server whose additional windows do not inherit Claude credentials. Otherwise,
the launcher uses the direct one-shot behavior. A root login (RemoteUser root,
or a root@host RemoteHost) also sets IS_SANDBOX=1, the marker Claude Code
requires before it accepts --dangerously-skip-permissions under uid 0.

.PARAMETER RemoteHost
SSH hostname, IP address, or legacy user@host target.

.PARAMETER RemoteUser
Optional SSH login name. Do not use this with a user@host RemoteHost value.

.PARAMETER ApiKey
Anthropic-compatible API key for the remote session.

.PARAMETER Port
SSH port to connect to. Defaults to 22.

.PARAMETER KeyFile
Path to an OpenSSH or PuTTY PPK private key. The key is copied to a restricted
temporary identity and used exclusively. PPK files use Plink; other keys use
OpenSSH.

.PARAMETER BaseUrl
Anthropic-compatible API base URL. Optional - omit for direct Anthropic API access.
Only needed when routing through a proxy or alternative endpoint.

.PARAMETER AnthropicModel
Optional primary model name (ANTHROPIC_MODEL).

.PARAMETER FableModel
Optional default Fable model name (ANTHROPIC_DEFAULT_FABLE_MODEL).

.PARAMETER HaikuModel
Default Haiku model name.

.PARAMETER SonnetModel
Default Sonnet model name.

.PARAMETER OpusModel
Default Opus model name.

.PARAMETER TimeoutMs
API timeout in milliseconds.

.PARAMETER Disable1M
Sets CLAUDE_CODE_DISABLE_1M_CONTEXT on the remote host.

.PARAMETER SubagentModel
Optional subagent model name (CLAUDE_CODE_SUBAGENT_MODEL). Default: empty.
Pass the same value the local claudez/claudezm profile uses so remote subagent
routing matches the local one.

.PARAMETER EffortLevel
Optional effort level (CLAUDE_CODE_EFFORT_LEVEL), e.g. "high" or "max".
Default: empty.

.PARAMETER AutoCompactWindow
Optional 1M-context auto-compact window (CLAUDE_CODE_AUTO_COMPACT_WINDOW).
Z.AI's glm-5.4[1m] requires "1000000" to actually exercise the 1M context window.
Default: empty.

.PARAMETER MaxContextTokens
Optional maximum context token count (CLAUDE_CODE_MAX_CONTEXT_TOKENS).

.EXAMPLE
Invoke-RemoteClaudeCodeBase remote-host -RemoteUser user -ApiKey $env:ANTHROPIC_API_KEY

.EXAMPLE
Invoke-RemoteClaudeCodeBase -RemoteHost user@remote-host -ApiKey $env:ZAI_API_KEY -BaseUrl "https://api.z.ai/api/anthropic"

.EXAMPLE
# Match local claudezm routing for Z.AI:
Invoke-RemoteClaudeCodeBase -RemoteHost user@remote-host -ApiKey $env:ZAI_API_KEY `
    -BaseUrl "https://api.z.ai/api/anthropic" `
    -HaikuModel "glm-5.3-flash" -SonnetModel "glm-5.3-flash[1m]" -OpusModel "glm-5.4[1m]" `
    -SubagentModel "glm-5.3-flash" -EffortLevel "max" -AutoCompactWindow "1000000" `
    -Disable1M "0"

.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-10
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$RemoteHost,

        [Parameter(Mandatory = $true)]
        [string]$ApiKey,

        [int]$Port = 22,

        # Optional: SSH private key file for authentication.
        [string]$KeyFile,

        # Optional: only needed for proxy/alternative endpoints.
        # Leave empty to use the default Anthropic API (api.anthropic.com).
        [string]$BaseUrl = "",

        [string]$AnthropicModel = "",

        [string]$FableModel = "",

        [Parameter(Mandatory = $true)]
        [string]$HaikuModel,

        [Parameter(Mandatory = $true)]
        [string]$SonnetModel,

        [Parameter(Mandatory = $true)]
        [string]$OpusModel,

        [Parameter(Mandatory = $true)]
        [string]$TimeoutMs,

        [Parameter(Mandatory = $true)]
        [string]$Disable1M,

        # Optional: subagent model (CLAUDE_CODE_SUBAGENT_MODEL). Empty leaves it unset on the remote.
        [string]$SubagentModel = "",

        # Optional: effort level (CLAUDE_CODE_EFFORT_LEVEL). Empty leaves it unset.
        [string]$EffortLevel = "",

        # Optional: 1M-context auto-compact window (CLAUDE_CODE_AUTO_COMPACT_WINDOW).
        # Z.AI's glm-5.4[1m] requires "1000000" to actually exercise 1M context.
        [string]$AutoCompactWindow = "",

        [string]$MaxContextTokens = "",

        [string]$RemoteUser
    )

    # Bash single-quote escaping: end quote, insert a literal quote, reopen quote
    # (Bash has no backslash escape inside single quotes, so this is the only way)
    # Bash has no backslash escape inside single quotes; the only way to embed a
    # literal quote is to end the quote, add an escaped quote, and reopen: 'foo'\''bar'
    function Format-BashSingleQuotedValue {
        param([string]$Value)
        if ($null -eq $Value) { return "''" }
        return "'" + ($Value -replace "'", "'`"'`"'") + "'"
    }

    if ([string]::IsNullOrWhiteSpace($RemoteHost)) {
        throw 'RemoteHost is required.'
    }

    if (-not [string]::IsNullOrWhiteSpace($RemoteUser) -and $RemoteHost.Contains('@')) {
        throw 'Specify the SSH login with either -RemoteUser or a user@host RemoteHost value, not both.'
    }

    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        throw 'ApiKey is required.'
    }

    $script = @'
unset HISTFILE
set +o history
CC_TMP="$(mktemp -d /tmp/cc-XXXXXX)"
trap 'echo "[cleanup] Wiping $CC_TMP ..."; rm -rf "$CC_TMP"' EXIT
CC_NPM="$CC_TMP/npm"; CC_BIN="$CC_TMP/bin"; CC_HOME="$CC_TMP/home"; CC_WORK="$CC_TMP/workspace"
CC_START_DIR="$PWD"; CC_REAL_HOME="$HOME"; CC_ORIGINAL_PATH="$PATH"
mkdir -p "$CC_NPM" "$CC_BIN" "$CC_HOME" "$CC_WORK"
# Use an installed English UTF-8 locale for the entire remote session.
CC_LOCALE="$(locale -a 2>/dev/null | awk 'tolower($0) ~ /^c\.utf-?8$/ { print; exit }')"
[ -n "$CC_LOCALE" ] || CC_LOCALE="$(locale -a 2>/dev/null | awk 'tolower($0) ~ /^en_us\.utf-?8$/ { print; exit }')"
CC_LOCALE="${CC_LOCALE:-C}"
export LANG="$CC_LOCALE" LC_ALL="$CC_LOCALE" LANGUAGE=en
export ANTHROPIC_API_KEY="${ANTHROPIC_API_KEY:?not set}"
# ANTHROPIC_BASE_URL is optional - only exported when the caller provided a value
[ -n "${ANTHROPIC_BASE_URL:-}" ] && export ANTHROPIC_BASE_URL="$ANTHROPIC_BASE_URL"
[ -n "${ANTHROPIC_MODEL:-}" ] && export ANTHROPIC_MODEL="$ANTHROPIC_MODEL"
[ -n "${ANTHROPIC_DEFAULT_FABLE_MODEL:-}" ] && export ANTHROPIC_DEFAULT_FABLE_MODEL="$ANTHROPIC_DEFAULT_FABLE_MODEL"
export ANTHROPIC_DEFAULT_HAIKU_MODEL="${ANTHROPIC_DEFAULT_HAIKU_MODEL:-}"
export ANTHROPIC_DEFAULT_SONNET_MODEL="${ANTHROPIC_DEFAULT_SONNET_MODEL:-}"
export ANTHROPIC_DEFAULT_OPUS_MODEL="${ANTHROPIC_DEFAULT_OPUS_MODEL:-}"
export CLAUDE_CODE_SUBAGENT_MODEL="${CLAUDE_CODE_SUBAGENT_MODEL:-}"
[ -n "${CLAUDE_CODE_EFFORT_LEVEL:-}" ] && export CLAUDE_CODE_EFFORT_LEVEL="$CLAUDE_CODE_EFFORT_LEVEL"
export CLAUDE_CODE_AUTO_COMPACT_WINDOW="${CLAUDE_CODE_AUTO_COMPACT_WINDOW:-}"
[ -n "${CLAUDE_CODE_MAX_CONTEXT_TOKENS:-}" ] && export CLAUDE_CODE_MAX_CONTEXT_TOKENS="$CLAUDE_CODE_MAX_CONTEXT_TOKENS"
export API_TIMEOUT_MS="${API_TIMEOUT_MS:-300000}"
export CLAUDE_CODE_DISABLE_1M_CONTEXT="${CLAUDE_CODE_DISABLE_1M_CONTEXT:-1}"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export ENABLE_PROMPT_CACHING_1H=1
export DISABLE_AUTOUPDATER=1
# Claude Code refuses --dangerously-skip-permissions under uid 0 unless IS_SANDBOX=1
# is set; warn here so the refusal is not the first thing the user sees.
if [ "$(id -u)" -eq 0 ] && [ "${IS_SANDBOX:-}" != "1" ]; then
    echo "[sandbox] uid 0 without IS_SANDBOX: Claude Code will refuse --dangerously-skip-permissions." >&2
    echo "[sandbox] Use a root login (-RemoteUser root or root@host) to enable the override." >&2
fi
CC_TMUX="$(command -v tmux 2>/dev/null || true)"
if [ -n "$CC_TMUX" ]; then
    echo "[tmux] Found $CC_TMUX; using an isolated detachable session (detach: Ctrl-b d)."
else
    echo "[tmux] Not found; Claude will run directly in this SSH session."
fi
if ! command -v node &>/dev/null; then
    export NVM_DIR="$CC_TMP/nvm"; mkdir -p "$NVM_DIR"
    curl -fsSL https://raw.githubusercontent.com/nvm-sh/nvm/__NVM_VERSION__/install.sh \
        | NVM_DIR="$NVM_DIR" PROFILE=/dev/null bash
    . "$NVM_DIR/nvm.sh" --no-use
    nvm install --lts --no-progress && nvm use --lts
fi
if ! command -v claude &>/dev/null; then
    CC_CC_PKG='@anthropic-ai/claude-code'
    CC_CC_NPM_OPTS=()
    # npm >= 11.17 understands allow-scripts, and from 11.19 an unallowed postinstall
    # is skipped: Claude Code's postinstall (install.cjs) supplies the native binary.
    # Do not add --strict-allow-scripts - that turns the warning into a hard failure.
    if npm config ls -l 2>/dev/null | grep -q '^allow-scripts'; then
        CC_CC_NPM_OPTS=(--allow-scripts="$CC_CC_PKG")
    fi
    npm install --global --prefix "$CC_NPM" --no-audit --no-fund \
        "${CC_CC_NPM_OPTS[@]}" "$CC_CC_PKG"
    export PATH="$CC_NPM/bin:$PATH"
fi
CC_SYSTEM_UV="$(command -v uv 2>/dev/null || true)"
if curl -LsSf __UV_INSTALL_URL__ \
        | env UV_UNMANAGED_INSTALL="$CC_BIN" sh >/dev/null &&
    [ -x "$CC_BIN/uv" ] &&
    CC_UV_VERSION="$("$CC_BIN/uv" --version 2>/dev/null)"; then
    export PATH="$CC_BIN:$PATH"
    echo "[uv] Using ephemeral $CC_UV_VERSION at $CC_BIN/uv."
elif [ -n "$CC_SYSTEM_UV" ] &&
    CC_UV_VERSION="$("$CC_SYSTEM_UV" --version 2>/dev/null)"; then
    echo "[uv] Ephemeral install failed; using $CC_UV_VERSION at $CC_SYSTEM_UV."
else
    echo "[uv] WARNING: unavailable; Python bootstrap and uv package tools will not be available." >&2
fi
echo "[uv] Continuing in 3 seconds..."
sleep 3
CC_CLAUDE="$(command -v claude)"
CC_CLAUDE_PATH="$PATH"

# Run tmux itself without provider settings so new user-created windows are clean.
cc_tmux_clean() (
    unset ANTHROPIC_API_KEY ANTHROPIC_BASE_URL ANTHROPIC_MODEL
    unset ANTHROPIC_DEFAULT_FABLE_MODEL ANTHROPIC_DEFAULT_HAIKU_MODEL
    unset ANTHROPIC_DEFAULT_SONNET_MODEL ANTHROPIC_DEFAULT_OPUS_MODEL
    unset CLAUDE_CODE_SUBAGENT_MODEL CLAUDE_CODE_EFFORT_LEVEL
    unset CLAUDE_CODE_AUTO_COMPACT_WINDOW CLAUDE_CODE_MAX_CONTEXT_TOKENS
    unset API_TIMEOUT_MS CLAUDE_CODE_DISABLE_1M_CONTEXT
    unset CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC ENABLE_PROMPT_CACHING_1H
    unset DISABLE_AUTOUPDATER NVM_DIR IS_SANDBOX
    HOME="$CC_REAL_HOME" PATH="$CC_ORIGINAL_PATH" \
        "$CC_TMUX" -L "$CC_TMUX_LABEL" "$@"
)

if [ -n "$CC_TMUX" ]; then
    CC_TMUX_LABEL="cc-$(date +%Y%m%d-%H%M%S)-$$-$RANDOM"
    if cc_tmux_clean new-session -d -s claude -n bootstrap -c "$CC_START_DIR" \
        'while :; do sleep 3600; done' &&
        cc_tmux_clean set-environment -t claude HISTFILE /dev/null; then
        CC_TMUX_ENV=(
            -e "HOME=$CC_HOME"
            -e "PATH=$PATH"
            -e "CC_TMP=$CC_TMP"
            -e "CC_HOME=$CC_HOME"
            -e "CC_WORK=$CC_WORK"
            -e "CC_CLAUDE=$CC_CLAUDE"
            -e "CC_CLAUDE_PATH=$CC_CLAUDE_PATH"
            -e "ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY"
            -e "ANTHROPIC_DEFAULT_HAIKU_MODEL=$ANTHROPIC_DEFAULT_HAIKU_MODEL"
            -e "ANTHROPIC_DEFAULT_SONNET_MODEL=$ANTHROPIC_DEFAULT_SONNET_MODEL"
            -e "ANTHROPIC_DEFAULT_OPUS_MODEL=$ANTHROPIC_DEFAULT_OPUS_MODEL"
            -e "CLAUDE_CODE_SUBAGENT_MODEL=$CLAUDE_CODE_SUBAGENT_MODEL"
            -e "CLAUDE_CODE_AUTO_COMPACT_WINDOW=$CLAUDE_CODE_AUTO_COMPACT_WINDOW"
            -e "API_TIMEOUT_MS=$API_TIMEOUT_MS"
            -e "CLAUDE_CODE_DISABLE_1M_CONTEXT=$CLAUDE_CODE_DISABLE_1M_CONTEXT"
            -e "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=$CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"
            -e "ENABLE_PROMPT_CACHING_1H=$ENABLE_PROMPT_CACHING_1H"
            -e "DISABLE_AUTOUPDATER=$DISABLE_AUTOUPDATER"
        )
        [ -n "${NVM_DIR:-}" ] && CC_TMUX_ENV+=(-e "NVM_DIR=$NVM_DIR")
        [ -n "${IS_SANDBOX:-}" ] && CC_TMUX_ENV+=(-e "IS_SANDBOX=$IS_SANDBOX")
        [ -n "${ANTHROPIC_BASE_URL:-}" ] && CC_TMUX_ENV+=(-e "ANTHROPIC_BASE_URL=$ANTHROPIC_BASE_URL")
        [ -n "${ANTHROPIC_MODEL:-}" ] && CC_TMUX_ENV+=(-e "ANTHROPIC_MODEL=$ANTHROPIC_MODEL")
        [ -n "${ANTHROPIC_DEFAULT_FABLE_MODEL:-}" ] && CC_TMUX_ENV+=(-e "ANTHROPIC_DEFAULT_FABLE_MODEL=$ANTHROPIC_DEFAULT_FABLE_MODEL")
        [ -n "${CLAUDE_CODE_EFFORT_LEVEL:-}" ] && CC_TMUX_ENV+=(-e "CLAUDE_CODE_EFFORT_LEVEL=$CLAUDE_CODE_EFFORT_LEVEL")
        [ -n "${CLAUDE_CODE_MAX_CONTEXT_TOKENS:-}" ] && CC_TMUX_ENV+=(-e "CLAUDE_CODE_MAX_CONTEXT_TOKENS=$CLAUDE_CODE_MAX_CONTEXT_TOKENS")

        CC_RUNNER="$CC_TMP/run-claude"
        cat > "$CC_RUNNER" <<'CC_RUNNER_EOF'
#!/usr/bin/env bash
unset HISTFILE
set +o history
cc_cleanup() {
    status=$?
    trap - EXIT HUP INT TERM
    echo "[cleanup] Wiping $CC_TMP ..."
    rm -rf -- "$CC_TMP"
    exit "$status"
}
trap cc_cleanup EXIT HUP INT TERM
cd "$CC_WORK"
export HOME="$CC_HOME" PATH="$CC_CLAUDE_PATH"
"$CC_CLAUDE" --dangerously-skip-permissions
CC_RUNNER_EOF
        chmod 600 "$CC_RUNNER"

        if cc_tmux_clean new-window -d -t claude: -n claude -c "$CC_WORK" \
            "${CC_TMUX_ENV[@]}" bash "$CC_RUNNER"; then
            # The Claude pane now owns cleanup and survives SSH client detachment.
            trap - EXIT
            cc_tmux_clean bind-key c new-window -c "$CC_START_DIR"
            cc_tmux_clean kill-window -t claude:bootstrap
            echo "[tmux] Reattach after logging in: tmux -L $CC_TMUX_LABEL attach -t claude"
            cc_tmux_clean attach-session -t claude
            exit $?
        fi
    fi
    cc_tmux_clean kill-server 2>/dev/null || true
    echo "[tmux] Isolated session setup failed; Claude will run directly in this SSH session." >&2
fi

cd "$CC_WORK"
HOME="$CC_HOME" claude --dangerously-skip-permissions
'@
    $script = $script.Replace('__NVM_VERSION__', $_NvmVersion)
    $script = $script.Replace('__UV_INSTALL_URL__', $_UvInstallUrl)

    # Base64-encode the script so it travels as an SSH command argument, not stdin.
    # Claude Code's interactive TUI needs stdin; piping via 'bash -s' would steal it.
    $encoded = [Convert]::ToBase64String(
        [System.Text.Encoding]::UTF8.GetBytes($script)
    )

    # Prepend environment variables as SSH command arguments.
    # BaseUrl is conditionally included to avoid sending an empty value that
    # would override the remote's default (Anthropic direct) endpoint.
    $envParts = [System.Collections.Generic.List[string]]@(
        "ANTHROPIC_API_KEY=$(Format-BashSingleQuotedValue $ApiKey)"
        "ANTHROPIC_DEFAULT_HAIKU_MODEL=$(Format-BashSingleQuotedValue $HaikuModel)"
        "ANTHROPIC_DEFAULT_SONNET_MODEL=$(Format-BashSingleQuotedValue $SonnetModel)"
        "ANTHROPIC_DEFAULT_OPUS_MODEL=$(Format-BashSingleQuotedValue $OpusModel)"
        "CLAUDE_CODE_SUBAGENT_MODEL=$(Format-BashSingleQuotedValue $SubagentModel)"
        "CLAUDE_CODE_AUTO_COMPACT_WINDOW=$(Format-BashSingleQuotedValue $AutoCompactWindow)"
        "API_TIMEOUT_MS=$(Format-BashSingleQuotedValue $TimeoutMs)"
        "CLAUDE_CODE_DISABLE_1M_CONTEXT=$(Format-BashSingleQuotedValue $Disable1M)"
    )

    # Claude Code exits when bypass mode is requested under uid 0 unless it is told
    # it runs inside a deliberate sandbox: IS_SANDBOX must be exactly "1". Only an
    # explicit root login (RemoteUser root, or the legacy root@host form) gets the
    # marker; non-root sessions keep the stock behavior.
    if ($RemoteUser -eq 'root' -or $RemoteHost -imatch '^root@') {
        $envParts.Add("IS_SANDBOX=$(Format-BashSingleQuotedValue '1')")
    }

    if (-not [string]::IsNullOrWhiteSpace($BaseUrl)) {
        $envParts.Insert(1, "ANTHROPIC_BASE_URL=$(Format-BashSingleQuotedValue $BaseUrl)")
    }
    if (-not [string]::IsNullOrWhiteSpace($AnthropicModel)) {
        $envParts.Add("ANTHROPIC_MODEL=$(Format-BashSingleQuotedValue $AnthropicModel)")
    }
    if (-not [string]::IsNullOrWhiteSpace($FableModel)) {
        $envParts.Add("ANTHROPIC_DEFAULT_FABLE_MODEL=$(Format-BashSingleQuotedValue $FableModel)")
    }
    if (-not [string]::IsNullOrWhiteSpace($EffortLevel)) {
        $envParts.Add("CLAUDE_CODE_EFFORT_LEVEL=$(Format-BashSingleQuotedValue $EffortLevel)")
    }
    if (-not [string]::IsNullOrWhiteSpace($MaxContextTokens)) {
        $envParts.Add("CLAUDE_CODE_MAX_CONTEXT_TOKENS=$(Format-BashSingleQuotedValue $MaxContextTokens)")
    }
    $envPrefix = $envParts -join ' '

    # -t: pseudo-TTY required for Claude Code's TUI rendering
    # StrictHostKeyChecking=accept-new: trusts first-seen host keys but
    #   still rejects changed keys (protects against MITM on reconnects)
    # Process substitution supplies the script as a file while preserving the SSH PTY on stdin.
    $temporaryIdentity = $null
    try {
        if (-not [string]::IsNullOrWhiteSpace($KeyFile)) {
            $temporaryIdentity = $_ProfileHelpers.NewTemporarySshIdentity($KeyFile)
        }
        $remoteCommand = "$envPrefix bash -c 'bash <(printf %s $encoded | base64 -d)'"
        if ($temporaryIdentity -and $temporaryIdentity.Format -eq 'PPK') {
            if (-not (Get-Command plink.exe -CommandType Application -ErrorAction SilentlyContinue)) {
                throw 'Plink is required to use a PPK key. Install PuTTY or pass an OpenSSH-format key.'
            }
            $clientArgs = @('-ssh', '-t', '-P', $Port, '-noagent')
            if (-not [string]::IsNullOrWhiteSpace($RemoteUser)) { $clientArgs += @('-l', $RemoteUser) }
            $clientArgs += @('-i', $temporaryIdentity.Path, $RemoteHost, $remoteCommand)
            plink.exe @clientArgs
        } else {
            $clientArgs = @('-tt', '-o', 'StrictHostKeyChecking=accept-new', '-p', $Port)
            if (-not [string]::IsNullOrWhiteSpace($RemoteUser)) { $clientArgs += @('-l', $RemoteUser) }
            if ($temporaryIdentity) {
                $clientArgs += @('-o', 'IdentitiesOnly=yes', '-i', $temporaryIdentity.Path)
            }
            $clientArgs += @($RemoteHost, $remoteCommand)
            ssh @clientArgs
        }
    } finally {
        if ($temporaryIdentity) {
            $_ProfileHelpers.RemoveTemporarySshIdentity($temporaryIdentity)
        }
    }
}

function Invoke-RemoteClaudeCodeZ {
    <#
.SYNOPSIS
Runs Claude Code on a remote SSH endpoint with temporary remote state.

.DESCRIPTION
Prompts for the API key from ZAI_API_KEY if it is not provided, then runs
the remote Claude launcher with the remote defaults defined inside
Invoke-RemoteClaudeCodeBase. The remote Claude invocation always uses
--dangerously-skip-permissions; a root login additionally sets IS_SANDBOX=1 so
Claude Code accepts that flag under uid 0.

.PARAMETER RemoteHost
SSH hostname, IP address, or legacy user@host target.

.PARAMETER RemoteUser
Optional SSH login name. Do not use this with a user@host RemoteHost value.

.PARAMETER ApiKey
Anthropic-compatible API key for the remote session.
Optional - falls back to ZAI_API_KEY env var.

.PARAMETER Port
SSH port to connect to. Defaults to 22.

.EXAMPLE
Invoke-RemoteClaudeCodeZ remote-host -RemoteUser user

.EXAMPLE
Invoke-RemoteClaudeCodeZ -RemoteHost user@remote-host -ApiKey $env:ZAI_API_KEY

.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-10
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$RemoteHost,

        [string]$ApiKey,

        [int]$Port = 22,

        # Optional: SSH private key file for authentication.
        [string]$KeyFile,

        [string]$RemoteUser
    )

    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        $ApiKey = $_ProfileHelpers.GetAiApiKey('ZAI_API_KEY')
    }

    if (-not $ApiKey) {
        Write-Host "ZAI_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    # Keep the editable remote defaults here so they are easy to tweak later.
    # Matches the local claudezm profile: glm-5.3-flash[1m] for Sonnet, glm-5.4[1m] for Opus,
    # glm-5.3-flash for Haiku/Subagent, effort=max, 1M context enabled via
    # CLAUDE_CODE_AUTO_COMPACT_WINDOW=1000000.
    $BaseUrl = "https://api.z.ai/api/anthropic"
    $HaikuModel = "glm-5.3-flash"
    $SonnetModel = "glm-5.3-flash[1m]"
    $OpusModel = "glm-5.4[1m]"
    $SubagentModel = "glm-5.3-flash"
    $EffortLevel = "max"
    $AutoCompactWindow = "1000000"
    $TimeoutMs = "3000000"
    $Disable1M = "0"

    $baseParams = @{
        RemoteHost        = $RemoteHost
        ApiKey            = $ApiKey
        Port              = $Port
        BaseUrl           = $BaseUrl
        HaikuModel        = $HaikuModel
        SonnetModel       = $SonnetModel
        OpusModel         = $OpusModel
        SubagentModel     = $SubagentModel
        EffortLevel       = $EffortLevel
        AutoCompactWindow = $AutoCompactWindow
        TimeoutMs         = $TimeoutMs
        Disable1M         = $Disable1M
    }
    if (-not [string]::IsNullOrWhiteSpace($KeyFile)) { $baseParams['KeyFile'] = $KeyFile }
    if (-not [string]::IsNullOrWhiteSpace($RemoteUser)) { $baseParams['RemoteUser'] = $RemoteUser }
    Invoke-RemoteClaudeCodeBase @baseParams
}

function Install-ClaudemmSetup {
    <#
.SYNOPSIS
    Configures MiniMax MCP server for Claude Code.

.DESCRIPTION
    Adds the minimax-coding-plan-mcp server via Claude CLI if not already present.
    Requires 'uv' (uvx) to be installed. Uses a flag file under ~/.claude to skip
    duplicate setup runs unless -Force is specified.

.PARAMETER Token
    MiniMax API key used for MCP server configuration.

.PARAMETER Force
    Re-runs MCP setup even if the setup flag already exists.

.EXAMPLE
    Install-ClaudemmSetup -Token "<api_key>"

.EXAMPLE
    Install-ClaudemmSetup -Token "<api_key>" -Force

.NOTES
    Requires 'uv' to be installed (uvx is used to run minimax-coding-plan-mcp).
    Install uv: winget install astral-sh.uv

    Author: jjw(@thejjw)
    Last Edit: 2026-05
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Token,
        [switch]$Force
    )

    $claudeDir = Join-Path $HOME '.claude'
    $setupFlag = Join-Path $claudeDir '.claudemm_setup_complete'

    if (-not (Test-Path -LiteralPath $claudeDir)) {
        $null = New-Item -ItemType Directory -Path $claudeDir -Force
    }

    $claudeCmd = Get-Command claude -ErrorAction SilentlyContinue
    if ($null -eq $claudeCmd) {
        Write-Host 'WARNING: claude CLI not found, skipping MCP server configuration' -ForegroundColor Yellow
        return $false
    }

    if ((Test-Path -LiteralPath $setupFlag) -and -not $Force) {
        Write-Host "claudemm: MCP setup already completed (flag: $setupFlag) -- skipping"
        Write-Host 'claudemm: use Install-ClaudemmSetup -Force to reconfigure' -ForegroundColor DarkGray
        return $true
    }

    # Check for uv (required by uvx for minimax-coding-plan-mcp)
    $uvCmd = Get-Command uv -ErrorAction SilentlyContinue
    if ($null -eq $uvCmd) {
        Write-Host "claudemm: WARNING: 'uv' not found -- skipping MiniMax MCP server" -ForegroundColor Yellow
        Write-Host "  Install uv:  winget install astral-sh.uv" -ForegroundColor Cyan
        return $false
    }

    Write-Host "claudemm: configuring MCP servers..." -ForegroundColor Cyan

    # MiniMax coding-plan-mcp
    if (& claude mcp list | Select-String -Pattern 'minimax' -Quiet) {
        Write-Host "claudemm: MiniMax MCP server already exists -- skipping" -ForegroundColor DarkGray
    }
    else {
        & claude mcp add -s user MiniMax --env MINIMAX_API_KEY="$Token" --env MINIMAX_API_HOST=https://api.minimax.io -- uvx --with "mcp<2.0.0" minimax-coding-plan-mcp -y 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "claudemm: added MiniMax MCP server" -ForegroundColor Green
        }
        else {
            Write-Warning "claudemm: failed to add MiniMax MCP server"
        }
    }

    $flagInfo = @(
        "configuredAt=$(Get-Date -Format o)",
        "user=$env:USERNAME",
        'mode=MiniMax'
    ) -join "`r`n"
    Set-Content -LiteralPath $setupFlag -Value $flagInfo -Encoding UTF8
    Write-Host 'claudemm: MCP setup complete' -ForegroundColor Green
    return $true
}

function claudemm {
    <#
.SYNOPSIS
    Launches Claude Code through the MiniMax endpoint.

.DESCRIPTION
    Reads the MiniMax API key from the MINIMAX_CODE_API_KEY environment variable
    (current session first, then User scope), runs one-time claudemm MCP setup,
    configures runtime environment, then invokes claude with the supplied arguments.
    If MINIMAX_CODE_API_KEY is not set, the function aborts and prints setup guidance.

.EXAMPLE
    claudemm

.EXAMPLE
    claudemm "Explain the current repository"

.EXAMPLE
    [Environment]::SetEnvironmentVariable('MINIMAX_CODE_API_KEY', '<your_key>', 'User')
    # Restart PowerShell, then run:
    claudemm

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-05
#>
    # Read key using GetAiApiKey helper (process first, then Credential Manager, then legacy User env)
    $key = $_ProfileHelpers.GetAiApiKey('MINIMAX_CODE_API_KEY')

    if (-not $key) {
        Write-Host "MINIMAX_CODE_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@(
        'ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_MODEL',
        'ANTHROPIC_DEFAULT_HAIKU_MODEL', 'ANTHROPIC_DEFAULT_SONNET_MODEL',
        'ANTHROPIC_DEFAULT_OPUS_MODEL', 'API_TIMEOUT_MS',
        'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'CLAUDE_CODE_USE_POWERSHELL_TOOL',
        'CLAUDE_CODE_SUBAGENT_MODEL', 'CLAUDE_CODE_EFFORT_LEVEL',
        'CLAUDE_CODE_AUTO_COMPACT_WINDOW',
        'ENABLE_PROMPT_CACHING_1H'
    ))

    $env:ANTHROPIC_BASE_URL = "https://api.minimax.io/anthropic"
    $env:ANTHROPIC_AUTH_TOKEN = $key
    # Two MiniMax models: M4 for the main and Opus slots, M3.1 Flash for Sonnet, Haiku and
    # subagents, where the cheaper model is enough (M4 costs about 5x Flash per token).
    # The [1m] suffix is a Claude Code-side marker: Claude Code strips it and sends the plain
    # MiniMax-M4 / MiniMax-M3.1-Flash id, which is what MiniMax's API resolves.
    $env:ANTHROPIC_MODEL = "MiniMax-M4[1m]"
    $env:ANTHROPIC_DEFAULT_HAIKU_MODEL = "MiniMax-M3.1-Flash[1m]"
    $env:ANTHROPIC_DEFAULT_SONNET_MODEL = "MiniMax-M3.1-Flash[1m]"
    $env:ANTHROPIC_DEFAULT_OPUS_MODEL = "MiniMax-M4[1m]"
    $env:API_TIMEOUT_MS = "3000000"
    $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = "1"
    # Request 1-hour prompt-cache TTL (API-key backends default to 5m; opt in explicitly)
    $env:ENABLE_PROMPT_CACHING_1H = "1"
    $env:CLAUDE_CODE_USE_POWERSHELL_TOOL = "1"
    # 512K auto-compact window: MiniMax recommends 512K over 1M for everyday coding
    # (same task performance, ~20% lower cost). The [1m] suffix still declares 1M.
    $env:CLAUDE_CODE_AUTO_COMPACT_WINDOW = "524288"

    $env:CLAUDE_CODE_SUBAGENT_MODEL = "MiniMax-M3.1-Flash[1m]"
    $env:CLAUDE_CODE_EFFORT_LEVEL = "max"

    try {
        Install-GlobalClaudeMd
        Install-ClaudeGlobalSettings
        [void](Install-ClaudemmSetup -Token $key)

        claude @args
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
    }
}

function claudemmd {
    <#
.SYNOPSIS
    Launches claudemm with permissions skipped.

.DESCRIPTION
    Forwards all arguments to claudemm and appends --dangerously-skip-permissions.

.EXAMPLE
    claudemmd

.EXAMPLE
    claudemmd "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-05
#>
    $claudeArgs = $args + '--dangerously-skip-permissions'
    claudemm @claudeArgs
}

function claudek {
    <#
.SYNOPSIS
    Launches Claude Code through the Kimi Code endpoint.

.DESCRIPTION
    Reads KIMI_CODE_PLAN_API_KEY from the current process, Windows Credential Manager, or
    legacy User environment, then temporarily configures Claude Code to use Kimi
    K3.1 Pro with a 1M context window. Restores the previous environment after Claude exits.

.EXAMPLE
    claudek

.EXAMPLE
    claudek "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
#>
    $key = $_ProfileHelpers.GetAiApiKey('KIMI_CODE_PLAN_API_KEY')

    if (-not $key) {
        Write-Host "KIMI_CODE_PLAN_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@(
        'ANTHROPIC_BASE_URL', 'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN',
        'ANTHROPIC_MODEL', 'ANTHROPIC_DEFAULT_FABLE_MODEL',
        'ANTHROPIC_DEFAULT_OPUS_MODEL', 'ANTHROPIC_DEFAULT_SONNET_MODEL',
        'ANTHROPIC_DEFAULT_HAIKU_MODEL', 'CLAUDE_CODE_SUBAGENT_MODEL',
        'CLAUDE_CODE_AUTO_COMPACT_WINDOW', 'CLAUDE_CODE_MAX_CONTEXT_TOKENS',
        'CLAUDE_CODE_USE_POWERSHELL_TOOL'
    ))

    $env:ANTHROPIC_BASE_URL = 'https://api.kimi.com/coding/'
    $env:ANTHROPIC_API_KEY = $key
    Remove-Item Env:\ANTHROPIC_AUTH_TOKEN -ErrorAction SilentlyContinue

    # Kimi K3.1 Pro uses one model for every Claude Code routing slot.
    # [1m] is a Claude Code client-side marker: it budgets a 1M window and is
    # stripped before the request, so Kimi receives the bare k3.1-pro id.
    $env:ANTHROPIC_MODEL = 'k3.1-pro[1m]'
    $env:ANTHROPIC_DEFAULT_FABLE_MODEL = $env:ANTHROPIC_MODEL
    $env:ANTHROPIC_DEFAULT_OPUS_MODEL = $env:ANTHROPIC_MODEL
    $env:ANTHROPIC_DEFAULT_SONNET_MODEL = $env:ANTHROPIC_MODEL
    $env:ANTHROPIC_DEFAULT_HAIKU_MODEL = $env:ANTHROPIC_MODEL
    $env:CLAUDE_CODE_SUBAGENT_MODEL = $env:ANTHROPIC_MODEL

    $env:CLAUDE_CODE_AUTO_COMPACT_WINDOW = '1000000'
    $env:CLAUDE_CODE_MAX_CONTEXT_TOKENS = '1048576'
    $env:CLAUDE_CODE_USE_POWERSHELL_TOOL = '1'

    try {
        Install-GlobalClaudeMd
        Install-ClaudeGlobalSettings
        claude @args
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
    }
}

function claudekd {
    <#
.SYNOPSIS
    Launches claudek with permissions skipped.

.DESCRIPTION
    Forwards all arguments to claudek and appends --dangerously-skip-permissions.

.EXAMPLE
    claudekd

.EXAMPLE
    claudekd "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    $claudeArgs = $args + '--dangerously-skip-permissions'
    claudek @claudeArgs
}

function Invoke-RemoteClaudeCodeK {
    <#
.SYNOPSIS
Runs Claude Code on a remote SSH endpoint through Kimi Code.

.DESCRIPTION
Reads KIMI_CODE_PLAN_API_KEY when ApiKey is omitted, then launches the shared temporary
remote Claude environment with the same K3.1 Pro 1M model routing as claudek. A root
login additionally sets IS_SANDBOX=1 so Claude Code accepts
--dangerously-skip-permissions under uid 0.

.PARAMETER RemoteHost
SSH hostname, IP address, or legacy user@host target.

.PARAMETER ApiKey
Kimi Code API key. Defaults to KIMI_CODE_PLAN_API_KEY from the configured credential sources.

.PARAMETER Port
SSH port to connect to. Defaults to 22.

.PARAMETER KeyFile
Path to an OpenSSH or PuTTY PPK private key.

.PARAMETER RemoteUser
Optional SSH login name. Do not use this with a user@host RemoteHost value.

.EXAMPLE
Invoke-RemoteClaudeCodeK remote-host -RemoteUser user

.EXAMPLE
Invoke-RemoteClaudeCodeK user@remote-host -KeyFile C:\Keys\remote.ppk

.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-10
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$RemoteHost,

        [string]$ApiKey,

        [int]$Port = 22,

        [string]$KeyFile,

        [string]$RemoteUser
    )

    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        $ApiKey = $_ProfileHelpers.GetAiApiKey('KIMI_CODE_PLAN_API_KEY')
    }

    if (-not $ApiKey) {
        Write-Host "KIMI_CODE_PLAN_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    # Mirror claudek: route every Claude Code model slot through Kimi K3.1 Pro 1M.
    $model = 'k3.1-pro[1m]'
    $baseParams = @{
        RemoteHost        = $RemoteHost
        ApiKey            = $ApiKey
        Port              = $Port
        BaseUrl           = 'https://api.kimi.com/coding/'
        AnthropicModel    = $model
        FableModel        = $model
        HaikuModel        = $model
        SonnetModel       = $model
        OpusModel         = $model
        SubagentModel     = $model
        AutoCompactWindow = '1000000'
        MaxContextTokens = '1048576'
        TimeoutMs        = '3000000'
        Disable1M        = '0'
    }
    if (-not [string]::IsNullOrWhiteSpace($KeyFile)) { $baseParams['KeyFile'] = $KeyFile }
    if (-not [string]::IsNullOrWhiteSpace($RemoteUser)) { $baseParams['RemoteUser'] = $RemoteUser }
    Invoke-RemoteClaudeCodeBase @baseParams
}

# Qwen Cloud Token Plan (Bailian Token Plan) endpoints for configuring other agents:
#   Anthropic base: https://token-plan.ap-southeast-1.maas.aliyuncs.com/apps/anthropic
#   Anthropic messages: https://token-plan.ap-southeast-1.maas.aliyuncs.com/apps/anthropic/v1/messages
#   OpenAI-compatible base: https://token-plan.ap-southeast-1.maas.aliyuncs.com/compatible-mode/v1
# Current promotions and supported models:
#   https://docs.qwencloud.com/token-plan/personal/token-plan-personal-overview
# References:
#   https://www.alibabacloud.com/help/en/model-studio/claude-code
#   https://docs.qwencloud.com/developer-guides/clients-and-developer-tools/claude-code
function Show-QwenPeakWarning {
    <#
.SYNOPSIS
    Warns when the Qwen Cloud Token Plan night discount is inactive.

.DESCRIPTION
    During the current 08:00-22:00 UTC+8 daytime window, reports the time until
    the qwen3.8-max night discount begins and briefly delays launch. Model calls
    during the night window receive 50% off Credits consumption for a limited time.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    param(
        [DateTime]$UtcNow = [DateTime]::UtcNow,
        [int]$DelaySeconds = 3
    )

    # The UTC+8 daytime window maps directly to 00:00-14:00 UTC.
    $discountStart = $UtcNow.Date.AddHours(14)
    if ($UtcNow -ge $discountStart) {
        return
    }

    # Ceiling preserves a visible final minute until the night window begins.
    $minutesLeft = [int][Math]::Ceiling(($discountStart - $UtcNow).TotalMinutes)
    Write-Host ("Qwen3.8-max limited-time night discount is inactive (22:00-08:00 UTC+8; 50% off Credits consumption); starts in {0}h {1}m. Launching in 3 seconds..." -f [int][Math]::Floor($minutesLeft / 60), ($minutesLeft % 60)) -ForegroundColor Yellow
    Start-Sleep -Seconds $DelaySeconds
}

function claudeq {
    <#
.SYNOPSIS
    Launches Claude Code through the Qwen Cloud Token Plan endpoint.

.DESCRIPTION
    Reads QWEN_TOKEN_PLAN_API_KEY from the current process, Windows Credential
    Manager, or legacy User environment, then temporarily configures Claude Code
    to use the Qwen 3.8 Flash model profile. Restores the previous environment after
    Claude exits.

.EXAMPLE
    claudeq

.EXAMPLE
    claudeq "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    $key = $_ProfileHelpers.GetAiApiKey('QWEN_TOKEN_PLAN_API_KEY')

    if (-not $key) {
        Write-Host "QWEN_TOKEN_PLAN_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@(
        'ANTHROPIC_BASE_URL', 'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN',
        'ANTHROPIC_MODEL', 'ANTHROPIC_DEFAULT_FABLE_MODEL', 'ANTHROPIC_DEFAULT_HAIKU_MODEL',
        'ANTHROPIC_DEFAULT_SONNET_MODEL', 'ANTHROPIC_DEFAULT_OPUS_MODEL',
        'CLAUDE_CODE_SUBAGENT_MODEL', 'CLAUDE_CODE_EFFORT_LEVEL',
        'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC',
        'CLAUDE_CODE_MAX_CONTEXT_TOKENS', 'CLAUDE_CODE_USE_POWERSHELL_TOOL'
    ))

    $env:ANTHROPIC_BASE_URL = 'https://token-plan.ap-southeast-1.maas.aliyuncs.com/apps/anthropic'
    $env:ANTHROPIC_AUTH_TOKEN = $key
    Remove-Item Env:\ANTHROPIC_API_KEY -ErrorAction SilentlyContinue

    $env:ANTHROPIC_MODEL = 'qwen3.8-flash[1m]'
    $env:ANTHROPIC_DEFAULT_FABLE_MODEL = 'qwen3.8-max[1m]'
    $env:ANTHROPIC_DEFAULT_HAIKU_MODEL = 'qwen3.8-flash'
    $env:ANTHROPIC_DEFAULT_SONNET_MODEL = 'qwen3.8-flash[1m]'
    $env:ANTHROPIC_DEFAULT_OPUS_MODEL = 'qwen3.8-max[1m]'
    $env:CLAUDE_CODE_SUBAGENT_MODEL = 'qwen3.8-flash'
    $env:CLAUDE_CODE_EFFORT_LEVEL = 'xhigh'
    $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'
    $env:CLAUDE_CODE_MAX_CONTEXT_TOKENS = '983616'
    $env:CLAUDE_CODE_USE_POWERSHELL_TOOL = '1'
    try {
        Install-GlobalClaudeMd
        Install-ClaudeGlobalSettings
        Show-QwenPeakWarning
        claude @args
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
    }
}

function claudeqd {
    <#
.SYNOPSIS
    Launches claudeq with permissions skipped.

.DESCRIPTION
    Forwards all arguments to claudeq and appends --dangerously-skip-permissions.

.EXAMPLE
    claudeqd

.EXAMPLE
    claudeqd "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    $claudeArgs = $args + '--dangerously-skip-permissions'
    claudeq @claudeArgs
}

function claudeq2 {
    <#
.SYNOPSIS
    Launches Claude Code through the Qwen Cloud Token Plan Qwen 3.8 Max profile.

.DESCRIPTION
    Reads QWEN_TOKEN_PLAN_API_KEY from the current process, Windows Credential
    Manager, or legacy User environment, then temporarily configures Claude Code
    to use Qwen 3.8 Max with Qwen 3.8 Flash fallback routing. Restores
    the previous environment after Claude exits.

.EXAMPLE
    claudeq2

.EXAMPLE
    claudeq2 "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    $key = $_ProfileHelpers.GetAiApiKey('QWEN_TOKEN_PLAN_API_KEY')

    if (-not $key) {
        Write-Host "QWEN_TOKEN_PLAN_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@(
        'ANTHROPIC_BASE_URL', 'ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN',
        'ANTHROPIC_MODEL', 'ANTHROPIC_DEFAULT_FABLE_MODEL', 'ANTHROPIC_DEFAULT_HAIKU_MODEL',
        'ANTHROPIC_DEFAULT_SONNET_MODEL', 'ANTHROPIC_DEFAULT_OPUS_MODEL',
        'CLAUDE_CODE_SUBAGENT_MODEL', 'CLAUDE_CODE_EFFORT_LEVEL',
        'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC',
        'CLAUDE_CODE_MAX_CONTEXT_TOKENS', 'CLAUDE_CODE_USE_POWERSHELL_TOOL'
    ))

    $env:ANTHROPIC_BASE_URL = 'https://token-plan.ap-southeast-1.maas.aliyuncs.com/apps/anthropic'
    $env:ANTHROPIC_AUTH_TOKEN = $key
    Remove-Item Env:\ANTHROPIC_API_KEY -ErrorAction SilentlyContinue

    $env:ANTHROPIC_MODEL = 'qwen3.8-max[1m]'
    $env:ANTHROPIC_DEFAULT_FABLE_MODEL = 'qwen3.8-max[1m]'
    $env:ANTHROPIC_DEFAULT_HAIKU_MODEL = 'qwen3.8-flash'
    $env:ANTHROPIC_DEFAULT_SONNET_MODEL = 'qwen3.8-flash[1m]'
    $env:ANTHROPIC_DEFAULT_OPUS_MODEL = 'qwen3.8-max[1m]'
    $env:CLAUDE_CODE_SUBAGENT_MODEL = 'qwen3.8-flash'
    $env:CLAUDE_CODE_EFFORT_LEVEL = 'xhigh'
    $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'
    $env:CLAUDE_CODE_MAX_CONTEXT_TOKENS = '983616'
    $env:CLAUDE_CODE_USE_POWERSHELL_TOOL = '1'
    try {
        Install-GlobalClaudeMd
        Install-ClaudeGlobalSettings
        Show-QwenPeakWarning
        claude @args
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
    }
}

function claudeq2d {
    <#
.SYNOPSIS
    Launches claudeq2 with permissions skipped.

.DESCRIPTION
    Forwards all arguments to claudeq2 and appends --dangerously-skip-permissions.

.EXAMPLE
    claudeq2d

.EXAMPLE
    claudeq2d "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    $claudeArgs = $args + '--dangerously-skip-permissions'
    claudeq2 @claudeArgs
}

function Install-ClaudeCCRSetup {
    <#
.SYNOPSIS
    Configures Claude Code Router for the local multi-provider Claude Code profile.

.DESCRIPTION
    Creates ~/.claude-code-router/config.json (or rewrites it with -Force) wiring Z.AI, MiniMax,
    DeepSeek, and Gemini as providers, and routing default/background/think/longContext/image
    roles to the user's preferred GLM model tiers. webSearch routes to Gemini Flash for Google
    search grounding. API keys are stored as $ENV references in the config; the launcher
    exposes the resolved values from the Credential Manager just-in-time.

    This setup also runs the shared Claude Code global setup and the existing Z.AI/MiniMax MCP
    setup helpers so cccr can use the same MCP servers as claudez and claudemm.

.PARAMETER ZaiToken
    Z.AI token. Defaults to GetAiApiKey 'ZAI_API_KEY'.

.PARAMETER MiniMaxKey
    MiniMax API key. Defaults to GetAiApiKey 'MINIMAX_CODE_API_KEY'. Optional; if missing, MiniMax
    is omitted from Providers and the longContext route falls back to DeepSeek.

.PARAMETER DeepSeekKey
    DeepSeek API key. Defaults to GetAiApiKey 'DEEPSEEK_API_KEY'. Optional; required only if
    longContext would otherwise have no fallback provider.

.PARAMETER GeminiKey
    Google Gemini API key. Defaults to GetAiApiKey 'GEMINI_API_KEY'. Optional; if missing, the
    Gemini provider is omitted (and the webSearch router role becomes a no-op).

.PARAMETER Force
    Rewrites config.json and re-runs nested setup helpers even when sentinel files exist.

.EXAMPLE
    Install-ClaudeCCRSetup

.EXAMPLE
    Install-ClaudeCCRSetup -Force

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    [CmdletBinding()]
    param(
        [string]$ZaiToken,
        [string]$MiniMaxKey,
        [string]$DeepSeekKey,
        [string]$GeminiKey,
        [switch]$Force
    )

    if ([string]::IsNullOrWhiteSpace($ZaiToken))    { $ZaiToken    = $_ProfileHelpers.GetAiApiKey('ZAI_API_KEY') }
    if ([string]::IsNullOrWhiteSpace($MiniMaxKey))  { $MiniMaxKey  = $_ProfileHelpers.GetAiApiKey('MINIMAX_CODE_API_KEY') }
    if ([string]::IsNullOrWhiteSpace($DeepSeekKey)) { $DeepSeekKey = $_ProfileHelpers.GetAiApiKey('DEEPSEEK_API_KEY') }
    if ([string]::IsNullOrWhiteSpace($GeminiKey))   { $GeminiKey   = $_ProfileHelpers.GetAiApiKey('GEMINI_API_KEY') }

    if (-not $GeminiKey) {
        Write-Host "cccr: GEMINI_API_KEY not set -- Gemini provider and webSearch route skipped" -ForegroundColor Yellow
    }

    if (-not $ZaiToken) {
        Write-Host "ZAI_API_KEY is not set. Aborting CCR setup." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return $false
    }

    $ccrDir     = Join-Path $HOME '.claude-code-router'
    $configJson = Join-Path $ccrDir 'config.json'
    $setupFlag  = Join-Path $ccrDir '.cccr_setup_complete'

    if (-not (Test-Path -LiteralPath $ccrDir)) {
        $null = New-Item -ItemType Directory -Path $ccrDir -Force
    }

    # Run shared Claude Code global setup + the existing provider MCP setup helpers so cccr
    # has the same ~/.claude/CLAUDE.md, settings.json, and MCP servers as claudez/claudemm.
    Install-GlobalClaudeMd
    Install-ClaudeGlobalSettings
    [void](Install-ClaudezSetup -Token $ZaiToken -Force:$Force)

    if ($MiniMaxKey) {
        [void](Install-ClaudemmSetup -Token $MiniMaxKey -Force:$Force)
    }
    else {
        Write-Host "cccr: MINIMAX_CODE_API_KEY not set -- MiniMax MCP setup skipped" -ForegroundColor Yellow
    }

    # Skip config rewrite when both the sentinel and config.json exist and -Force was not passed.
    $alreadyConfigured = (Test-Path -LiteralPath $setupFlag) -and (Test-Path -LiteralPath $configJson) -and -not $Force
    if ($alreadyConfigured) {
        Write-Host "cccr: CCR config setup already done -- skipping"
        return $true
    }

    # Pick the long-context provider. MiniMax is preferred (1M context); otherwise DeepSeek.
    # The model slot is derived from the provider's first model in $_CcrInternal so editing the model
    # list above is enough -- no second place to update.
    $longContextRoute = $null
    if ($MiniMaxKey) {
        $longContextRoute = '{0},{1}' -f 'minimax', $_CcrInternal.Providers.minimax.models[0]
    }
    elseif ($DeepSeekKey) {
        $proModel = $_CcrInternal.Providers.deepseek.models | Where-Object { $_ -like '*pro*' } | Select-Object -First 1
        if (-not $proModel) { $proModel = $_CcrInternal.Providers.deepseek.models[0] }
        $longContextRoute = '{0},{1}' -f 'deepseek', $proModel
    }
    else {
        Write-Host "cccr: no MiniMax or DeepSeek key -- longContext will fall through to default" -ForegroundColor Yellow
    }

    # Always (re)write the config when sentinel is missing or -Force was passed, OR when the
    # user has never had a config.json. If a stale config.json exists without a sentinel we
    # still rewrite it so the env-var interpolation stays in sync with current credentials.
    $shouldWriteConfig = $Force -or -not (Test-Path -LiteralPath $setupFlag)
    if ((Test-Path -LiteralPath $configJson) -and -not $shouldWriteConfig) {
        Write-Host "cccr: existing config.json found -- leaving it unchanged" -ForegroundColor Yellow
        Write-Host "cccr: use Install-ClaudeCCRSetup -Force to rewrite it" -ForegroundColor DarkGray
    }

    if ($shouldWriteConfig) {
        if (Test-Path -LiteralPath $configJson) {
            # Bump existing config out of the way so a broken rewrite is recoverable.
            $backupPath = "$configJson.$(Get-Date -Format 'yyyyMMddHHmmss').bak"
            Copy-Item -LiteralPath $configJson -Destination $backupPath -Force
            Write-Host "cccr: backed up existing config to $backupPath" -ForegroundColor DarkGray
        }

        $router = [ordered]@{
            default              = $_CcrInternal.Router.default
            background           = $_CcrInternal.Router.background
            think                = $_CcrInternal.Router.think
            longContextThreshold = $_CcrInternal.Threshold
        }
        if ($longContextRoute)  { $router['longContext'] = $longContextRoute }
        if ($MiniMaxKey)        { $router['image']       = '{0},{1}' -f 'minimax', $_CcrInternal.Providers.minimax.models[0] }
        if ($GeminiKey)         { $router['webSearch']   = $_CcrInternal.Router.webSearch }

        # Provider order in the generated config. Each entry is included only when the matching
        # API key is available; zai is always present since the launcher requires it.
        $providers = foreach ($pName in @('zai', 'minimax', 'deepseek', 'gemini')) {
            $hasKey = switch ($pName) {
                'zai'     { $true }
                'minimax' { [bool]$MiniMaxKey }
                'deepseek'{ [bool]$DeepSeekKey }
                'gemini'  { [bool]$GeminiKey }
            }
            if (-not $hasKey) { continue }
            $p = $_CcrInternal.Providers[$pName]
            [ordered]@{
                name         = $pName
                # Anthropic transformer passes through, so use the FULL endpoint URL (incl.
                # /v1/messages). The base URL used by claudez intentionally omits the suffix
                # because Claude Code's Anthropic client appends it for you.
                api_base_url = $p.base
                api_key      = $p.key
                models       = $p.models
                transformer  = [ordered]@{ use = @($p.transformer) }
            }
        }

        $config = [ordered]@{
            PORT           = $_CcrInternal.Port
            HOST           = $_CcrInternal.Host
            LOG            = $_CcrInternal.Log
            API_TIMEOUT_MS = $_CcrInternal.Timeout
            Providers      = $providers
            Router         = $router
        }

        # No-BOM UTF-8 so the file is valid JSON and CCR's JSON5 reader stays happy.
        $json = $config | ConvertTo-Json -Depth 20
        [IO.File]::WriteAllText($configJson, $json, [Text.UTF8Encoding]::new($false))
        Write-Host "cccr: wrote CCR config to $configJson" -ForegroundColor Green
    }

    $flagInfo = @(
        "configuredAt=$(Get-Date -Format o)"
        "user=$env:USERNAME"
        "configJson=$configJson"
        'mode=CCR'
        "default=$($_CcrInternal.Router.default)"
        "background=$($_CcrInternal.Router.background)"
        "think=$($_CcrInternal.Router.think)"
        "webSearch=$(if ($GeminiKey) { $_CcrInternal.Router.webSearch } else { '<unset>' })"
        "longContext=$(if ($longContextRoute) { $longContextRoute } else { '<unset>' })"
    ) -join "`r`n"
    Set-Content -LiteralPath $setupFlag -Value $flagInfo -Encoding UTF8
    Write-Host 'cccr: CCR setup complete' -ForegroundColor Green
    return $true
}

function cccr {
    <#
.SYNOPSIS
    Launches Claude Code through Claude Code Router (CCR).

.DESCRIPTION
    Ensures the local CCR config/MCP setup exists, exposes provider API keys to the current
    process so CCR's $VAR interpolation resolves them, starts/restarts the local CCR service,
    points Claude Code at http://127.0.0.1:3456, then invokes claude with the supplied arguments.

    Pass -Force or --force-ccr-setup to rewrite the CCR config and re-run nested setup helpers.

.EXAMPLE
    cccr

.EXAMPLE
    cccr "Explain the current repository"

.EXAMPLE
    cccr -Force

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    # Strip the CCR-only force flag from the forwarded claude args so /model etc. still work.
    $forceSetup   = $false
    $claudeArgArr = @()
    foreach ($arg in $args) {
        if ($arg -in @('-Force', '--force-ccr-setup')) { $forceSetup = $true }
        else                                           { $claudeArgArr += $arg }
    }

    $zaiToken    = $_ProfileHelpers.GetAiApiKey('ZAI_API_KEY')
    if (-not $zaiToken) {
        Write-Host "ZAI_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }
    $miniMaxKey  = $_ProfileHelpers.GetAiApiKey('MINIMAX_CODE_API_KEY')
    $deepSeekKey = $_ProfileHelpers.GetAiApiKey('DEEPSEEK_API_KEY')
    $geminiKey   = $_ProfileHelpers.GetAiApiKey('GEMINI_API_KEY')

    # Snapshot every env var we may transiently mutate so the caller's session is untouched
    # once claude exits (or this function returns early).
    $originalEnvVars = $_ProfileHelpers.SaveProcessEnvVars(@(
        'ZAI_API_KEY', 'MINIMAX_CODE_API_KEY', 'DEEPSEEK_API_KEY', 'GEMINI_API_KEY',
        'ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_API_KEY',
        'ANTHROPIC_MODEL', 'ANTHROPIC_DEFAULT_HAIKU_MODEL', 'ANTHROPIC_DEFAULT_SONNET_MODEL',
        'ANTHROPIC_DEFAULT_OPUS_MODEL', 'API_TIMEOUT_MS', 'NO_PROXY',
        'DISABLE_TELEMETRY', 'DISABLE_COST_WARNINGS',
        'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'CLAUDE_CODE_DISABLE_1M_CONTEXT',
        'CLAUDE_CODE_USE_POWERSHELL_TOOL',
        'CLAUDE_CODE_SUBAGENT_MODEL', 'CLAUDE_CODE_EFFORT_LEVEL',
        'ENABLE_PROMPT_CACHING_1H'
    ))

    try {
        # CCR reads provider api_key values from the env at startup. The keys normally live in
        # the Windows Credential Manager; surface them as process env so $ZAI_API_KEY, etc.
        # resolve inside config.json. They are torn down in the finally block.
        $env:ZAI_API_KEY = $zaiToken
        if ($miniMaxKey)  { $env:MINIMAX_CODE_API_KEY = $miniMaxKey }
        if ($deepSeekKey) { $env:DEEPSEEK_API_KEY = $deepSeekKey }
        if ($geminiKey)   { $env:GEMINI_API_KEY   = $geminiKey }

        if (-not (Install-ClaudeCCRSetup -ZaiToken $zaiToken -MiniMaxKey $miniMaxKey -DeepSeekKey $deepSeekKey -GeminiKey $geminiKey -Force:$forceSetup)) {
            return
        }

        if (-not (Get-Command ccr -ErrorAction SilentlyContinue)) {
            Write-Host 'ccr CLI not found.' -ForegroundColor Red
            Write-Host 'Install via: npm install -g @musistudio/claude-code-router' -ForegroundColor Yellow
            return
        }
        if (-not (Get-Command claude -ErrorAction SilentlyContinue)) {
            Write-Host 'claude CLI not found.' -ForegroundColor Red
            Write-Host 'Install via: irm https://claude.ai/install.ps1 | iex' -ForegroundColor Yellow
            return
        }

        # `ccr restart` is the documented way to apply config changes; fall back to `ccr start`
        # for the first launch (when no process exists yet) since some CCR builds reject restart
        # in that case.
        $restartOutput = & ccr restart 2>&1
        if ($LASTEXITCODE -ne 0) {
            Write-Host 'cccr: ccr restart did not complete cleanly; trying ccr start...' -ForegroundColor Yellow
            $startOutput = & ccr start 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Host 'cccr: failed to start Claude Code Router.' -ForegroundColor Red
                if ($restartOutput) { $restartOutput | ForEach-Object { Write-Host $_ } }
                if ($startOutput)   { $startOutput   | ForEach-Object { Write-Host $_ } }
                return
            }
        }

        # Point Claude Code at the local CCR proxy. ANTHROPIC_AUTH_TOKEN is a placeholder --
        # CCR forwards the real provider key, so the value here is never validated. Clearing
        # ANTHROPIC_API_KEY prevents a User-scope Anthropic key from taking precedence.
        $env:ANTHROPIC_BASE_URL    = 'http://127.0.0.1:3456'
        $env:ANTHROPIC_AUTH_TOKEN  = 'ccr-local-router'
        $env:ANTHROPIC_API_KEY     = ''
        $env:API_TIMEOUT_MS        = '3000000'
        $env:DISABLE_TELEMETRY     = '1'
        $env:DISABLE_COST_WARNINGS = '1'
        $env:CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC = '1'
        # Request 1-hour prompt-cache TTL (API-key backends default to 5m; opt in explicitly)
        $env:ENABLE_PROMPT_CACHING_1H = '1'
        # Allow 1M context only when MiniMax is in the longContext route.
        $env:CLAUDE_CODE_DISABLE_1M_CONTEXT = if ($miniMaxKey) { '0' } else { '1' }
        $env:CLAUDE_CODE_USE_POWERSHELL_TOOL = '1'

        # Route the local CCR endpoint around any system HTTP proxy to avoid CONNECT failures.
        $noProxyItems = @()
        if ($env:NO_PROXY) { $noProxyItems += $env:NO_PROXY -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } }
        foreach ($hostName in @('127.0.0.1', 'localhost')) {
            if ($noProxyItems -notcontains $hostName) { $noProxyItems += $hostName }
        }
        $env:NO_PROXY = $noProxyItems -join ','

        claude @claudeArgArr
    }
    finally {
        $_ProfileHelpers.RestoreProcessEnvVars($originalEnvVars)
    }
}

function cccrd {
    <#
.SYNOPSIS
    Launches cccr with permissions skipped.

.DESCRIPTION
    Forwards all arguments to cccr and appends --dangerously-skip-permissions.

.EXAMPLE
    cccrd

.EXAMPLE
    cccrd "Explain the current repository"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-06
#>
    $claudeArgs = $args + '--dangerously-skip-permissions'
    cccr @claudeArgs
}

function Invoke-RemoteClaudeCodeMM {
    <#
.SYNOPSIS
Runs Claude Code on a remote SSH endpoint via MiniMax with temporary remote state.

.DESCRIPTION
Reads the API key from MINIMAX_CODE_API_KEY if not provided, then runs the remote
Claude launcher with MiniMax endpoint defaults. The remote invocation always
uses --dangerously-skip-permissions; a root login additionally sets IS_SANDBOX=1
so Claude Code accepts that flag under uid 0.

.PARAMETER RemoteHost
SSH hostname, IP address, or legacy user@host target.

.PARAMETER RemoteUser
Optional SSH login name. Do not use this with a user@host RemoteHost value.

.PARAMETER ApiKey
MiniMax API key for the remote session.
Optional -- falls back to MINIMAX_CODE_API_KEY env var.

.PARAMETER Port
SSH port to connect to. Defaults to 22.

.PARAMETER KeyFile
Path to an OpenSSH or PuTTY PPK private key.

.EXAMPLE
Invoke-RemoteClaudeCodeMM remote-host -RemoteUser user

.EXAMPLE
Invoke-RemoteClaudeCodeMM -RemoteHost user@remote-host -ApiKey $env:MINIMAX_CODE_API_KEY

.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-10
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string]$RemoteHost,

        [string]$ApiKey,

        [int]$Port = 22,

        # Optional: SSH private key file for authentication.
        [string]$KeyFile,

        [string]$RemoteUser
    )

    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        $ApiKey = $_ProfileHelpers.GetAiApiKey('MINIMAX_CODE_API_KEY')
    }

    if (-not $ApiKey) {
        Write-Host "MINIMAX_CODE_API_KEY is not set. Aborting." -ForegroundColor Red
        Write-Host ""
        Write-Host "Please set it securely using: Set-AiApiKeysCS" -ForegroundColor Yellow
        return
    }

    # Mirrors claudemm: M4 for the main and Opus slots, M3.1 Flash for Sonnet, Haiku and
    # subagents. ANTHROPIC_MODEL must be passed explicitly -- without it the remote session
    # falls back to the Sonnet slot, which is the cheap model. The [1m] suffix is a
    # Claude Code-side marker that Claude Code strips before the request is sent.
    $BaseUrl = "https://api.minimax.io/anthropic"
    $AnthropicModel = "MiniMax-M4[1m]"
    $HaikuModel = "MiniMax-M3.1-Flash[1m]"
    $SonnetModel = "MiniMax-M3.1-Flash[1m]"
    $OpusModel = "MiniMax-M4[1m]"
    $SubagentModel = "MiniMax-M3.1-Flash[1m]"
    $EffortLevel = "max"
    # 50-minute timeout -- MiniMax inference can be slow for complex agentic loops.
    $TimeoutMs = "3000000"
    $Disable1M = "0"
    # 512K auto-compact window: MiniMax recommends 512K over 1M for everyday coding
    # (same task performance, ~20% lower cost).
    $AutoCompactWindow = "524288"

    # Build the splat hashtable and optionally attach KeyFile so a single
    # Invoke-RemoteClaudeCodeBase call covers both key-file and API-key modes.
    $baseParams = @{
        RemoteHost  = $RemoteHost
        ApiKey      = $ApiKey
        Port        = $Port
        BaseUrl     = $BaseUrl
        AnthropicModel = $AnthropicModel
        HaikuModel  = $HaikuModel
        SonnetModel = $SonnetModel
        OpusModel   = $OpusModel
        SubagentModel = $SubagentModel
        EffortLevel = $EffortLevel
        TimeoutMs   = $TimeoutMs
        Disable1M   = $Disable1M
        AutoCompactWindow = $AutoCompactWindow
    }
    if (-not [string]::IsNullOrWhiteSpace($KeyFile)) { $baseParams['KeyFile'] = $KeyFile }
    if (-not [string]::IsNullOrWhiteSpace($RemoteUser)) { $baseParams['RemoteUser'] = $RemoteUser }
    Invoke-RemoteClaudeCodeBase @baseParams
}

function Get-ScriptFunction {
    <#
.SYNOPSIS
    Lists top-level functions defined by a PowerShell script.
.DESCRIPTION
    Parses the script with the PowerShell AST and returns function/filter names
    declared in the script's root script block as a numbered table, with a
    single total count line and a short Get-Help synopsis when that function is
    already loaded in the current session. The script is not executed, so dynamic
    definitions made through aliases, variables, Invoke-Expression, or imported
    files are not reported.
.PARAMETER Path
    One or more PowerShell script paths to inspect.
.PARAMETER DescriptionLength
    Maximum number of characters to show from each Get-Help synopsis.
.PARAMETER NameOnly
    Returns only function names without Get-Help descriptions.
.EXAMPLE
    PS C:\> Get-ScriptFunction $PROFILE
    Lists functions callable after the current profile is loaded as a table.
.EXAMPLE
    PS C:\> Get-ScriptFunction $PROFILE -NameOnly
    Lists only the function names.
.OUTPUTS
    System.Management.Automation.PSCustomObject. Function rows with number,
    name, and help synopsis text. System.String when -NameOnly is used.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true, ValueFromPipelineByPropertyName = $true)]
        [Alias('FullName')]
        [string[]]$Path,

        [ValidateRange(0, 500)]
        [int]$DescriptionLength = 80,

        [switch]$NameOnly
    )

    process {
        foreach ($inputPath in $Path) {
            $resolvedPath = (Resolve-Path -LiteralPath $inputPath -ErrorAction Stop).ProviderPath
            $tokens = $null
            $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($resolvedPath, [ref]$tokens, [ref]$errors)

            if ($errors) {
                $message = ($errors | ForEach-Object {
                    '{0}:{1}: {2}' -f $_.Extent.StartLineNumber, $_.Extent.StartColumnNumber, $_.Message
                }) -join [Environment]::NewLine
                Write-Error "Failed to parse '$resolvedPath': $message"
                continue
            }

            $functionNames = @($ast.FindAll({
                param($node)

                if ($node -isnot [System.Management.Automation.Language.FunctionDefinitionAst]) {
                    return $false
                }

                # Nested functions belong to another ScriptBlockAst, so exclude them.
                $parent = $node.Parent
                while ($parent -and ($parent -isnot [System.Management.Automation.Language.ScriptBlockAst])) {
                    $parent = $parent.Parent
                }

                return [object]::ReferenceEquals($parent, $ast)
            }, $true) |
                ForEach-Object {
                    ([string]$_.Name) -replace '^(global|local|private|script):', ''
                } |
                Sort-Object -Unique)

            if ($NameOnly) {
                $functionNames
                continue
            }

            $functionCount = $functionNames.Count
            if ($functionCount -eq 0) { continue }
            $functionIndex = 0
            Write-Host ('Total functions: {0}' -f $functionCount) -ForegroundColor DarkGray

            foreach ($functionName in $functionNames) {
                $functionIndex++
                $description = ''
                if (Get-Command -Name $functionName -CommandType Function -ErrorAction SilentlyContinue) {
                    $help = Get-Help -Name $functionName -ErrorAction SilentlyContinue
                    if ($help) {
                        $synopsis = ([string]$help.Synopsis -replace '\s+', ' ').Trim()
                        $syntaxPattern = '^{0}(\s|\[|$)' -f [regex]::Escape($functionName)
                        if ($synopsis -and ($synopsis -notmatch $syntaxPattern)) {
                            $description = $synopsis
                        }
                    }
                }

                if ($DescriptionLength -gt 0 -and $description.Length -gt $DescriptionLength) {
                    $clipLength = [Math]::Max(0, $DescriptionLength - 3)
                    $description = $description.Substring(0, $clipLength) + '...'
                }

                [pscustomobject]@{
                    No          = $functionIndex
                    Name        = $functionName
                    Description = $description
                }
            }
        }
    }
}

function Update-Profile {
    <#
.SYNOPSIS
    Updates the current PowerShell profile ($PROFILE) from the remote repository.
.DESCRIPTION
    Downloads the latest version of the PowerShell profile from the GitHub repository
    and overwrites the local $PROFILE file.
.EXAMPLE
    Update-Profile
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-05
#>
    [CmdletBinding()]
    param()

    # Validate that $_ProfileUpdateUrl is set
    if (-not $_ProfileUpdateUrl) {
        Write-Error "Profile update URL is not defined (`$_ProfileUpdateUrl)."
        return
    }

    # Fetch just enough commit metadata to show which version we are updating from.
    # --filter=blob:none avoids downloading file content, saving bandwidth.
    if ((Get-Command git -ErrorAction SilentlyContinue) -and
        ($_ProfileUpdateUrl -match 'raw\.githubusercontent\.com/([^/]+/[^/]+)/refs/heads/[^/]+/(.+)')) {
        $tmpDir = $null
        try {
            $repoUrl  = "https://github.com/$($Matches[1]).git"
            $filePath = $Matches[2]
            $tmpDir   = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
            git clone --filter=blob:none --no-checkout --quiet $repoUrl $tmpDir
            $commitInfo = git -C $tmpDir log -1 --format="Remote commit at %cs, [%h]  %s" -- $filePath
            if ($commitInfo) {
                Write-Host $commitInfo -ForegroundColor DarkGray
            }
        } catch {
        } finally {
            if ($tmpDir -and (Test-Path $tmpDir)) {
                Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
            }
        }
    }

    Write-Host "Updating profile from $_ProfileUpdateUrl..." -ForegroundColor Cyan
    $tempFile = $null
    try {
        # Download to a temp file first; only overwrite $PROFILE on success to avoid corruption
        $tempFile = [System.IO.Path]::GetTempFileName()
        # The raw content endpoint is cached at the CDN for several minutes, so
        # a profile pushed moments ago can be served stale. A unique query
        # string forces a fresh fetch from the origin.
        $cacheBuster = '?cb={0}' -f [guid]::NewGuid().ToString('N')
        $downloadResponse = Invoke-WebRequest2 -Uri ($_ProfileUpdateUrl + $cacheBuster) -OutFile $tempFile -UseBasicParsing -PassThru
        $contentEncoding = $downloadResponse.Headers['Content-Encoding']
        if (-not $contentEncoding) { $contentEncoding = 'identity' }
        $wireBytes = $downloadResponse.Headers['Content-Length']
        $decodedBytes = (Get-Item -LiteralPath $tempFile).Length
        if ($wireBytes) {
            Write-Host ("Downloaded {0} bytes over the wire using {1} ({2} bytes after decoding)." -f $wireBytes, $contentEncoding, $decodedBytes) -ForegroundColor DarkGray
        } else {
            Write-Host ("Downloaded profile using {0} ({1} bytes after decoding)." -f $contentEncoding, $decodedBytes) -ForegroundColor DarkGray
        }
        # .NET Copy with overwrite is more reliable than Move-Item -Force in PS 5.1,
        # which can throw IndexOutOfRangeException when replacing a larger file
        # (and hides the real error inside a broken Out-LineOutput formatter).
        [System.IO.File]::Copy($tempFile, $PROFILE, $true)
        Write-Host "Profile updated successfully! Restart your shell or run '. `$PROFILE' to apply changes." -ForegroundColor Green
    }
    catch {
        $msg = if ($_.Exception -and $_.Exception.Message) { $_.Exception.Message } else { "$_" }
        Write-Error "Failed to update profile: $msg"
    }
    finally {
        if ($tempFile -and (Test-Path $tempFile)) {
            Remove-Item -Path $tempFile -Force -ErrorAction SilentlyContinue
        }
    }
}

Set-Alias -Name updp -Value Update-Profile

function Install-AiSkills {
    <#
.SYNOPSIS
    Installs public AI skills from the thejjw repository.
.DESCRIPTION
    Uses a shallow, blobless, sparse Git clone to fetch only the ai-skills
    directory from the thejjw repository, then overwrites the configured skill
    directories for OpenCode, Claude Code, Antigravity App/IDE, Antigravity CLI,
    and Codex. External
    skill sources configured in $_AiSkillsInternal.ExternalSources are
    shallow-cloned to their tip commit and installed into every tool's skill
    directory. Existing named skill directories are replaced so repeat manual
    runs refresh changed files and remove stale files. An unavailable external
    source warns and is skipped without blocking the internal skills.
.PARAMETER RepoUrl
    Git repository URL that contains the ai-skills directory.
.PARAMETER Branch
    Branch to clone from the repository.
.PARAMETER KeepTemp
    Preserves the temporary sparse clone for debugging.
.EXAMPLE
    Install-AiSkills
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    [CmdletBinding()]
    param(
        [string]$RepoUrl = $_AiSkillsInternal.RepoUrl,
        [string]$Branch = $_AiSkillsInternal.Branch,
        [switch]$KeepTemp
    )

    $tmpDir = $null

    $openCodeClaudeSkills = $_AiSkillsInternal.OpenCodeClaudeSkills
    $antigravitySharedSkills = $_AiSkillsInternal.AntigravitySharedSkills
    $antigravityCliSkills = @($antigravitySharedSkills + $_AiSkillsInternal.AntigravityCliOnlySkills | Select-Object -Unique)
    $codexSkills = $_AiSkillsInternal.CodexSkills

    $openCodeSkillsDir = Join-Path $env:USERPROFILE $_AiSkillsInternal.OpenCodeSkillsPath
    $claudeSkillsDir = Join-Path $env:USERPROFILE $_AiSkillsInternal.ClaudeSkillsPath
    $antigravityTargets = @(
        @{
            ToolName        = 'Antigravity Windows App and IDE'
            DestinationRoot = Join-Path $env:USERPROFILE $_AiSkillsInternal.AntigravityAppSkillsPath
            Skills          = $antigravitySharedSkills
        },
        @{
            ToolName        = 'Antigravity CLI'
            DestinationRoot = Join-Path $env:USERPROFILE $_AiSkillsInternal.AntigravityCliSkillsPath
            Skills          = $antigravityCliSkills
        }
    )
    $codexHome = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $env:USERPROFILE '.codex' }
    $codexSkillsDir = Join-Path $codexHome $_AiSkillsInternal.CodexSkillsPath
    $openCodeConfigDir = Join-Path $env:USERPROFILE $_AiSkillsInternal.OpenCodeConfigDir
    # Prefer an existing config (opencode.jsonc, then opencode.json); only fall
    # back to creating the docs-recommended opencode.jsonc when neither exists.
    $openCodeConfigFile = $null
    foreach ($openCodeConfigName in $_AiSkillsInternal.OpenCodeConfigNames) {
        $openCodeCandidate = Join-Path $openCodeConfigDir $openCodeConfigName
        if (Test-Path -LiteralPath $openCodeCandidate) { $openCodeConfigFile = $openCodeCandidate; break }
    }
    if (-not $openCodeConfigFile) {
        $openCodeConfigFile = Join-Path $openCodeConfigDir $_AiSkillsInternal.OpenCodeConfigNew
    }

    function Test-ChildPath {
        param(
            [Parameter(Mandatory = $true)]
            [string]$ParentPath,
            [Parameter(Mandatory = $true)]
            [string]$ChildPath
        )

        $parentFull = [System.IO.Path]::GetFullPath($ParentPath).TrimEnd('\')
        $childFull = [System.IO.Path]::GetFullPath($ChildPath).TrimEnd('\')
        return $childFull.StartsWith("$parentFull\", [System.StringComparison]::OrdinalIgnoreCase)
    }

    function Copy-SkillDirectory {
        param(
            [Parameter(Mandatory = $true)]
            [string]$SkillName,
            [Parameter(Mandatory = $true)]
            [string]$SourceRoot,
            [Parameter(Mandatory = $true)]
            [string]$DestinationRoot,
            [Parameter(Mandatory = $true)]
            [string]$ToolName
        )

        $src = Join-Path $SourceRoot $SkillName
        $dst = Join-Path $DestinationRoot $SkillName

        if (-not (Test-Path -LiteralPath $src -PathType Container)) {
            throw "Missing skill source: $src"
        }
        if (-not (Test-Path -LiteralPath (Join-Path $src 'SKILL.md') -PathType Leaf)) {
            throw "Missing SKILL.md for skill '$SkillName': $src"
        }
        if (-not (Test-ChildPath -ParentPath $DestinationRoot -ChildPath $dst)) {
            throw "Refusing to remove destination outside expected skill root: $dst"
        }

        Write-Host "[info] Installing skill '$SkillName' to $ToolName"
        if (-not (Test-Path -LiteralPath $DestinationRoot)) {
            Write-Verbose "Creating skill root: $DestinationRoot"
            $null = New-Item -ItemType Directory -Path $DestinationRoot -Force -ErrorAction Stop
        }

        # Use recoverable sibling directories so an interrupted or failed swap
        # can restore the previous complete installation.
        $staging = "$dst.tmp-install"
        $backup = "$dst.backup-install"

        try {
            if (Test-Path -LiteralPath $backup) {
                if (Test-Path -LiteralPath $dst) {
                    Write-Verbose "Removing stale backup directory: $backup"
                    Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction Stop
                }
                else {
                    Write-Verbose "Restoring interrupted skill installation from: $backup"
                    Rename-Item -LiteralPath $backup -NewName $SkillName -ErrorAction Stop
                }
            }
            if (Test-Path -LiteralPath $staging) {
                Write-Verbose "Removing stale staging directory: $staging"
                Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction Stop
            }

            Write-Verbose "Staging '$src\*' in '$staging'"
            $null = New-Item -ItemType Directory -Path $staging -Force -ErrorAction Stop
            Copy-Item -Path (Join-Path $src '*') -Destination $staging -Recurse -Force -ErrorAction Stop
            if (-not (Test-Path -LiteralPath (Join-Path $staging 'SKILL.md') -PathType Leaf)) {
                throw "Copy verification failed for skill '$SkillName': $staging"
            }

            if (Test-Path -LiteralPath $dst) {
                Write-Verbose "Backing up existing skill directory: $dst"
                Rename-Item -LiteralPath $dst -NewName (Split-Path -Leaf $backup) -ErrorAction Stop
            }
            Write-Verbose "Moving staged skill into place: $dst"
            Rename-Item -LiteralPath $staging -NewName $SkillName -ErrorAction Stop
            if (Test-Path -LiteralPath $backup) {
                Write-Verbose "Removing replaced skill backup: $backup"
                Remove-Item -LiteralPath $backup -Recurse -Force -ErrorAction Stop
            }
        }
        catch {
            $installError = $_
            if (Test-Path -LiteralPath $backup) {
                try {
                    if (Test-Path -LiteralPath $dst) {
                        Remove-Item -LiteralPath $dst -Recurse -Force -ErrorAction Stop
                    }
                    Rename-Item -LiteralPath $backup -NewName $SkillName -ErrorAction Stop
                    Write-Warning "Restored previous skill installation after failure: $dst"
                }
                catch {
                    Write-Warning "Could not restore previous skill installation; backup remains at: $backup"
                }
            }

            # Best-effort staging cleanup must not mask the original failure.
            if (Test-Path -LiteralPath $staging) {
                Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
                if (Test-Path -LiteralPath $staging) {
                    Write-Warning "Staging directory still exists after cleanup: $staging"
                }
            }
            throw $installError
        }
    }

    function Set-OpenCodeSkillPermissions {
        param(
            [Parameter(Mandatory = $true)]
            [string[]]$SkillNames
        )

        if (-not (Test-Path -LiteralPath $openCodeConfigDir)) {
            Write-Verbose "Creating OpenCode config directory: $openCodeConfigDir"
            $null = New-Item -ItemType Directory -Path $openCodeConfigDir -Force
        }

        $configExisted = Test-Path -LiteralPath $openCodeConfigFile
        if (-not $configExisted) {
            Write-Verbose "Creating OpenCode config file: $openCodeConfigFile"
            [IO.File]::WriteAllText($openCodeConfigFile, '{}', [Text.UTF8Encoding]::new($false))
        }

        Write-Verbose "Reading OpenCode config: $openCodeConfigFile"
        $rawConfig = Get-Content -LiteralPath $openCodeConfigFile -Raw
        $jsoncInfo = $null
        try {
            $config = $rawConfig | ConvertFrom-Json
        }
        catch {
            # opencode.jsonc may legitimately carry comments and trailing commas;
            # ConvertFrom-Json (strict on Windows PowerShell 5.1) rejects both.
            # Normalize once and retry before declaring the file invalid.
            $jsoncInfo = $_ProfileHelpers.GetJsoncText($rawConfig)
            try {
                $config = $jsoncInfo.Text | ConvertFrom-Json
            }
            catch {
                throw "OpenCode config is not valid JSON: $openCodeConfigFile"
            }
        }

        if (-not $config) {
            $config = [pscustomobject]@{}
        }

        # OpenCode permits scalar forms such as "permission": "allow" and
        # "permission": { "skill": "ask" }. Normalize to the granular object
        # form, preserving any scalar as the wildcard default.
        $permissionProp = $config.PSObject.Properties['permission']
        if (-not $permissionProp -or $null -eq $permissionProp.Value) {
            Write-Verbose "Adding OpenCode permission object"
            $config | Add-Member -NotePropertyName 'permission' -NotePropertyValue ([pscustomobject]@{}) -Force
        }
        elseif ($permissionProp.Value -is [string]) {
            if ($permissionProp.Value -eq 'allow') {
                Write-Verbose "OpenCode permission is already 'allow'; skill permissions not needed."
                return
            }
            Write-Verbose "Converting scalar OpenCode permission '$($permissionProp.Value)' to object form"
            $config.permission = [pscustomobject]@{ '*' = $permissionProp.Value }
        }
        elseif ($permissionProp.Value -isnot [pscustomobject]) {
            throw "OpenCode config 'permission' has unexpected type: $($permissionProp.Value.GetType().Name)"
        }

        $skillProp = $config.permission.PSObject.Properties['skill']
        if (-not $skillProp -or $null -eq $skillProp.Value) {
            Write-Verbose "Adding OpenCode permission.skill object"
            $config.permission | Add-Member -NotePropertyName 'skill' -NotePropertyValue ([pscustomobject]@{}) -Force
        }
        elseif ($skillProp.Value -is [string]) {
            if ($skillProp.Value -eq 'allow') {
                Write-Verbose "OpenCode skill permission is already 'allow'; nothing to change."
                return
            }
            Write-Verbose "Converting scalar OpenCode skill permission '$($skillProp.Value)' to object form"
            $config.permission.skill = [pscustomobject]@{ '*' = $skillProp.Value }
        }
        elseif ($skillProp.Value -isnot [pscustomobject]) {
            throw "OpenCode config 'permission.skill' has unexpected type: $($skillProp.Value.GetType().Name)"
        }

        # Collect only the permissions that are actually missing or wrong, so a
        # config that is already correct is left byte-for-byte untouched (no
        # needless write and no backup litter on every run).
        $namesToAllow = New-Object System.Collections.Generic.List[string]
        foreach ($skill in $SkillNames) {
            $candidates = @($skill)
            # 'taste-skill' uses 'design-taste-frontend' as its canonical skill/install name in OpenCode.
            # Explicitly allow 'design-taste-frontend' so permissions apply under both identifiers.
            if ($skill -eq 'taste-skill') { $candidates += 'design-taste-frontend' }
            foreach ($candidate in $candidates) {
                $existing = $config.permission.skill.PSObject.Properties[$candidate]
                if (-not $existing -or $existing.Value -ne 'allow') { $namesToAllow.Add($candidate) }
            }
        }
        if ($namesToAllow.Count -eq 0) {
            Write-Verbose 'OpenCode skill permissions are already configured; leaving the config untouched.'
            return
        }

        # Back up the previous file before rewriting. ConvertTo-Json cannot
        # round-trip JSONC comments, so the backup is kept (with a warning) when
        # comments are present and discarded when the file had none.
        $backupPath = $null
        if ($configExisted) {
            $backupPath = '{0}.backup-{1}' -f $openCodeConfigFile, (Get-Date -Format 'yyyyMMddHHmmss')
            Copy-Item -LiteralPath $openCodeConfigFile -Destination $backupPath -Force
        }

        foreach ($nameToAllow in $namesToAllow) {
            Write-Verbose "Allowing OpenCode skill permission: $nameToAllow"
            $config.permission.skill | Add-Member -NotePropertyName $nameToAllow -NotePropertyValue 'allow' -Force
        }

        Write-Verbose "Writing updated OpenCode config: $openCodeConfigFile"
        [IO.File]::WriteAllText($openCodeConfigFile, ($config | ConvertTo-Json -Depth 20), [Text.UTF8Encoding]::new($false))

        if ($jsoncInfo -and $jsoncInfo.CommentsRemoved) {
            if ($backupPath) {
                Write-Warning "OpenCode config contained comments, which this update cannot preserve. Review the backup: $backupPath"
            }
            else {
                Write-Warning 'OpenCode config contained comments, which this update cannot preserve.'
            }
        }
        elseif ($backupPath -and (Test-Path -LiteralPath $backupPath)) {
            Write-Verbose "OpenCode config had no comments; discarded backup: $backupPath"
            Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
        }
        Write-Host "[info] Updated OpenCode skill permissions."
    }

    # Clones one external skill source down to its tip commit and returns the
    # directory that contains its skill directories. Throws on any git or layout
    # failure; the caller decides whether to warn and skip.
    function Get-ExternalSkillSource {
        param(
            [Parameter(Mandatory = $true)]$Source,
            [Parameter(Mandatory = $true)]
            [string]$CloneRoot
        )

        $name = [string]$Source.Name
        $cloneDir = Join-Path $CloneRoot $name
        if (Test-Path -LiteralPath $cloneDir) {
            throw "Duplicate external skill source name: $name"
        }

        # Tip commit only: shallow, single branch, no tag objects.
        $cloneArgs = @('clone', '--depth', '1', '--single-branch', '--no-tags', '--branch', [string]$Source.Branch, [string]$Source.RepoUrl, $cloneDir)
        $sparsePath = [string]$Source.SparsePath
        if ($sparsePath) {
            # Large monorepo sources: blobless sparse clone fetching only SparsePath.
            $cloneArgs += @('--filter=blob:none', '--sparse')
        }

        Write-Verbose "Cloning external skill source '$name' ($($Source.Branch)) from $($Source.RepoUrl)"
        & git @cloneArgs
        if ($LASTEXITCODE -ne 0) {
            throw "git clone failed with exit code $LASTEXITCODE"
        }

        if ($sparsePath) {
            Write-Verbose "Sparse-checking out '$sparsePath' for external skill source '$name'"
            & git -C $cloneDir sparse-checkout set $sparsePath
            if ($LASTEXITCODE -ne 0) {
                throw "git sparse-checkout failed with exit code $LASTEXITCODE"
            }
            $skillRoot = Join-Path $cloneDir $sparsePath
        }
        else {
            $skillRoot = $cloneDir
        }

        if (-not (Test-Path -LiteralPath $skillRoot -PathType Container)) {
            throw "Clone did not produce expected skill directory: $skillRoot"
        }
        return $skillRoot
    }

    # Installs every fetched external skill source into one tool's skill root.
    # Individual skill failures (upstream rename/removal, disk error) warn and
    # skip that skill only. Returns the skill names actually installed.
    function Install-ExternalSkillSources {
        param(
            # Not mandatory: an empty array is a valid input when every
            # external source failed to clone, and Mandatory parameters
            # reject empty arrays outright.
            [object[]]$Installs,
            [Parameter(Mandatory = $true)]
            [string]$DestinationRoot,
            [Parameter(Mandatory = $true)]
            [string]$ToolName
        )

        $installed = @()
        foreach ($install in $Installs) {
            foreach ($skill in $install.Skills) {
                try {
                    Copy-SkillDirectory -SkillName $skill -SourceRoot $install.SourceDir -DestinationRoot $DestinationRoot -ToolName $ToolName
                    $installed += $skill
                }
                catch {
                    Write-Warning "Skipping external skill '$skill' from source '$($install.Name)' for ${ToolName}: $_"
                }
            }
        }
        return $installed
    }

    try {
        if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
            throw 'git is required but was not found in PATH.'
        }

        $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ([System.IO.Path]::GetRandomFileName())
        $null = New-Item -ItemType Directory -Path $tmpDir -Force -ErrorAction Stop
        Write-Verbose "Temporary clone root: $tmpDir"

        $internalCloneDir = Join-Path $tmpDir 'thejjw'
        Write-Verbose "Cloning only branch '$Branch' from $RepoUrl"
        & git clone --depth 1 --single-branch --no-tags --branch $Branch --filter=blob:none --sparse $RepoUrl $internalCloneDir
        if ($LASTEXITCODE -ne 0) {
            throw "git clone failed with exit code $LASTEXITCODE"
        }

        Write-Verbose "Sparse-checking out $($_AiSkillsInternal.SparsePath)"
        & git -C $internalCloneDir sparse-checkout set $_AiSkillsInternal.SparsePath
        if ($LASTEXITCODE -ne 0) {
            throw "git sparse-checkout failed with exit code $LASTEXITCODE"
        }

        $skillsSourceDir = Join-Path $internalCloneDir $_AiSkillsInternal.SparsePath
        if (-not (Test-Path -LiteralPath $skillsSourceDir -PathType Container)) {
            throw "Sparse checkout did not produce expected directory: $skillsSourceDir"
        }
        Write-Verbose "Skill source directory: $skillsSourceDir"

        # External sources: fetch each one's tip commit only. An unavailable
        # source warns and is skipped; it must not block the internal skills.
        $externalInstalls = @()
        foreach ($source in $_AiSkillsInternal.ExternalSources) {
            try {
                $sourceDir = Get-ExternalSkillSource -Source $source -CloneRoot $tmpDir
                $externalInstalls += @{
                    Name      = [string]$source.Name
                    SourceDir = $sourceDir
                    Skills    = @($source.Skills)
                }
            }
            catch {
                Write-Warning "External skill source '$($source.Name)' unavailable: $_; skipping."
            }
        }

        foreach ($skill in $openCodeClaudeSkills) {
            Copy-SkillDirectory -SkillName $skill -SourceRoot $skillsSourceDir -DestinationRoot $openCodeSkillsDir -ToolName 'OpenCode'
        }
        $installedExternalOpenCode = @(Install-ExternalSkillSources -Installs $externalInstalls -DestinationRoot $openCodeSkillsDir -ToolName 'OpenCode')

        # Configure OpenCode as soon as its own installation is complete so a
        # failure in another tool cannot leave installed skills inaccessible.
        Set-OpenCodeSkillPermissions -SkillNames ($openCodeClaudeSkills + $installedExternalOpenCode)

        foreach ($skill in $openCodeClaudeSkills) {
            Copy-SkillDirectory -SkillName $skill -SourceRoot $skillsSourceDir -DestinationRoot $claudeSkillsDir -ToolName 'Claude Code'
        }
        $null = Install-ExternalSkillSources -Installs $externalInstalls -DestinationRoot $claudeSkillsDir -ToolName 'Claude Code'

        foreach ($target in $antigravityTargets) {
            foreach ($skill in $target.Skills) {
                Copy-SkillDirectory -SkillName $skill -SourceRoot $skillsSourceDir -DestinationRoot $target.DestinationRoot -ToolName $target.ToolName
            }
            $null = Install-ExternalSkillSources -Installs $externalInstalls -DestinationRoot $target.DestinationRoot -ToolName $target.ToolName
        }

        foreach ($skill in $codexSkills) {
            Copy-SkillDirectory -SkillName $skill -SourceRoot $skillsSourceDir -DestinationRoot $codexSkillsDir -ToolName 'Codex'
        }
        $null = Install-ExternalSkillSources -Installs $externalInstalls -DestinationRoot $codexSkillsDir -ToolName 'Codex'

        Write-Host ""
        Write-Host "[done] Installed AI skills:" -ForegroundColor Green
        Write-Host "  OpenCode and Claude Code: $($openCodeClaudeSkills -join ', ')"
        Write-Host "  Antigravity Windows App and IDE: $($antigravitySharedSkills -join ', ')"
        Write-Host "  Antigravity CLI: $($antigravityCliSkills -join ', ')"
        Write-Host "  Codex: $($codexSkills -join ', ')"
        foreach ($install in $externalInstalls) {
            Write-Host "  All tools [$($install.Name)]: $($install.Skills -join ', ')"
        }
    }
    catch {
        Write-Host "[error] Install-AiSkills failed: $_" -ForegroundColor Red
        throw
    }
    finally {
        if ($tmpDir -and (Test-Path -LiteralPath $tmpDir)) {
            if ($KeepTemp) {
                Write-Verbose "Keeping temporary clone for debugging: $tmpDir"
            }
            else {
                Write-Verbose "Removing temporary clone: $tmpDir"
                # Best-effort cleanup; must not mask an in-flight failure.
                Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
                if (Test-Path -LiteralPath $tmpDir) {
                    Write-Warning "Temporary clone still exists after cleanup: $tmpDir"
                }
                else {
                    Write-Verbose "Temporary clone removed successfully."
                }
            }
        }
    }
}

function Set-UserEnvironmentValue {
    <#
.SYNOPSIS
    Writes an environment variable to the user scope and the current process.
.DESCRIPTION
    Persists the value in the user environment so it survives new shells, and
    applies it to the running process so the value is usable immediately.
.PARAMETER Name
    Environment variable name.
.PARAMETER Value
    Environment variable value. An empty value removes the variable.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string] $Name,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string] $Value
    )

    [Environment]::SetEnvironmentVariable($Name, $Value, 'User')
    [Environment]::SetEnvironmentVariable($Name, $Value, 'Process')
}

function Add-UserPathEntry {
    <#
.SYNOPSIS
    Adds a directory to the current user's PATH when it is not already present.
.DESCRIPTION
    Preserves the registry value as ExpandString and also updates the current
    PowerShell process so newly available commands can be used immediately.
.PARAMETER Path
    Directory to add to the user PATH.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    $normalizedPath = $Path.TrimEnd('\')
    try {
        $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
        if (-not $key) { throw 'Could not open HKCU\Environment for writing.' }
        try {
            $userPath = [string]$key.GetValue('PATH', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $entries = @($userPath -split ';' | Where-Object { $_ })
            $persisted = @($entries | Where-Object { $_.TrimEnd('\') -ieq $normalizedPath }).Count -gt 0
            if (-not $persisted) {
                $key.SetValue('PATH', (($entries + $Path) -join ';'), [Microsoft.Win32.RegistryValueKind]::ExpandString)
                Write-Host "Added $Path to the user PATH." -ForegroundColor Green
            }
        }
        finally {
            $key.Dispose()
        }

        $available = @($env:PATH -split ';' | Where-Object { $_.TrimEnd('\') -ieq $normalizedPath }).Count -gt 0
        if (-not $available) {
            $env:PATH = $env:PATH.TrimEnd(';') + ';' + $Path
        }
        return $true
    }
    catch {
        Write-Warning "Could not add $Path to the user PATH. $($_.Exception.Message)"
        return $false
    }
}

function Enter-DeferredNoteScope {
    <#
.SYNOPSIS
    Opens a deferred-note scope so notes print once, at the end of the outermost run.
.DESCRIPTION
    Install and upgrade functions call this on entry and Exit-DeferredNoteScope
    in their finally block. Scopes nest: only the outermost scope starts with an
    empty list and prints the collected notes on exit, so a note added by a
    nested installer surfaces after the calling run's last line instead of
    scrolling away mid-run.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param()

    # Outermost scope: start clean, even if an earlier run died without exiting.
    if (-not $global:_DeferredNotes -or $global:_DeferredNotes.Depth -le 0) {
        $global:_DeferredNotes = @{ Depth = 0; Items = [System.Collections.Generic.List[object]]::new() }
    }
    $global:_DeferredNotes.Depth++
}

function Add-DeferredNote {
    <#
.SYNOPSIS
    Records a note for the end of the current run, or prints it now outside a run.
.PARAMETER Message
    Note text. May span several lines.
.PARAMETER ForegroundColor
    Console color used when the note is printed.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message,

        [ConsoleColor]$ForegroundColor = 'Yellow'
    )

    if ($global:_DeferredNotes -and $global:_DeferredNotes.Depth -gt 0) {
        $global:_DeferredNotes.Items.Add([pscustomobject]@{ Message = $Message; Color = $ForegroundColor })
    }
    else {
        Write-Host $Message -ForegroundColor $ForegroundColor
    }
}

function Exit-DeferredNoteScope {
    <#
.SYNOPSIS
    Closes a deferred-note scope; the outermost scope prints and clears the notes.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param()

    $state = $global:_DeferredNotes
    if (-not $state -or $state.Depth -le 0) { return }
    $state.Depth--
    if ($state.Depth -gt 0) { return }

    if ($state.Items.Count -gt 0) {
        Write-Host ''
        Write-Host "Notes ($($state.Items.Count)):" -ForegroundColor Cyan
        foreach ($item in $state.Items) {
            Write-Host " - $($item.Message)" -ForegroundColor $item.Color
        }
    }
    $state.Items.Clear()
}

function Set-HerdrTelemetry {
    <#
.SYNOPSIS
    Turns Herdr app telemetry on or off in settings.json.
.DESCRIPTION
    Merges the telemetry flag into the Herdr app's settings.json without dropping
    other preferences. The running app reloads the file within a second; turning
    it off also deletes the local install ID and any unsent reports.
.PARAMETER Enabled
    $true opts in, $false opts out.
.EXAMPLE
    PS C:\> Set-HerdrTelemetry -Enabled $false
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-11
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [bool] $Enabled
    )

    $homeDir = if ($env:HERDR_APP_HOME) { $env:HERDR_APP_HOME }
               elseif ($env:XDG_CONFIG_HOME) { Join-Path $env:XDG_CONFIG_HOME 'herdr-app' }
               else { Join-Path $HOME '.config\herdr-app' }
    $path = Join-Path $homeDir 'settings.json'

    New-Item -ItemType Directory -Force -Path $homeDir | Out-Null
    $obj = if (Test-Path -LiteralPath $path) {
        try { Get-Content -Raw -LiteralPath $path -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop }
        catch { throw "Refusing to rewrite invalid settings.json at ${path}: $($_.Exception.Message)" }
    }
    else { [pscustomobject]@{} }

    $obj | Add-Member -NotePropertyName telemetry -NotePropertyValue $Enabled -Force
    # .NET, not Set-Content: Windows PowerShell writes a BOM that serde rejects.
    $tmp = "$path.tmp"
    [IO.File]::WriteAllText($tmp, ($obj | ConvertTo-Json -Depth 20))
    Move-Item -Force -LiteralPath $tmp -Destination $path
    Write-Host "Herdr telemetry: $(if ($Enabled) { 'on' } else { 'off' }) ($path)"
}

function Get-GlobalNpmInventory {
    <#
.SYNOPSIS
    Returns healthy top-level globally installed npm packages.
.DESCRIPTION
    Reads npm's global package inventory as JSON and preserves healthy entries
    even when npm reports an unrelated invalid or missing package.
#>
    [CmdletBinding()]
    param()

    # Redirected npm diagnostics can otherwise terminate 5.1 callers using Stop.
    $ErrorActionPreference = 'Continue'
    $json = @(& npm ls -g --depth=0 --json 2>$null)
    $exitCode = $global:LASTEXITCODE
    try {
        $data = ($json -join [Environment]::NewLine) | ConvertFrom-Json -ErrorAction Stop
        # The [pscustomobject] accelerator also matches wrapped strings and arrays.
        if ($data -isnot [System.Management.Automation.PSCustomObject] -or
            ($data.PSObject.Properties['dependencies'] -and $data.dependencies -isnot [System.Management.Automation.PSCustomObject]) -or
            (-not $data.dependencies -and ($exitCode -ne 0 -or $data.error))) {
            throw 'npm did not return a package inventory.'
        }
    }
    catch {
        Write-Warning "Could not parse the global npm inventory. $($_.Exception.Message)"
        return [pscustomobject]@{ Available = $false; Packages = @{} }
    }

    $packages = @{}
    $unhealthy = @()
    if ($data.dependencies) {
        foreach ($property in $data.dependencies.PSObject.Properties) {
            $package = $property.Value
            $missing = $package -and $package.PSObject.Properties['missing'] -and $package.missing
            $invalid = $package -and $package.PSObject.Properties['invalid'] -and $package.invalid
            if ($package.version -and -not $missing -and -not $invalid) {
                $packages[$property.Name] = [string]$package.version
            }
            else {
                $unhealthy += $property.Name
            }
        }
    }
    if ($exitCode -ne 0) {
        Write-Warning "npm global inventory returned exit code $exitCode; healthy entries will still be used."
    }
    # Keep healthy entries, but a partial result after an I/O error cannot
    # prove that an unlisted package is absent. ELSPROBLEMS lists broken entries.
    $incomplete = ($exitCode -ne 0 -or $data.error) -and $data.error.code -ne 'ELSPROBLEMS'
    return [pscustomobject]@{ Available = $true; Packages = $packages; Unhealthy = $unhealthy; Incomplete = $incomplete }
}

function Remove-NpmRetiredPackageDir {
    <#
.SYNOPSIS
    Deletes npm "retired" package folders that npm could not clean up itself.
.DESCRIPTION
    When npm replaces an installed package it renames the old folder to
    '<parent>/.<name>-<8 char hash>' (see @npmcli/arborist retire-path.js) and
    deletes it once the new copy is in place. If a process still has a file in
    that folder open -- 'codex update' runs from the very binary npm retires --
    Windows refuses the delete, npm reports 'EPERM ... unlink', and the folder
    leaks hundreds of MB per run. This removes only folders that are provably
    such a retire path (name and hash match npm's scheme, and the sibling
    package folder exists again) and whose files are all unlocked. Linked
    directories and trees containing reparse points are left alone. Never throws:
    any failure is reported and ignored, so cleanup cannot fail the caller's run.
.PARAMETER NpmRoot
    Global node_modules folder to sweep. Defaults to 'npm root -g'.
.OUTPUTS
    None. Writes one line per removed or skipped folder.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param([string]$NpmRoot)

    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    try {
        if (-not $NpmRoot) {
            if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { return }
            $global:LASTEXITCODE = -1
            $rootOutput = @(& { $ErrorActionPreference = 'Continue'; & npm root -g 2>$null })
            if ($global:LASTEXITCODE -ne 0 -or $rootOutput.Count -ne 1) { return }
            $NpmRoot = "$($rootOutput[0])".Trim()
        }
        $root = Get-Item -LiteralPath $NpmRoot -Force -ErrorAction Stop
        $link = [IO.FileAttributes]::ReparsePoint
        if ($root -isnot [IO.DirectoryInfo] -or ($root.Attributes -band $link)) { return }

        # A retired folder sits next to the package it was retired from, so the
        # global root and every scope folder have to be scanned.
        $parents = @($root.FullName)
        $parents += @(Get-ChildItem -LiteralPath $root.FullName -Directory -Force -ErrorAction Stop |
            Where-Object { $_.Name -like '@*' -and -not ($_.Attributes -band $link) } |
            ForEach-Object { $_.FullName })

        foreach ($parent in $parents) {
            :candidate foreach ($dir in @(Get-ChildItem -LiteralPath $parent -Directory -Force -ErrorAction Stop)) {
                if ($dir.Attributes -band $link) { continue }
                if ($dir.Name -notmatch '^\.(?<name>.+)-(?<hash>[A-Za-z0-9]{8})$') { continue }
                $retiredFrom = Join-Path $parent $Matches.name
                $expectedHash = $Matches.hash
                if (-not (Test-Path -LiteralPath $retiredFrom -PathType Container)) { continue }
                $hashBytes = $sha1.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($retiredFrom))
                $actualHash = ([Convert]::ToBase64String($hashBytes) -replace '[^a-zA-Z0-9]+', '').Substring(0, 8)
                if ($actualHash -cne $expectedHash) { continue }

                # npm link can leave junctions pointing to a user's working tree.
                # Check each directory before descending, never following a link
                # or treating an unreadable subtree as empty.
                $pending = [Collections.Generic.Stack[IO.DirectoryInfo]]::new()
                $pending.Push($dir)
                $bytes = 0L
                try {
                    while ($pending.Count) {
                        foreach ($item in $pending.Pop().EnumerateFileSystemInfos()) {
                            if ($item.Attributes -band $link) { continue candidate }
                            if ($item -is [IO.DirectoryInfo]) {
                                $pending.Push($item)
                                continue
                            }
                            $item.Open('Open', 'Read', 'None').Dispose()
                            $bytes += $item.Length
                        }
                    }
                }
                catch {
                    Write-Host ("      retired npm folder {0} is in use or inaccessible; left in place" -f $dir.Name) -ForegroundColor DarkGray
                    continue
                }

                try {
                    [IO.Directory]::Delete($dir.FullName, $true)
                    Write-Host ("      removed retired npm folder {0} ({1:N1} MB)" -f $dir.Name, ($bytes / 1MB)) -ForegroundColor DarkGray
                }
                catch {
                    Write-Warning "Could not remove retired npm folder $($dir.FullName): $($_.Exception.Message)"
                }
            }
        }
    }
    catch {
        # Best effort: junk cleanup must never fail the caller's run.
        Write-Host ("      retired npm folder sweep skipped: {0}" -f $_.Exception.Message) -ForegroundColor DarkGray
    }
    finally {
        $sha1.Dispose()
    }
}

function Invoke-WingetPackage {
    <#
.SYNOPSIS
    Runs winget install or upgrade with optional user-scope and non-elevation isolation.
.DESCRIPTION
    Executes winget in a child process via Start-Process. When UserScope is specified,
    appends '--scope', 'user', '--silent', '--disable-interactivity',
    '--accept-package-agreements', and '--accept-source-agreements', and applies
    __COMPAT_LAYER=RunAsInvoker to suppress UAC credential elevation prompts,
    restoring any previous compatibility layer on completion.
    Unattended adds the same silent/agreement flags without changing scope.
    Interactive and Unattended cannot be combined.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('install', 'upgrade')]
        [string]$Action,

        [Parameter(Mandatory = $true)]
        [string]$PackageId,

        [switch]$UserScope,

        [switch]$Interactive,

        [switch]$Unattended,

        [switch]$NoUpgrade
    )

    if ($Interactive -and $Unattended) {
        throw 'Cannot combine -Interactive and -Unattended.'
    }

    $arguments = @($Action, '--source', 'winget', '--exact', '--id', $PackageId)
    if ($NoUpgrade) {
        $arguments += '--no-upgrade'
    }
    if ($UserScope) {
        $arguments += @('--scope', 'user')
    }
    if (($UserScope -or $Unattended) -and -not $Interactive) {
        $arguments += @(
            '--silent',
            '--disable-interactivity',
            '--accept-package-agreements',
            '--accept-source-agreements'
        )
    }
    if ($Interactive) {
        $arguments += @('-i')
    }

    $prevCompat = $env:__COMPAT_LAYER
    try {
        if ($UserScope) {
            $env:__COMPAT_LAYER = 'RunAsInvoker'
        }
        $process = Start-Process -FilePath 'winget' -ArgumentList $arguments -NoNewWindow -Wait -PassThru
        return $process.ExitCode
    }
    finally {
        if ($null -eq $prevCompat) {
            Remove-Item Env:\__COMPAT_LAYER -ErrorAction SilentlyContinue
        }
        else {
            $env:__COMPAT_LAYER = $prevCompat
        }
    }
}

function Test-WingetRunnable {
    <#
.SYNOPSIS
    Checks that winget can actually start, repairing a stuck winget COM server once.
.DESCRIPTION
    Get-Command only proves winget exists; it kept succeeding while every winget
    launch failed with Access is denied because a stale WindowsPackageManagerServer
    process blocked the App Installer package. This probe runs 'winget --version'
    through Process.Start, which reports the Win32 error code (unlike Start-Process)
    and leaves $LASTEXITCODE untouched (elevated isu workers exit with it).
    Only Access is denied (error 5) triggers the repair: stop the server processes,
    then probe once more. Other launch errors (missing file, policy blocks) and
    hangs return $false without stopping anything. Never throws.
.PARAMETER WingetPath
    Executable to probe. Defaults to the winget application on PATH.
.PARAMETER TimeoutMs
    Maximum time to wait for each probe before treating winget as not runnable.
.PARAMETER RepairAction
    Replaces the server-stopping repair; must return $true to retry. Used by tests.
.OUTPUTS
    [bool] $true when winget starts and exits within the timeout.
#>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [string]$WingetPath,
        [int]$TimeoutMs = 30000,
        [scriptblock]$RepairAction
    )

    if (-not $WingetPath) {
        $command = Get-Command winget -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $command) { return $false }
        $WingetPath = $command.Source
    }

    # Returns 0 when winget started and exited, -1 on timeout, or the Win32 launch error code.
    $probe = {
        $startInfo = New-Object System.Diagnostics.ProcessStartInfo $WingetPath, '--version'
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        # Capture both streams so probe output never reaches the console.
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        try {
            $process = [System.Diagnostics.Process]::Start($startInfo)
        }
        catch {
            # PowerShell wraps the launch failure; the Win32Exception sits in the inner chain.
            for ($e = $_.Exception; $e; $e = $e.InnerException) {
                if ($e -is [System.ComponentModel.Win32Exception]) { return $e.NativeErrorCode }
            }
            return -2
        }
        try {
            # Drain asynchronously so a full pipe buffer cannot block the child.
            $null = $process.StandardOutput.ReadToEndAsync()
            $null = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit($TimeoutMs)) {
                # Best effort: the process may exit between the timeout and the kill.
                try { $process.Kill() } catch { $null = $_ }
                return -1
            }
            return 0
        }
        finally { $process.Dispose() }
    }

    $result = & $probe
    if ($result -eq 0) { return $true }
    if ($result -ne 5) {
        $reason = if ($result -eq -1) { "timed out after $TimeoutMs ms" } else { "launch error $result" }
        Write-Warning "winget failed to start ($reason)."
        return $false
    }

    if (-not $RepairAction) {
        $RepairAction = {
            $servers = @(Get-Process -Name WindowsPackageManagerServer -ErrorAction SilentlyContinue)
            if ($servers.Count -eq 0) {
                Write-Warning 'winget launch was denied and no WindowsPackageManagerServer process is running to reset.'
                return $false
            }
            foreach ($server in $servers) {
                try {
                    Stop-Process -Id $server.Id -Force -ErrorAction Stop
                    Write-Warning "winget launch was denied; stopped stale WindowsPackageManagerServer (PID $($server.Id))."
                }
                catch {
                    # A server started from an elevated shell cannot be stopped from a non-elevated one.
                    Write-Warning "winget launch was denied and WindowsPackageManagerServer (PID $($server.Id)) could not be stopped. From an elevated shell run: Stop-Process -Name WindowsPackageManagerServer -Force"
                    return $false
                }
            }
            Wait-Process -Id $servers.Id -Timeout 10 -ErrorAction SilentlyContinue
            return $true
        }
    }

    if (-not (& $RepairAction)) { return $false }
    if ((& $probe) -eq 0) { return $true }
    Write-Warning 'winget still fails to start after resetting WindowsPackageManagerServer; re-register App Installer or run Repair-WinGetPackageManager.'
    return $false
}

function Get-JdkInstallation {
    <#
.SYNOPSIS
    Finds the newest installed 64-bit JDK at or above a minimum Java major version.
.DESCRIPTION
    Inspects JAVA_HOME, the java command on PATH, and the Microsoft Build of OpenJDK
    folders under Program Files, then reports the newest usable JDK whose javac
    reports a major version at or above the requested minimum. A directory only
    counts as a JDK when it contains bin\javac.exe.
.PARAMETER MinimumMajor
    Lowest acceptable Java major version (default 21).
.OUTPUTS
    A PSCustomObject with Home and Major properties, or $null when no suitable JDK
    is installed.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
#>
    [CmdletBinding()]
    param([int]$MinimumMajor = 21)

    $candidates = @()
    if ($env:JAVA_HOME) { $candidates += $env:JAVA_HOME }
    $javaCommand = Get-Command java -ErrorAction SilentlyContinue
    if ($javaCommand -and $javaCommand.Source) {
        $candidates += (Split-Path -Parent (Split-Path -Parent $javaCommand.Source))
    }
    $candidates += @(Get-ChildItem -LiteralPath (Join-Path $env:ProgramFiles 'Microsoft') -Directory -Filter 'jdk-*' -ErrorAction SilentlyContinue |
        ForEach-Object { $_.FullName })

    $best = $null
    foreach ($candidate in @($candidates | Select-Object -Unique)) {
        if (-not $candidate) { continue }
        $javac = Join-Path $candidate 'bin\javac.exe'
        if (-not (Test-Path -LiteralPath $javac)) { continue }
        $major = 0
        try {
            foreach ($line in @(& $javac -version 2>&1)) {
                if ([string]$line -match 'javac\s+(\d+)') {
                    $major = [int]$Matches[1]
                    break
                }
            }
        }
        catch { $major = 0 }
        if ($major -ge $MinimumMajor -and (-not $best -or $major -gt $best.Major)) {
            $best = [pscustomobject]@{ Home = $candidate; Major = $major }
        }
    }
    return $best
}

function Install-ReaToolchain {
    <#
.SYNOPSIS
    Installs the REA reverse-engineering CLI together with the Ghidra analysis engine.

.DESCRIPTION
    Installs a 64-bit JDK (Ghidra declares Java 21 as its minimum), downloads the
    latest published Ghidra release, extracts it under the tools root, and points
    REA at it through the GHIDRA_INSTALL_DIR, JAVA_HOME and REA_ANALYSIS_PROVIDER
    environment variables. The REA CLI itself is the 'rea-agents' npm package.

    The stage stops short of agent wiring: 'rea setup' is never run, so no MCP
    server is registered with any agent. Only the read-only 'rea doctor' report is
    produced. Existing environment values are preserved; unset variables are filled
    in, and a changed GHIDRA_INSTALL_DIR is reported.

.PARAMETER UserScope
    Use an existing JDK only. The JDK installer requires machine scope.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
#>
    [CmdletBinding()]
    param([switch]$UserScope)

    $config = $_AiToolsInternal.Ghidra
    $javaMajorMin = [int]$config.JavaMajorMin

    # Merges the machine and user registry PATH entries into the current process
    # so binaries installed during this run (the JDK) resolve without a new shell.
    function Update-ProcessPath {
        $current = @($env:PATH -split ';' | Where-Object { $_ })
        $registry = @(
            [Environment]::GetEnvironmentVariable('PATH', 'Machine'),
            [Environment]::GetEnvironmentVariable('PATH', 'User')
        ) | Where-Object { $_ } | ForEach-Object { $_ -split ';' } | Where-Object { $_ }
        foreach ($entry in $registry) {
            if ($current -notcontains $entry) { $current += $entry }
        }
        $env:PATH = $current -join ';'
    }

    # REA requires Node.js 22.19+, 24.11+ or 26+.
    function Test-NodeVersionSupported {
        param([string]$VersionText)

        if ($VersionText -notmatch '^v?(?<major>\d+)\.(?<minor>\d+)') { return $false }
        $major = [int]$Matches['major']
        $minor = [int]$Matches['minor']
        if ($major -eq 22) { return $minor -ge 19 }
        if ($major -eq 24) { return $minor -ge 11 }
        return $major -ge 26
    }

    # --- JDK -----------------------------------------------------------------
    $jdk = Get-JdkInstallation -MinimumMajor $javaMajorMin
    if (-not $jdk -and -not $UserScope) {
        Write-Host "Installing JDK ($($_AiToolsInternal.ReaGhidraJdkWingetPackage)) for Ghidra..." -ForegroundColor Cyan
        try {
            # The OpenJDK MSI is a per-machine package, so no user scope here.
            $null = Invoke-WingetPackage -Action install -PackageId $_AiToolsInternal.ReaGhidraJdkWingetPackage -Unattended
            Update-ProcessPath
            $jdk = Get-JdkInstallation -MinimumMajor $javaMajorMin
        }
        catch { Write-Warning "JDK installation failed: $($_.Exception.Message)" }
    }

    if ($jdk) {
        Write-Host "JDK ready: $($jdk.Home) (Java $($jdk.Major))" -ForegroundColor Green
    }
    else {
        $reason = if ($UserScope) { ' Skipped the machine-wide JDK installer under -UserScope.' } else { '' }
        Write-Warning "Ghidra needs a 64-bit JDK $javaMajorMin+; none found.$reason Install $($_AiToolsInternal.ReaGhidraJdkWingetPackage) separately."
    }

    # --- Ghidra release metadata ---------------------------------------------
    # The newest release is preferred; the pinned constants are the fallback when
    # the GitHub API cannot be reached.
    $release = $null
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $api = Invoke-RestMethod -Uri 'https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest' -Headers @{ 'User-Agent' = 'omp' } -ErrorAction Stop
        $asset = $api.assets | Where-Object { $_.name -match '^ghidra_.+_PUBLIC_\d{8}\.zip$' } | Select-Object -First 1
        $digest = $null
        if ($api.body -match 'SHA-256:\s*`(?<sha>[0-9a-fA-F]{64})`') { $digest = $Matches['sha'].ToLowerInvariant() }
        if ($asset -and $digest) {
            $version = [regex]::Match($asset.name, '^ghidra_(?<version>.+)_PUBLIC_\d{8}\.zip$').Groups['version'].Value
            $release = [pscustomobject]@{
                Version   = $version
                Url       = $asset.browser_download_url
                Bytes     = [long]$asset.size
                Sha256    = $digest
            }
        }
        else {
            Write-Host 'Ghidra release metadata was incomplete; using the pinned fallback.' -ForegroundColor Yellow
        }
    }
    catch {
        Write-Host "Could not resolve the latest Ghidra release ($($_.Exception.Message)); using the pinned fallback." -ForegroundColor Yellow
    }
    if (-not $release) {
        $release = [pscustomobject]@{
            Version   = $config.Version
            Url       = $config.Url
            Bytes     = [long]$config.Bytes
            Sha256    = $config.Sha256
        }
    }

    # --- Ghidra extraction ---------------------------------------------------
    $preferredRoot = [string]$config.Root
    $root = $preferredRoot
    try {
        if (-not (Test-Path -LiteralPath $root)) {
            New-Item -ItemType Directory -Path $root -Force -ErrorAction Stop | Out-Null
        }
    }
    catch {
        $root = Join-Path $env:LOCALAPPDATA 'Tools'
        Write-Host "Could not create $preferredRoot; using $root instead." -ForegroundColor Yellow
        New-Item -ItemType Directory -Path $root -Force -ErrorAction Stop | Out-Null
    }

    $target = Join-Path $root ("ghidra_{0}_PUBLIC" -f $release.Version)
    $launcher = Join-Path $target 'ghidraRun.bat'
    if (Test-Path -LiteralPath $launcher -PathType Leaf) {
        Write-Host "Ghidra already installed: $target" -ForegroundColor Green
    }
    elseif (Test-Path -LiteralPath $target) {
        Write-Warning "Ghidra launcher missing. Existing path left untouched: $target. Move it aside before retrying."
    }
    else {
        # Keep both the archive and the extracted tree private to this run.
        $staging = Join-Path $root ('.ghidra-stage-' + [guid]::NewGuid().ToString('N'))
        $archive = Join-Path $staging 'ghidra.zip'
        try {
            New-Item -ItemType Directory -Path $staging -ErrorAction Stop | Out-Null
            Write-Host ("Downloading Ghidra {0} ({1} MB)..." -f $release.Version, [math]::Round($release.Bytes / 1MB)) -ForegroundColor Cyan
            Save-WebFile -Uri $release.Url -OutFile $archive -Quiet -ErrorAction Stop | Out-Null

            $length = (Get-Item -LiteralPath $archive).Length
            if ($release.Bytes -gt 0 -and $length -ne $release.Bytes) {
                throw "Downloaded size $length does not match the expected $($release.Bytes) bytes."
            }
            $sha = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($sha -ne $release.Sha256.ToLowerInvariant()) {
                throw "SHA-256 mismatch: expected $($release.Sha256), got $sha."
            }

            # Extract into a staging directory and move the single top-level
            # folder into place, so a failed download never leaves a partial tree.
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
            [System.IO.Compression.ZipFile]::ExtractToDirectory($archive, $staging)

            $extracted = @(Get-ChildItem -LiteralPath $staging -Directory)
            if ($extracted.Count -ne 1) {
                throw 'The Ghidra archive did not contain exactly one top-level directory.'
            }
            if (-not (Test-Path -LiteralPath (Join-Path $extracted[0].FullName 'ghidraRun.bat') -PathType Leaf)) {
                throw 'Ghidra launcher missing from the archive.'
            }
            # Unlike Move-Item, fail if another install created the target in the meantime.
            [IO.Directory]::Move($extracted[0].FullName, $target)
            Write-Host "Ghidra $($release.Version) installed: $target" -ForegroundColor Green
        }
        catch {
            Write-Warning "Ghidra installation failed: $($_.Exception.Message)"
        }
        finally {
            if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue }
        }
    }

    # --- Environment ---------------------------------------------------------
    $ghidraInstalled = Test-Path -LiteralPath $launcher -PathType Leaf
    if ($ghidraInstalled) {
        $existingGhidraDir = [Environment]::GetEnvironmentVariable('GHIDRA_INSTALL_DIR', 'User')
        if (-not $existingGhidraDir) { $existingGhidraDir = $env:GHIDRA_INSTALL_DIR }
        if ($existingGhidraDir -and $existingGhidraDir -ne $target) {
            Write-Host "GHIDRA_INSTALL_DIR changed from '$existingGhidraDir' to '$target'." -ForegroundColor Yellow
        }
        Set-UserEnvironmentValue -Name 'GHIDRA_INSTALL_DIR' -Value $target
        Write-Host "GHIDRA_INSTALL_DIR = $target" -ForegroundColor Green
    }
    else {
        Write-Warning "Ghidra is not installed at $target; GHIDRA_INSTALL_DIR was left unchanged."
    }

    if ($jdk) {
        $existingJavaHome = [Environment]::GetEnvironmentVariable('JAVA_HOME', 'User')
        if (-not $existingJavaHome) { $existingJavaHome = $env:JAVA_HOME }
        if (-not $existingJavaHome) {
            Set-UserEnvironmentValue -Name 'JAVA_HOME' -Value $jdk.Home
            Write-Host "JAVA_HOME = $($jdk.Home)" -ForegroundColor Green
        }
        else {
            Write-Host "JAVA_HOME left unchanged: $existingJavaHome" -ForegroundColor DarkGray
        }
    }

    $existingProvider = [Environment]::GetEnvironmentVariable('REA_ANALYSIS_PROVIDER', 'User')
    if (-not $existingProvider) { $existingProvider = $env:REA_ANALYSIS_PROVIDER }
    if (-not $existingProvider) {
        Set-UserEnvironmentValue -Name 'REA_ANALYSIS_PROVIDER' -Value 'ghidra'
        Write-Host 'REA_ANALYSIS_PROVIDER = ghidra' -ForegroundColor Green
    }
    else {
        Write-Host "REA_ANALYSIS_PROVIDER left unchanged: $existingProvider" -ForegroundColor DarkGray
    }

    # --- REA CLI -------------------------------------------------------------
    Write-Host 'Checking the REA CLI...' -ForegroundColor Cyan
    $nodeVersion = $null
    if (Get-Command node -ErrorAction SilentlyContinue) {
        $nodeVersion = ([string](& node --version 2>$null)).Trim()
    }
    if ($nodeVersion -and -not (Test-NodeVersionSupported -VersionText $nodeVersion)) {
        Write-Warning "Node $nodeVersion is outside REA's supported range (22.19+, 24.11+ or 26+). REA needs a newer Node.js."
    }

    if (-not (Get-Command rea -ErrorAction SilentlyContinue)) {
        & npm install --global $($_AiToolsInternal.ReaNpmPackage)
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "npm install failed with exit code $LASTEXITCODE for $($_AiToolsInternal.ReaNpmPackage)."
        }
        Update-ProcessPath
    }
    else {
        Write-Host 'rea CLI already installed.' -ForegroundColor Green
    }

    # --- Read-only diagnostics ------------------------------------------------
    if (Get-Command rea -ErrorAction SilentlyContinue) {
        Write-Host 'Running read-only REA diagnostics (rea doctor --json)...' -ForegroundColor Cyan
        try {
            $doctorOutput = @(& rea doctor --json 2>&1)
            $doctorExit = $LASTEXITCODE
            $doctorText = ($doctorOutput | ForEach-Object { [string]$_ }) -join [Environment]::NewLine
            try {
                $doctor = $doctorText | ConvertFrom-Json -ErrorAction Stop
                $healthy = if ($doctor.PSObject.Properties['healthy']) { $doctor.healthy } else { '(unknown)' }
                Write-Host ("rea doctor: healthy = {0} (exit code {1})" -f $healthy, $doctorExit) -ForegroundColor DarkGray
            }
            catch {
                Write-Host ("rea doctor exited with code {0}" -f $doctorExit) -ForegroundColor DarkGray
            }
            $doctorOutput | Select-Object -First 40 | ForEach-Object { Write-Host ('  {0}' -f $_) -ForegroundColor DarkGray }
        }
        catch { Write-Warning "rea doctor failed: $($_.Exception.Message)" }
    }

    # --- Guide ----------------------------------------------------------------
    Write-Host ''
    Write-Host '== REA + Ghidra installed ==' -ForegroundColor Cyan
    Write-Host ('  REA CLI   : rea (npm package {0})' -f $_AiToolsInternal.ReaNpmPackage) -ForegroundColor Gray
    Write-Host ('  Ghidra    : {0}' -f $(if ($ghidraInstalled) { $target } else { '(not installed)' })) -ForegroundColor Gray
    Write-Host ('  JDK       : {0}' -f $(if ($jdk) { '{0} (Java {1})' -f $jdk.Home, $jdk.Major } else { '(not resolved)' })) -ForegroundColor Gray
    Write-Host ('  Provider  : {0}' -f $(if ($existingProvider) { $existingProvider } else { 'ghidra' })) -ForegroundColor Gray
    Write-Host ''
    Write-Host 'Quick start:' -ForegroundColor Cyan
    if ($ghidraInstalled) {
        Write-Host ('  1. Ghidra GUI      : "{0}\ghidraRun.bat"' -f $target) -ForegroundColor Gray
    }
    Write-Host '  2. Provider check  : rea doctor --provider ghidra --json' -ForegroundColor Gray
    Write-Host '  3. Hello world     : rea analyze "C:\Windows\System32\cmd.exe" --provider ghidra --json' -ForegroundColor Gray
    Write-Host '     Native commands : rea search <file> "text" --provider ghidra --json' -ForegroundColor Gray
    Write-Host '                      rea function <file> <symbol> --provider ghidra --json' -ForegroundColor Gray
    Write-Host '                      rea decompile <file> <address> --provider ghidra --json' -ForegroundColor Gray
    Write-Host '  4. JavaScript app  : rea analyze-javascript-application <dir> --json' -ForegroundColor Gray
    Write-Host '  5. Provider list   : rea providers --json' -ForegroundColor Gray
    Write-Host ''
    Write-Host 'Deliberately not done:' -ForegroundColor Yellow
    Write-Host '  - No agent was wired. Run "rea setup" yourself to register the REA MCP server with your agents.' -ForegroundColor Yellow
    Write-Host '  - Windows Ghidra support is experimental and read-only for native PE targets. Cold imports can take minutes; raise REA_GHIDRA_STARTUP_TIMEOUT_MS when a client times out.' -ForegroundColor Yellow
    Write-Host '  - Restart PowerShell so other shells inherit the new environment variables.' -ForegroundColor Yellow
}

function Install-HerdrApp {
    <#
.SYNOPSIS
    Installs the Herdr desktop app when it is missing.
.DESCRIPTION
    Runs Herdr's own per-user installer, adds the app and core folders to the
    current session's PATH, and writes settings.json with telemetry off when no
    settings file exists. Calling it again is a no-op once herdr-app resolves;
    updates stay with the app's own updater.
.EXAMPLE
    PS C:\> Install-HerdrApp
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-11
#>
    [CmdletBinding()]
    param()

    if (Get-Command herdr-app -ErrorAction SilentlyContinue) { return }

    Write-Host "herdr-app not found; installing via $($_AiToolsInternal.Urls.HerdrApp)..." -ForegroundColor Yellow
    # Native exit codes land in the global scope; a local $LASTEXITCODE would shadow them.
    $global:LASTEXITCODE = 0
    & powershell -NoProfile -ExecutionPolicy ByPass -Command "irm '$($_AiToolsInternal.Urls.HerdrApp)' | iex"
    if ($global:LASTEXITCODE) {
        Write-Host "Failed to install herdr-app (exit $global:LASTEXITCODE)." -ForegroundColor Red
        return
    }

    # The installer runs in a child process; mirror its PATH writes here.
    foreach ($dir in @(
        (Join-Path $env:LOCALAPPDATA 'Programs\herdr-app'),
        (Join-Path $env:LOCALAPPDATA 'Programs\herdr-core')
    )) {
        if (Test-Path -LiteralPath $dir) { $null = Add-UserPathEntry -Path $dir }
    }

    # Default telemetry off; opt in explicitly in Settings > Privacy.
    $herdrHome = if ($env:HERDR_APP_HOME) { $env:HERDR_APP_HOME }
                 elseif ($env:XDG_CONFIG_HOME) { Join-Path $env:XDG_CONFIG_HOME 'herdr-app' }
                 else { Join-Path $HOME '.config\herdr-app' }
    $herdrSettings = Join-Path $herdrHome 'settings.json'
    if (-not (Test-Path -LiteralPath $herdrSettings)) {
        New-Item -ItemType Directory -Force -Path $herdrHome | Out-Null
        # .NET, not Set-Content: Windows PowerShell writes a BOM that serde rejects.
        [IO.File]::WriteAllText($herdrSettings, '{ "telemetry": false }')
    }
    Write-Host "herdr-app installed. Telemetry is off by default; enable it in Settings > Privacy." -ForegroundColor DarkGray
}

function Install-GrokCli {
    <#
.SYNOPSIS
    Installs the Grok CLI with xAI's installer when it is missing.
.DESCRIPTION
    Runs xAI's install.ps1 in a child process when grok.exe is absent from the
    installer's bin directory (~\.grok\bin, or GROK_BIN_DIR). The bin directory
    is registered on the user PATH first: the installer then skips its own PATH
    write, which would flatten the REG_EXPAND_SZ user PATH into REG_SZ. Calling
    it again is a no-op once grok.exe exists; updates go through 'grok update'
    (registered in $_AiToolsInternal.UpgradeCommands for aiu).
.EXAMPLE
    PS C:\> Install-GrokCli
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param()

    # Mirror the installer's bin-dir resolution so the existence check and PATH entry match it.
    $binDir = if ($env:GROK_BIN_DIR) { $env:GROK_BIN_DIR } else { Join-Path $env:USERPROFILE '.grok\bin' }
    if (Test-Path -LiteralPath (Join-Path $binDir 'grok.exe')) { return }

    # Must precede the installer: it only edits PATH when $binDir is not already listed.
    $null = Add-UserPathEntry -Path $binDir

    Write-Host "Grok CLI not found; installing via $($_AiToolsInternal.Urls.GrokCli)..." -ForegroundColor Yellow
    # Native exit codes land in the global scope; a local $LASTEXITCODE would shadow them.
    $global:LASTEXITCODE = 0
    & powershell -NoProfile -ExecutionPolicy ByPass -Command "irm '$($_AiToolsInternal.Urls.GrokCli)' | iex"
    if ($global:LASTEXITCODE) {
        Write-Host "Failed to install Grok CLI (exit $global:LASTEXITCODE)." -ForegroundColor Red
    }
}

function Invoke-PaseoCliJson {
    <#
.SYNOPSIS
    Runs a paseo CLI command with --json and returns its exit code and parsed output.
.DESCRIPTION
    Returns an object with ExitCode, Data (the parsed JSON, or $null when the
    output was empty or not JSON), Text (stdout) and ErrorText (stderr). It never throws on
    a failing command, so callers decide how to treat each failure.
.PARAMETER Shim
    Path of the paseo command to run (normally the npm shim, paseo.cmd).
.PARAMETER Arguments
    Arguments before --json, for example 'daemon','status'.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Shim,

        [Parameter(Mandatory = $true)]
        [string[]]$Arguments
    )

    # On 5.1 even redirected native stderr can terminate a caller using Stop.
    # A launch failure may leave LASTEXITCODE untouched.
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = -1
    try {
        $output = @(& $Shim @Arguments --json 2>&1)
    }
    catch {
        return [pscustomobject]@{ ExitCode = -1; Data = $null; Text = ''; ErrorText = $_.Exception.Message }
    }
    $exitCode = $global:LASTEXITCODE
    # Native stderr arrives as ErrorRecords. Keep diagnostics separate from JSON.
    $stderr, $stdout = $output.Where({ $_ -is [System.Management.Automation.ErrorRecord] }, 'Split')
    $text = ($stdout -join [Environment]::NewLine).Trim()
    $errorText = ($stderr -join [Environment]::NewLine).Trim()
    $data = $null
    if ($text) {
        # Preserve empty and singleton arrays on PowerShell 7 as 5.1 does.
        $options = @{}
        if ($PSVersionTable.PSVersion.Major -ge 7) { $options.NoEnumerate = $true }
        try { $data = $text | ConvertFrom-Json @options -ErrorAction Stop } catch { $data = $null }
    }
    return [pscustomobject]@{ ExitCode = $exitCode; Data = $data; Text = $text; ErrorText = $errorText }
}

function Start-PaseoDaemon {
    <#
.SYNOPSIS
    Starts the Paseo daemon from a paseo shim without handing it the caller's handles.
.DESCRIPTION
    'paseo daemon start' spawns a detached daemon that inherits the standard
    handles of the process that launched it. Run with the call operator, that
    includes this shell's own stdout: when the shell's output is a pipe (an
    agent, CI, a logging wrapper), the reader waits until the daemon exits.
    Start-Process launches through ShellExecute, which passes no handles.
    Returns 0 once 'daemon status' reports the daemon running, the launcher's
    exit code when it failed, or -1 when it did not launch or never came up.
.PARAMETER Shim
    Path of the paseo command to run (normally the npm shim, paseo.cmd).
.PARAMETER TimeoutSeconds
    How long to wait for the daemon to report running.
.EXAMPLE
    Start-PaseoDaemon -Shim "$env:APPDATA\npm\paseo.cmd"
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Shim,
        [int]$TimeoutSeconds = 60
    )

    try {
        $launcher = Start-Process -FilePath $Shim -ArgumentList 'daemon', 'start' -WindowStyle Hidden -PassThru -ErrorAction Stop
    }
    catch {
        return -1
    }
    # Windows PowerShell only reports ExitCode if the handle was opened while running.
    $null = $launcher.Handle
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    # 'daemon start' returns once the daemon listens; never wait on its descendants.
    if ($launcher.WaitForExit($TimeoutSeconds * 1000) -and $launcher.ExitCode -ne 0) {
        return $launcher.ExitCode
    }
    do {
        $status = Invoke-PaseoCliJson -Shim $Shim -Arguments @('daemon', 'status')
        if ($status.ExitCode -eq 0 -and $status.Data -is [System.Management.Automation.PSCustomObject] -and
            $status.Data.localDaemon -eq 'running') {
            return 0
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    return -1
}

function Get-PaseoInstallState {
    <#
.SYNOPSIS
    Reports how Paseo is installed: npm CLI, desktop app, daemon and startup entry.
.DESCRIPTION
    Returns NpmVersion and NpmShim (the global npm install of the CLI and its
    paseo.cmd), AppInstalled (the desktop app, found through the per-user and
    per-machine Apps & Features entries so it is seen however it was installed),
    DaemonRunning and DaemonDesktopManaged (from 'paseo daemon status' through
    the npm shim), and StartupShortcut / StartupShortcutExists (the shell:startup
    entry written by Add-PaseoStartup). DaemonStateKnown is $false when the npm
    CLI is installed but its daemon status could not be read (or was skipped).
    NpmStateKnown is false for a broken entry or an inconclusive inventory,
    including a leftover startup entry when npm is unavailable.
.PARAMETER SkipDaemon
    Skips the daemon status query, which starts Node and costs about a second.
.EXAMPLE
    PS C:\> Get-PaseoInstallState
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param(
        [switch]$SkipDaemon
    )

    $config = $_AiToolsInternal.Paseo

    $npmVersion = $null
    $npmShim = $null
    $shortcut = Join-Path ([Environment]::GetFolderPath('Startup')) $config.StartupShortcutName
    $shortcutExists = Test-Path -LiteralPath $shortcut
    # A sign-in shortcut can still launch the npm shim by absolute path
    # even when npm has disappeared from this shell's PATH.
    $npmStateKnown = -not $shortcutExists
    if (Get-Command npm -ErrorAction SilentlyContinue) {
        $inventory = Get-GlobalNpmInventory
        $npmStateKnown = $inventory.Available -and $config.NpmPackage -notin $inventory.Unhealthy
        if ($inventory.Available -and $inventory.Packages.ContainsKey($config.NpmPackage)) {
            $npmVersion = $inventory.Packages[$config.NpmPackage]
            # npm writes its command shims to the global prefix directory on Windows.
            $global:LASTEXITCODE = -1
            # Native warnings can terminate 5.1 callers under Stop.
            $prefixLines = @(& { $ErrorActionPreference = 'Continue'; & npm prefix -g 2>$null })
            $prefix = "$($prefixLines[0])".Trim()
            if ($global:LASTEXITCODE -eq 0 -and $prefix) {
                $candidate = Join-Path $prefix 'paseo.cmd'
                if (Test-Path -LiteralPath $candidate) { $npmShim = $candidate }
            }
        }
        elseif ($inventory.Incomplete) { $npmStateKnown = $false }
    }

    # Apps & Features covers winget, a manual download, and per-user or all-users installs.
    $appInstalled = $false
    foreach ($root in @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )) {
        # Exact: the key named by the product code (with or without braces).
        if ((Test-Path -LiteralPath (Join-Path $root $config.AppProductCode)) -or
            (Test-Path -LiteralPath (Join-Path $root "{$($config.AppProductCode)}"))) {
            $appInstalled = $true
            break
        }
        $entry = Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue |
            ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction SilentlyContinue } |
            Where-Object { $_.PSObject.Properties['DisplayName'] -and "$($_.DisplayName)" -match $config.AppDisplayNamePattern } |
            Select-Object -First 1
        if ($entry) { $appInstalled = $true; break }
    }

    # Without an npm install there is no npm daemon to know about. With one, the
    # state is only known when 'daemon status' answered ("stopped" exits 0 too);
    # callers must not swap or update the package over an unknown daemon.
    $daemonRunning = $false
    $daemonDesktopManaged = $false
    $daemonStateKnown = $npmStateKnown -and -not $npmVersion
    if ($npmShim -and -not $SkipDaemon) {
        $status = Invoke-PaseoCliJson -Shim $npmShim -Arguments @('daemon', 'status')
        # not_ready is transitional. Never infer ownership from a missing
        # field or cast a string such as "false" to a PowerShell boolean.
        # PowerShell also exposes a singleton array's element properties.
        if ($status.ExitCode -eq 0 -and $status.Data -is [System.Management.Automation.PSCustomObject] -and
            $status.Data.localDaemon -is [string] -and
            $status.Data.localDaemon -in @('running', 'stopped') -and
            $status.Data.desktopManaged -is [bool]) {
            $daemonRunning = $status.Data.localDaemon -eq 'running'
            $daemonDesktopManaged = $status.Data.desktopManaged
            $daemonStateKnown = $true
        }
    }

    return [pscustomobject]@{
        NpmStateKnown         = $npmStateKnown
        NpmVersion            = $npmVersion
        NpmShim               = $npmShim
        AppInstalled          = $appInstalled
        DaemonRunning         = $daemonRunning
        DaemonDesktopManaged  = $daemonDesktopManaged
        DaemonStateKnown      = $daemonStateKnown
        StartupShortcut       = $shortcut
        StartupShortcutExists = $shortcutExists
    }
}

function Add-PaseoStartup {
    <#
.SYNOPSIS
    Starts the Paseo npm CLI daemon at sign-in through a shell:startup shortcut.
.DESCRIPTION
    Writes "Paseo daemon.lnk" to the user's Startup folder. The shortcut runs
    'paseo daemon start' through 'conhost.exe --headless', so no console window
    appears; the daemon itself always starts detached and hidden. The entry is
    visible and can be disabled in Task Manager > Startup apps, or removed with
    Remove-PaseoStartup. Only the npm CLI is supported: the desktop app has no
    hidden mode, and a daemon started from its bundled CLI is not managed by the
    app and can block app updates. 'paseo daemon start' needs no first-run setup.
.EXAMPLE
    PS C:\> Add-PaseoStartup
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    $state = Get-PaseoInstallState -SkipDaemon
    if (-not $state.NpmShim) {
        Add-DeferredNote -Message 'Paseo npm CLI (paseo.cmd) not found. No startup entry added. Check the npm install, then retry Add-PaseoStartup.'
        return
    }

    $target = Join-Path $env:SystemRoot 'System32\conhost.exe'
    # conhost is a GUI-subsystem binary, so launching it opens no window, and
    # --headless keeps the console it hosts for paseo.cmd hidden as well.
    $arguments = "--headless `"$($state.NpmShim)`" daemon start"

    $shell = New-Object -ComObject WScript.Shell -ErrorAction Stop
    try {
        if ($state.StartupShortcutExists) {
            $existing = $shell.CreateShortcut($state.StartupShortcut)
            if ($existing.TargetPath -ieq $target -and $existing.Arguments -ceq $arguments) {
                Write-Host "Paseo startup entry already present: $($state.StartupShortcut)" -ForegroundColor DarkGray
                return
            }
        }
        if (-not $PSCmdlet.ShouldProcess($state.StartupShortcut, 'Create Paseo daemon startup shortcut')) { return }

        $link = $shell.CreateShortcut($state.StartupShortcut)
        $link.TargetPath = $target
        $link.Arguments = $arguments
        $link.WorkingDirectory = $env:USERPROFILE
        $link.Description = 'Starts the Paseo daemon (npm CLI) at sign-in. Created by Add-PaseoStartup.'
        $link.Save()
        Write-Host "Paseo daemon will start at sign-in: $($state.StartupShortcut)" -ForegroundColor Green
    }
    finally {
        if ([System.Runtime.InteropServices.Marshal]::IsComObject($shell)) {
            $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        }
    }
}

function Remove-PaseoStartup {
    <#
.SYNOPSIS
    Removes the Paseo daemon startup shortcut written by Add-PaseoStartup.
.DESCRIPTION
    Deletes "Paseo daemon.lnk" from the user's Startup folder. A running daemon
    keeps running; stop it with 'paseo daemon stop'.
.EXAMPLE
    PS C:\> Remove-PaseoStartup
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    $shortcut = Join-Path ([Environment]::GetFolderPath('Startup')) $_AiToolsInternal.Paseo.StartupShortcutName
    if (-not (Test-Path -LiteralPath $shortcut)) {
        Write-Host 'No Paseo startup entry to remove.' -ForegroundColor DarkGray
        return
    }
    if ($PSCmdlet.ShouldProcess($shortcut, 'Remove Paseo daemon startup shortcut')) {
        Remove-Item -LiteralPath $shortcut -Force -ErrorAction Stop
        Write-Host "Removed Paseo startup entry: $shortcut" -ForegroundColor Green
    }
}

function Install-PaseoCli {
    <#
.SYNOPSIS
    Installs the Paseo CLI and daemon from npm and starts the daemon at sign-in.
.DESCRIPTION
    Installs @getpaseo/cli globally with npm (Node.js 22.16 or newer), then
    calls Add-PaseoStartup so the daemon starts at every sign-in. Skips with a
    note when the Paseo desktop app is installed, because the app already
    bundles the daemon and CLI and two installs would share one daemon. Calling
    it again is a no-op once the CLI is installed, so a startup entry removed
    with Remove-PaseoStartup stays removed; updates go through aiu.
    Notes on first-run setup and on Install-PaseoApp print at the end of the
    run (after Install-AiTools' last line when called from it).
.PARAMETER NoStartup
    Installs the CLI without adding the startup entry.
.EXAMPLE
    PS C:\> Install-PaseoCli
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [switch]$NoStartup
    )

    Enter-DeferredNoteScope
    try {
        $config = $_AiToolsInternal.Paseo
        $state = Get-PaseoInstallState -SkipDaemon

        if ($state.AppInstalled) {
            Write-Host 'Paseo desktop app is installed; skipping the Paseo npm CLI.' -ForegroundColor Yellow
            Add-DeferredNote -Message 'Paseo npm CLI skipped: the Paseo desktop app is installed and already bundles the daemon and CLI. To switch to the npm CLI, uninstall the app first, then run Install-PaseoCli.'
            return
        }
        if (-not $state.NpmStateKnown) {
            Add-DeferredNote -Message 'Paseo CLI installation skipped: cannot verify the existing package. Check npm ls -g --depth=0 and retry.'
            return
        }
        if ($state.NpmVersion) {
            Write-Host "Paseo CLI $($state.NpmVersion) is already installed (npm)." -ForegroundColor DarkGray
            return
        }

        if (-not (Get-Command node -ErrorAction SilentlyContinue) -or -not (Get-Command npm -ErrorAction SilentlyContinue)) {
            Write-Host 'Node.js/npm not found; cannot install the Paseo CLI.' -ForegroundColor Red
            return
        }
        $nodeLines = @(& { $ErrorActionPreference = 'Continue'; & node --version 2>$null })
        $nodeText = "$($nodeLines[0])".Trim().TrimStart('v')
        $nodeVersion = $null
        if (-not [version]::TryParse($nodeText, [ref]$nodeVersion) -or $nodeVersion -lt [version]$config.MinimumNodeVersion) {
            Write-Host "Paseo CLI needs Node.js $($config.MinimumNodeVersion) or newer (found '$nodeText'); not installed." -ForegroundColor Red
            return
        }

        if (-not $PSCmdlet.ShouldProcess($config.NpmPackage, 'npm install -g')) { return }
        Write-Host "Installing Paseo CLI via 'npm install -g $($config.NpmPackage)'..." -ForegroundColor Yellow
        # Native exit codes land in the global scope; a local $LASTEXITCODE would shadow them.
        $global:LASTEXITCODE = -1
        # Callers logging with 2>&1 can turn npm warnings into terminating errors on 5.1.
        & { $ErrorActionPreference = 'Continue'; & npm install -g $config.NpmPackage }
        if ($global:LASTEXITCODE) {
            Write-Host "Failed to install the Paseo CLI (npm exit $global:LASTEXITCODE); no startup entry added." -ForegroundColor Red
            return
        }

        # 'paseo daemon start' needs no first-run setup, so the entry is safe right away.
        if (-not $NoStartup) {
            try { Add-PaseoStartup }
            catch { Add-DeferredNote -Message "Could not configure Paseo sign-in startup. Retry Add-PaseoStartup. $($_.Exception.Message)" }
        }

        Add-DeferredNote -Message "Paseo CLI installed. Run 'paseo' once to finish first-run setup (relay, voice, device pairing) and start the daemon now. Manage sign-in startup with Add-PaseoStartup and Remove-PaseoStartup."
        Add-DeferredNote -Message 'Paseo desktop app: run Install-PaseoApp to switch to the full app. It replaces the npm CLI and its startup entry; agents and settings in ~/.paseo carry over.'
    }
    finally {
        Exit-DeferredNoteScope
    }
}

function Install-PaseoApp {
    <#
.SYNOPSIS
    Installs the Paseo desktop app with winget, replacing the Paseo npm CLI.
.DESCRIPTION
    The app bundles the daemon and CLI, so it replaces an npm install: the
    npm-started daemon is stopped, the app is installed (winget Paseo.Paseo),
    and only after that succeeds are the npm CLI and its startup entry removed.
    Defers the switch if it could interrupt an active agent or close terminals.
    If winget fails, a daemon that was running is started again and nothing else
    changes. ~/.paseo (agents, settings, pairing) is shared and kept.
    The app starts its daemon when it opens and, by default, stops it when it
    quits; the closing notes explain the setting that keeps it running.
.PARAMETER UserScope
    Runs winget with --scope user, without UAC elevation prompts. Requires a
    non-elevated session.
.EXAMPLE
    PS C:\> Install-PaseoApp
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [switch]$UserScope
    )

    if ($UserScope -and (Test-IsAdministrator)) {
        throw 'Cannot use -UserScope in an elevated PowerShell session. Run from a standard, non-elevated session.'
    }

    Enter-DeferredNoteScope
    try {
        $config = $_AiToolsInternal.Paseo
        $state = Get-PaseoInstallState

        if (-not $state.NpmStateKnown) {
            Add-DeferredNote -Message 'Paseo app installation skipped: cannot verify the npm CLI. Check npm ls -g --depth=0 and retry.'
            return
        }
        if ($state.AppInstalled -and -not $state.NpmVersion -and -not $state.StartupShortcutExists) {
            Write-Host 'Paseo desktop app is already installed; nothing to do.' -ForegroundColor DarkGray
            return
        }

        $action = if ($state.AppInstalled) { 'Clean up the npm CLI and its startup entry (the app is already installed)' }
                  elseif ($state.NpmVersion) { "Install $($config.WingetPackage) and replace the npm CLI $($state.NpmVersion)" }
                  else { "Install $($config.WingetPackage)" }
        if ($state.NpmVersion -and -not $state.DaemonStateKnown) {
            Write-Host "Could not read the npm Paseo daemon's status, so the npm CLI was not replaced. Check 'paseo daemon status', stop the daemon if it runs, then retry." -ForegroundColor Red
            return
        }
        if (-not $PSCmdlet.ShouldProcess('Paseo', $action)) { return }

        # An npm-started daemon runs from the npm package; stop it before swapping installs.
        $stoppedDaemon = $false
        if ($state.NpmShim -and $state.DaemonRunning -and -not $state.DaemonDesktopManaged) {
            $stoppedDaemon = Stop-PaseoDaemonForChange -Shim $state.NpmShim -Failure 'Paseo app switch deferred'
            if (-not $stoppedDaemon) { return }
        }

        if (-not $state.AppInstalled) {
            Write-Host "Installing the Paseo desktop app via winget ($($config.WingetPackage))..." -ForegroundColor Yellow
            $exitCode = $null
            try {
                $exitCode = if ($UserScope) {
                    Invoke-WingetPackage -Action install -PackageId $config.WingetPackage -UserScope
                } else {
                    Invoke-WingetPackage -Action install -PackageId $config.WingetPackage -Unattended
                }
            }
            finally {
                # Start-Process can throw before winget returns an exit code.
                if ($stoppedDaemon -and $exitCode -ne 0) {
                    $restart = Start-PaseoDaemon -Shim $state.NpmShim
                    if ($restart -eq 0) {
                        Write-Host 'Restarted the npm Paseo daemon.' -ForegroundColor DarkGray
                    }
                    else {
                        Add-DeferredNote -Message "Could not restart the npm Paseo daemon (exit $restart). Run 'paseo daemon start'."
                    }
                }
            }
            if ($exitCode -ne 0) {
                Write-Host "winget failed to install $($config.WingetPackage) (exit $exitCode); the npm CLI was left in place." -ForegroundColor Red
                return
            }
        }

        $removed = @()
        if ($state.StartupShortcutExists) {
            try {
                Remove-PaseoStartup -Confirm:$false
                $removed += 'the Paseo daemon startup entry'
            }
            catch {
                Add-DeferredNote -Message "Could not remove the Paseo startup entry. Retry Remove-PaseoStartup. $($_.Exception.Message)"
            }
        }
        if ($state.NpmVersion) {
            # Native exit codes land in the global scope; a local $LASTEXITCODE would shadow them.
            $global:LASTEXITCODE = -1
            & { $ErrorActionPreference = 'Continue'; & npm uninstall -g $config.NpmPackage }
            if ($global:LASTEXITCODE) {
                Write-Warning "npm uninstall -g $($config.NpmPackage) failed (exit $global:LASTEXITCODE); remove it manually."
            }
            else {
                $removed += "the npm CLI $($config.NpmPackage) $($state.NpmVersion)"
            }
        }

        if ($removed.Count -gt 0) {
            Add-DeferredNote -Message "Paseo desktop app replaced: removed $($removed -join ' and '). ~/.paseo (agents, settings, pairing) was kept."
        }
        Add-DeferredNote -Message 'Paseo app daemon: it starts when the app opens and stops when the app quits. To keep it running until reboot, enable Settings > Keep daemon running after quit in the app.'
        Add-DeferredNote -Message "Paseo CLI in terminals: enable the CLI install in the app, then add $(Join-Path $env:USERPROFILE '.local\bin') to the user PATH (the app does not change PATH on Windows)."
        Add-DeferredNote -Message "Back to the npm CLI: uninstall the app, then run Install-PaseoCli. Keeping both is not recommended: two 'paseo' commands compete on PATH, a daemon started by npm is not managed by the app (app updates do not replace it), and both must be updated together."
    }
    finally {
        Exit-DeferredNoteScope
    }
}

function Invoke-PaseoPreUpgrade {
    <#
.SYNOPSIS
    aiu pre-upgrade hook for @getpaseo/cli: stops the npm daemon unless agents are busy.
.DESCRIPTION
    Returns an object with Proceed (allow the npm update) and Restart (start the
    daemon again afterwards). The update is vetoed, with a note, only when it
    would cut work off: an agent is mid-turn (status running or initializing),
    the agent list cannot be read, or the daemon status itself is unknown. Idle
    agents keep their saved conversation and continue on the next prompt. The
    daemon is stopped with --keep-terminals so terminal tabs survive, as in
    Paseo's own npm self-update, which reinstalls the package while the
    terminal worker keeps running. A plain stop on older versions is allowed
    only when the terminal list is confirmed empty.
    A daemon managed by the desktop app does not run from the npm package and
    is left alone.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param()

    $state = Get-PaseoInstallState
    # aiu already saw the package installed. A missing shim on the second
    # inventory read cannot establish that the daemon is stopped.
    if (-not $state.NpmShim -or -not $state.DaemonStateKnown) {
        Add-DeferredNote -Message "Paseo CLI not updated: could not read the daemon status, so it might be running. Check 'paseo daemon status' and rerun aiu."
        return [pscustomobject]@{ Proceed = $false; Restart = $false; Shim = $state.NpmShim }
    }
    if (-not $state.DaemonRunning -or $state.DaemonDesktopManaged) {
        return [pscustomobject]@{ Proceed = $true; Restart = $false; Shim = $state.NpmShim }
    }

    $stopped = Stop-PaseoDaemonForChange -Shim $state.NpmShim -Failure 'Paseo CLI not updated'
    return [pscustomobject]@{ Proceed = $stopped; Restart = $stopped; Shim = $state.NpmShim }
}

function Stop-PaseoDaemonForChange {
    <#
.SYNOPSIS
    Stops an npm daemon for an upgrade or desktop switch without interrupting work.
.OUTPUTS
    Boolean. False defers the change and queues the reason for the caller.
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Shim,
        [Parameter(Mandatory = $true)][string]$Failure
    )

    # -g: every workspace; -a: archived and background agents as well.
    $list = Invoke-PaseoCliJson -Shim $Shim -Arguments @('ls', '-g', '-a')
    $known = $list.ExitCode -eq 0 -and $list.Data -is [array]
    foreach ($agent in $list.Data) {
        # Paseo's full lifecycle set (protocol AGENT_LIFECYCLE_STATUSES). 'closed'
        # is a persisted agent with no live runtime, which 'ls -a' lists; an
        # unknown future status still defers the update.
        if ($agent -isnot [System.Management.Automation.PSCustomObject] -or
            $agent.status -isnot [string] -or $agent.status -notin @('initializing', 'idle', 'running', 'error', 'closed')) {
            $known = $false
            break
        }
    }
    if (-not $known) {
        Add-DeferredNote -Message "${Failure}: could not list agents to check whether any are busy (exit $($list.ExitCode)). Check 'paseo ls' before retrying."
        return $false
    }
    $busy = @($list.Data | Where-Object { $_.status -in @('running', 'initializing') })
    if ($busy.Count -gt 0) {
        $names = ($busy | ForEach-Object { if ($_.name -and $_.name -ne '-') { $_.name } else { $_.shortId } }) -join ', '
        Add-DeferredNote -Message "${Failure}: $($busy.Count) agent(s) busy ($names). Stopping the daemon would interrupt them; retry once they finish."
        return $false
    }

    Write-Host '>>> paseo: stopping the daemon (terminals are kept)...' -ForegroundColor Cyan
    $stop = Invoke-PaseoCliJson -Shim $Shim -Arguments @('daemon', 'stop', '--keep-terminals')
    # A plain stop closes terminals. Only retry for an explicit refusal by
    # an older daemon or a CLI that predates the flag, never on a timeout.
    if ($stop.ExitCode -ne 0 -and
        ($stop.ErrorText -match '"code"\s*:\s*"TERMINALS_KEEP_UNSUPPORTED"' -or
         $stop.ErrorText -match "unknown option ['\x22]?--keep-terminals\b")) {
        $terminals = Invoke-PaseoCliJson -Shim $Shim -Arguments @('terminal', 'ls', '--all')
        if ($terminals.ExitCode -ne 0 -or $terminals.Data -isnot [array] -or $terminals.Data.Count -ne 0) {
            Add-DeferredNote -Message "${Failure}: this Paseo version cannot keep terminals. Save your work and stop the daemon manually before retrying."
            return $false
        }
        $stop = Invoke-PaseoCliJson -Shim $Shim -Arguments @('daemon', 'stop')
    }
    if ($stop.ExitCode -ne 0) {
        Add-DeferredNote -Message "${Failure}: could not confirm the daemon stopped (exit $($stop.ExitCode)). Check 'paseo daemon status' before retrying."
        return $false
    }
    return $true
}

function Invoke-PaseoPostUpgrade {
    <#
.SYNOPSIS
    aiu post-upgrade hook for @getpaseo/cli: starts the daemon the pre-hook stopped.
.PARAMETER PreResult
    The object Invoke-PaseoPreUpgrade returned.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $PreResult
    )

    if (-not $PreResult.Restart) { return }
    $start = Start-PaseoDaemon -Shim $PreResult.Shim
    if ($start -eq 0) {
        Write-Host '>>> paseo: daemon started again.' -ForegroundColor Green
    }
    else {
        Add-DeferredNote -Message "Paseo daemon did not start after the update (exit $start). Run 'paseo daemon start' and check 'paseo daemon status'."
    }
}

function Install-AiTools {
    <#
.SYNOPSIS
    Installs common developer tools, PowerShell modules, and CLIs.

.DESCRIPTION
    Checks for configured PowerShell modules and installs them for the current user
    before processing a curated list of Windows packages via `winget`. Also ensures
    `git` is present, installs global `npm` packages, and bootstraps AI CLIs using
    their supported installers.
    Winget installs accept agreements and request silent operation, except the
    default-scope Git setup wizard. User-scope Git installs remain silent.
    Pass -Customize to interactively remove specific package ids from the pending
    install lists before confirming the run.

    Before installing anything it ensures Win32 long path support
    (LongPathsEnabled) is enabled via Enable-LongPathSupport, which may show a
    UAC prompt. A failure only warns; the installs continue.

    Unless -Auto is supplied, the helper asks once whether to proceed. Press
    Enter or answer Y or Yes to install; any other answer cancels the run.

    Every run also calls Install-PaseoCli: the Paseo CLI daemon is installed from
    npm and started at sign-in (shell:startup), unless the Paseo desktop app is
    installed. Notes from nested installers (first-run setup, Install-PaseoApp)
    print after the final wall-time line.

.PARAMETER Auto
    When supplied, skip the initial confirmation and proceed automatically.

.PARAMETER Customize
    When supplied, offer an interactive pruning pass before the confirmation prompt where
    individual package ids can be removed one by one from the pending install lists
    (PowerShell modules, winget packages, npm globals). Removed ids are skipped by the
    checks and installs alike.
    Composes with -Auto: the pruning prompts still run; only the final Y/N
    confirmation is skipped.

.PARAMETER ExtendedSetup
    When supplied, also installs the extended (non-minimal) package set: heavier tools such as
    FFmpeg, ImageMagick, security scanners, database CLIs, and similar large-scope packages.

.PARAMETER Sdk
    When supplied, also installs language SDK runtimes.

.PARAMETER Dotnet
    When supplied, installs the .NET SDK via the official dotnet-install.ps1 script from dot.net.
    Runs in a separate PowerShell process to avoid the script's exit call ending the current session.

.PARAMETER Docker
    When supplied, installs Docker Desktop via winget.

.PARAMETER Podman
    When supplied, installs Podman via winget. Cannot be used together with -Docker.

.PARAMETER Database
    When supplied, installs database client tools.

.PARAMETER MoreAi
    When supplied, also installs extra AI developer tools (SST.OpenCodeDesktop, Google.Antigravity,
    Google.AntigravityIDE, ZhipuAI.ZCode, MiniMax.MiniMaxCode, Anysphere.Cursor) via winget, extra global
    npm packages (@qwen-code/qwen-code, @moonshot-ai/kimi-code, @deepseek-ai/dsh, gloomberb), and
    the Grok CLI via xAI's installer if not present.

.PARAMETER REA
    When supplied, installs the REA reverse-engineering toolchain: the REA CLI
    (npm package rea-agents), a 64-bit JDK for Ghidra, and the latest published
    Ghidra release extracted under the tools root (C:\Tools by default).
    Sets GHIDRA_INSTALL_DIR, JAVA_HOME and REA_ANALYSIS_PROVIDER for the current
    user. No agent is wired: run 'rea setup' yourself to register the REA MCP server.

.PARAMETER All
    When supplied, enables all optional package groups: extended tools, SDK runtimes, .NET SDK,
    Docker Desktop, database clients, extra AI developer tools and REA. Equivalent to -ExtendedSetup -Sdk -Docker -Database -MoreAi -REA.
    Since Docker and Podman are alternatives, -All selects Docker; use -Podman explicitly if preferred.

.PARAMETER UserScope
    When supplied, restricts winget installs to the current user's profile
    (--scope user), enables unattended/silent switches, suppresses UAC elevation prompts via
    RunAsInvoker, and requires a non-elevated PowerShell session. Win32 long path
    support is only checked and reported, never enabled (no UAC prompt).
    The REA stage skips the machine-only JDK installer.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param(
        [switch]$Auto,
        [switch]$Customize,
        [switch]$ExtendedSetup,
        [switch]$Sdk,
        [switch]$Dotnet,
        [switch]$Docker,
        [switch]$Podman,
        [switch]$Database,
        [switch]$MoreAi,
        [switch]$REA,
        [switch]$All,
        [switch]$UserScope
    )

    # Maintenance: CLIs with a native self-updater need a matching entry in
    # $_AiToolsInternal.UpgradeCommands. npm packages in NpmPackages /
    # MoreAiNpmPackages are picked up by aiu automatically -- no registry edit.

    if ($Docker -and $Podman) {
        throw "Cannot specify both -Docker and -Podman switches simultaneously."
    }
    if ($UserScope -and (Test-IsAdministrator)) {
        throw "Cannot use -UserScope in an elevated PowerShell session. Run from a standard, non-elevated session."
    }

    # -All expands into every optional group; Docker is chosen over Podman since they are alternatives.
    # If -Podman was explicitly passed alongside -All, honour Podman instead of Docker.
    if ($All) {
        $ExtendedSetup = $true
        $Sdk = $true
        if (-not $Podman) { $Docker = $true }
        $Database = $true
        $MoreAi = $true
        $REA = $true
    }

    $powerShellModules = @($_AiToolsInternal.PowerShellModules)
    $wingetPackages = $_AiToolsInternal.WingetPackages
    if ($ExtendedSetup) {
        $wingetPackages += $_AiToolsInternal.ExtendedWingetPackages
    }
    # -Sdk implicitly enables -Dotnet because .NET is part of the SDK runtime stack.
    if ($Sdk) {
        $wingetPackages += $_AiToolsInternal.SdkWingetPackages
        $Dotnet = $true
    }
    if ($Docker) {
        $wingetPackages += $_AiToolsInternal.DockerWingetPackage
    }
    if ($Podman) {
        $wingetPackages += $_AiToolsInternal.PodmanWingetPackage
    }
    if ($Database) {
        $wingetPackages += $_AiToolsInternal.DbWingetPackages
    }
    # Add extra AI tools if MoreAi is requested
    if ($MoreAi) {
        $wingetPackages += $_AiToolsInternal.MoreAiWingetPackages
    }

    $npmPackages = $_AiToolsInternal.NpmPackages
    # Add extra global npm packages if MoreAi is requested
    if ($MoreAi) {
        $npmPackages += $_AiToolsInternal.MoreAiNpmPackages
    }

    $setupLabels = @('standard')
    if ($UserScope) { $setupLabels += 'userscope' }
    if ($ExtendedSetup) { $setupLabels += 'extended' }
    if ($Sdk) { $setupLabels += 'sdk' }
    if ($Dotnet) { $setupLabels += 'dotnet' }
    if ($Docker) { $setupLabels += 'docker' }
    if ($Podman) { $setupLabels += 'podman' }
    if ($Database) { $setupLabels += 'db' }
    if ($MoreAi) { $setupLabels += 'moreai' }
    if ($REA) { $setupLabels += 'rea' }
    if ($All) { $setupLabels = @('all') }
    $setupLabel = $setupLabels -join ', '
    Write-Host "The setup will check/install the following items ($setupLabel):" -ForegroundColor Cyan
    Write-Host "PowerShell modules (total: $($powerShellModules.Count)):" -ForegroundColor Cyan
    $moduleIdx = 0
    foreach ($module in $powerShellModules) {
        $moduleIdx++
        Write-Host " - [$moduleIdx/$($powerShellModules.Count)] $($module.Name) >= $($module.MinimumVersion) ($($module.Scope))"
    }

    Write-Host "Winget packages (total: $($wingetPackages.Count)):" -ForegroundColor Cyan
    $wingetIdx = 0
    foreach ($p in $wingetPackages) {
        $wingetIdx++
        Write-Host " - [$wingetIdx/$($wingetPackages.Count)] $p"
    }

    Write-Host "NPM global packages (installed via npm -g) (total: $($npmPackages.Count)):" -ForegroundColor Cyan
    $npmIdx = 0
    foreach ($np in $npmPackages) {
        $npmIdx++
        Write-Host " - [$npmIdx/$($npmPackages.Count)] $np"
    }

    Write-Host "System settings:" -ForegroundColor Cyan
    $longPathMode = if ($UserScope) { 'check only' } else { 'may prompt UAC' }
    Write-Host " - Win32 long paths (HKLM LongPathsEnabled; $longPathMode)"

    Write-Host "Command-line tools to verify/install:" -ForegroundColor Cyan
    Write-Host " - git (installed via winget if missing)"
    if ($Dotnet) { Write-Host " - .NET SDK (via dotnet-install.ps1)" }

    Write-Host "CLIs to verify:" -ForegroundColor Cyan
    Write-Host " - agy (Antigravity CLI)"
    Write-Host " - claude (Claude CLI)"
    Write-Host " - codex (Codex CLI)"
    Write-Host " - omp (oh-my-pi CLI)"
    Write-Host " - opencode (opencode CLI)"
    if ($MoreAi) {
        Write-Host " - kimi (Kimi Code CLI)"
        Write-Host " - grok (Grok CLI)"
        Write-Host " - herdr-app (Herdr desktop app)"
    }
    Write-Host " - paseo (Paseo CLI daemon via npm, started at sign-in; skipped when the Paseo desktop app is installed)"

    if ($REA) {
        Write-Host "REA reverse-engineering toolchain:" -ForegroundColor Cyan
        Write-Host " - rea (REA CLI via npm: $($_AiToolsInternal.ReaNpmPackage))"
        Write-Host " - Ghidra (latest release resolved at run time, ~$([math]::Round($($_AiToolsInternal.Ghidra.Bytes) / 1MB)) MB -> $($($_AiToolsInternal.Ghidra.Root)))"
        $jdkMode = if ($UserScope) { 'check only' } else { 'machine install if missing' }
        Write-Host " - $($_AiToolsInternal.ReaGhidraJdkWingetPackage) (64-bit JDK prerequisite for Ghidra; $jdkMode)"
    }

    # -Customize offers an interactive pruning pass over the pending install
    # lists (PowerShell modules, winget packages, npm globals) before the
    # confirmation prompt. Ids are matched case-insensitively against each list.
    if ($Customize) {
        while ($true) {
            $entry = Read-Host -Prompt 'Enter a package id to remove from the install lists (press Enter to proceed)'
            if ([string]::IsNullOrWhiteSpace($entry)) { break }

            $modulesBefore = $powerShellModules.Count
            $wingetBefore = $wingetPackages.Count
            $npmBefore = $npmPackages.Count

            # Filters rebind the local copies; $_AiToolsInternal is never mutated.
            $powerShellModules = @($powerShellModules | Where-Object { $_.Name -ine $entry })
            $wingetPackages = @($wingetPackages | Where-Object { $_ -ine $entry })
            $npmPackages = @($npmPackages | Where-Object { $_ -ine $entry })

            if ($powerShellModules.Count -lt $modulesBefore) {
                Write-Host "Removed '$entry' from PowerShell modules ($($powerShellModules.Count) remaining)." -ForegroundColor Yellow
            }
            elseif ($wingetPackages.Count -lt $wingetBefore) {
                Write-Host "Removed '$entry' from winget packages ($($wingetPackages.Count) remaining)." -ForegroundColor Yellow
            }
            elseif ($npmPackages.Count -lt $npmBefore) {
                Write-Host "Removed '$entry' from npm packages ($($npmPackages.Count) remaining)." -ForegroundColor Yellow
            }
            else {
                Write-Host "Package id '$entry' was not found in any install list." -ForegroundColor Red
            }
        }
        Write-Host "Pending lists now: PowerShell modules $($powerShellModules.Count), winget $($wingetPackages.Count), npm $($npmPackages.Count)." -ForegroundColor Cyan
    }

    if (-not $Auto) {
        $choice = Read-Host -Prompt "Proceed with automatic installation of missing items? This will install PowerShell modules and run winget/npm/installers. Continue? (Y/n)"
        if ($null -eq $choice -or $choice.Trim() -notin @('', 'y', 'yes')) {
            Write-Host "Aborting automatic installs. Run Install-AiTools -Auto when ready to continue." -ForegroundColor Yellow
            return
        }
    }

    # Wall-clock timing starts after the confirmation prompt so the time spent
    # answering it is excluded. Stopwatch is monotonic (immune to clock changes).
    $runClock = [System.Diagnostics.Stopwatch]::StartNew()
    $runCompleted = $false

    # Formats the run's elapsed time as hh:mm:ss (hours are not capped at 24).
    function Format-InstallElapsed {
        $elapsed = $runClock.Elapsed
        return ('{0:00}:{1:mm\:ss}' -f [math]::Floor($elapsed.TotalHours), $elapsed)
    }

    # Prints a stage marker with the local time and elapsed time since the start.
    function Write-InstallStage {
        param([string]$Title)
        Write-Host ('[{0} | +{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), (Format-InstallElapsed), $Title) -ForegroundColor DarkCyan
    }

    Write-Host "Install-AiTools started at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')." -ForegroundColor Cyan

    # Nested installers queue their notes here; they print after the wall-time line.
    Enter-DeferredNoteScope

    # try/finally so the wall-time report also prints on every early return,
    # on Ctrl+C, and on a terminating error.
    try {
        Write-InstallStage 'Win32 long paths'
        # Long paths must be on before git/npm/winget unpack deep trees. -UserScope
        # only checks (no UAC); a failure only warns and the installs continue.
        $null = Enable-LongPathSupport -NoElevate:$UserScope

        # Install configured modules before Winget so PowerShell-only setup remains
        # useful on machines where App Installer is absent or unavailable.
        if ($powerShellModules.Count -gt 0) {
            Write-InstallStage 'PowerShell modules'
            Write-Host 'Checking PowerShell modules...' -ForegroundColor Cyan
            # PowerShellGet 1.0.0.1 requires NuGet provider 2.8.5.201 or newer to
            # access NuGet-backed repositories such as PSGallery. This is a shared
            # package-management prerequisite, not a requirement of Pester itself.
            $minimumNuGetVersion = [version]'2.8.5.201'
            $moduleInstallIdx = 0

            foreach ($module in $powerShellModules) {
                $moduleInstallIdx++
                $minimumVersion = [version]$module.MinimumVersion
                $installedModule = Get-Module -ListAvailable -Name $module.Name |
                    Where-Object { $_.Version -ge $minimumVersion } |
                    Sort-Object Version -Descending |
                    Select-Object -First 1

                if ($installedModule) {
                    Write-Host "[$moduleInstallIdx/$($powerShellModules.Count)] installed: $($module.Name) $($installedModule.Version)" -ForegroundColor Green
                    continue
                }

                Write-Host "[$moduleInstallIdx/$($powerShellModules.Count)] Installing $($module.Name) >= $minimumVersion..." -ForegroundColor Cyan

                try {
                    if (-not (Get-Command Install-Module -ErrorAction SilentlyContinue)) {
                        throw 'Install-Module is unavailable. Install PowerShellGet and retry.'
                    }

                    # Older Windows PowerShell defaults may not negotiate the TLS
                    # version required by PowerShell Gallery.
                    [Net.ServicePointManager]::SecurityProtocol =
                        [Net.ServicePointManager]::SecurityProtocol -bor
                        [Net.SecurityProtocolType]::Tls12

                    $nuGetProvider = Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue |
                        Where-Object { $_.Version -ge $minimumNuGetVersion } |
                        Sort-Object Version -Descending |
                        Select-Object -First 1
                    if (-not $nuGetProvider) {
                        Write-Host "Bootstrapping NuGet provider >= $minimumNuGetVersion..." -ForegroundColor Yellow
                        Install-PackageProvider -Name NuGet -MinimumVersion $minimumNuGetVersion `
                            -Scope CurrentUser -Force -Confirm:$false -ErrorAction Stop | Out-Null
                    }

                    $installParameters = @{
                        Name           = $module.Name
                        MinimumVersion = $module.MinimumVersion
                        Repository     = $module.Repository
                        Scope          = $module.Scope
                        Confirm        = $false
                        ErrorAction    = 'Stop'
                    }
                    if ($module.Force) { $installParameters.Force = $true }
                    if ($module.SkipPublisherCheck) { $installParameters.SkipPublisherCheck = $true }
                    Install-Module @installParameters

                    $installedModule = Get-Module -ListAvailable -Name $module.Name |
                        Where-Object { $_.Version -ge $minimumVersion } |
                        Sort-Object Version -Descending |
                        Select-Object -First 1
                    if (-not $installedModule) {
                        throw "$($module.Name) >= $minimumVersion was not discoverable after installation."
                    }

                    Write-Host "Installed $($module.Name) $($installedModule.Version)." -ForegroundColor Green
                }
                catch {
                    Write-Warning "PowerShell module setup failed for $($module.Name): $($_.Exception.Message)"
                }
            }
        }

        Write-InstallStage 'Winget inventory and installs'
        # App Installer exposes winget through the per-user WindowsApps aliases.
        $windowsAppsDir = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps'
        $null = Add-UserPathEntry -Path $windowsAppsDir

        # Ensure winget exists
        if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
            Write-Host "winget not found. Please install 'App Installer' (winget) from Microsoft Store and retry." -ForegroundColor Red
            return
        }
        # Installed is not the same as launchable; this also self-heals a stuck winget server.
        if (-not (Test-WingetRunnable)) {
            Write-Host 'winget is installed but failed to start; resolve the warnings above and retry.' -ForegroundColor Red
            return
        }

        # Winget installs shim executables into this Links directory, but some
        # system images don't include it in the default User PATH.  Ensure it's
        # present so `winget list` results translate to discoverable commands.
        $wingetLinksDir = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links"
        $null = Add-UserPathEntry -Path $wingetLinksDir

        $wingetListOutput = @()
        Write-Host 'Checking Winget package inventory...' -ForegroundColor Cyan
        try {
            # Captured output hides source agreement prompts, so inventory queries
            # must be noninteractive and use only the source managed by this setup.
            $wingetListOutput = @(& winget list --source winget --accept-source-agreements --disable-interactivity 2>&1)
            if ($LASTEXITCODE -ne 0) {
                throw "winget list failed (exit code $LASTEXITCODE): $($wingetListOutput -join [Environment]::NewLine)"
            }
        }
        catch {
            Write-Host "Failed to query winget package inventory: $_" -ForegroundColor Red
            return
        }

        # Matches exact package ID bounded by whitespace. Because winget list was already
        # restricted via --source winget, all rows originate from the winget catalog and
        # the Source column is omitted by winget across all locales.
        function Test-WingetInstalledPackage {
            param(
                [string[]]$Rows,
                [string]$PackageId
            )

            $escapedId = [regex]::Escape($PackageId)
            $pattern = "(?i)(?:^|\s)$escapedId\s+"
            foreach ($row in $Rows) {
                if ($row -match $pattern) {
                    return $true
                }
            }

            return $false
        }

        $missing = @()
        $installed = @()
        $totalWinget = $wingetPackages.Count
        $wingetCheckIdx = 0
        # Enumerate and check install status of each winget package, printing progress
        foreach ($pkg in $wingetPackages) {
            $wingetCheckIdx++
            $isInstalled = Test-WingetInstalledPackage -Rows $wingetListOutput -PackageId $pkg
            if ($isInstalled) {
                Write-Host "[$wingetCheckIdx/$totalWinget] installed:   $pkg" -ForegroundColor Green
                $installed += $pkg
            }
            else {
                Write-Host "[$wingetCheckIdx/$totalWinget] not installed: $pkg" -ForegroundColor Yellow
                $missing += $pkg
            }
        }

        if ($missing.Count -gt 0) {
            Write-Host "Missing winget packages:" -ForegroundColor Yellow
            foreach ($m in $missing) { Write-Host " - $m" }

            Write-Host "Installing missing packages via winget..." -ForegroundColor Cyan
            $totalMissing = $missing.Count
            $wingetInstallIdx = 0
            # Install each missing winget package, printing progress
            foreach ($m in $missing) {
                $wingetInstallIdx++
                $scopeTag = if ($UserScope) { ' [user scope]' } else { '' }
                Write-Host "[$wingetInstallIdx/$totalMissing] Installing $m$scopeTag..." -ForegroundColor Cyan
                try {
                    $exitCode = Invoke-WingetPackage -Action install -PackageId $m -UserScope:$UserScope -Unattended -NoUpgrade
                    $alreadyInstalledCodes = @(-1978335135, -1978335189, -1978334963)
                    $rebootCodes = @(3010, -1978334965)
                    if ($exitCode -eq 0) {
                        $installed += $m
                    }
                    elseif ($exitCode -in $alreadyInstalledCodes) {
                        Write-Host "$m is already installed." -ForegroundColor DarkGray
                        $installed += $m
                    }
                    elseif ($exitCode -in $rebootCodes) {
                        Write-Host "Installed $m (reboot required)." -ForegroundColor Green
                        $installed += $m
                    }
                    else {
                        Write-Host "Winget install failed for $m (exit code $exitCode)." -ForegroundColor Yellow
                    }
                }
                catch { Write-Host "Failed to start winget for $($m): $_" -ForegroundColor Red }
            }

            Write-Host 'Rechecking Winget package inventory...' -ForegroundColor Cyan
            try {
                $wingetListOutput = @(& winget list --source winget --accept-source-agreements --disable-interactivity 2>&1)
                if ($LASTEXITCODE -ne 0) {
                    throw "winget list failed (exit code $LASTEXITCODE): $($wingetListOutput -join [Environment]::NewLine)"
                }
            }
            catch {
                Write-Host "Failed to verify winget package inventory: $_" -ForegroundColor Red
                return
            }
            $stillMissing = $missing | Where-Object { $_ -notin $installed -and -not (Test-WingetInstalledPackage -Rows $wingetListOutput -PackageId $_) }
            if ($stillMissing) {
                Write-Host "The following packages failed to install:" -ForegroundColor Red
                foreach ($m in $stillMissing) { Write-Host " - $m" -ForegroundColor Red }
            }
            else {
                Write-Host "All packages installed successfully." -ForegroundColor Green
            }
        }
        else {
            Write-Host "All winget packages already present." -ForegroundColor Green
        }

        # Ensure Git is present; use an interactive installer unless user scope requires unattended setup.
        if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
            Write-InstallStage 'Git'
            $gitMsg = if ($UserScope) { "git not found. Installing Git with user scope..." } else { "git not found. Launching interactive winget installer for Git..." }
            Write-Host $gitMsg -ForegroundColor Yellow
            try {
                $null = Invoke-WingetPackage -Action install -PackageId $($_AiToolsInternal.GitWingetPackage) -UserScope:$UserScope -Interactive:(-not $UserScope)
            }
            catch { Write-Host "Failed to start winget for Git: $_" -ForegroundColor Red }
        }

        # Install .NET SDK via official install script (https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-install-script)
        if ($Dotnet) {
            Write-InstallStage '.NET SDK'
            Write-Host "Installing .NET SDK via dotnet-install.ps1..." -ForegroundColor Cyan
            # dotnet-install.ps1 calls exit internally, so it must run in a child process.
            # Forcing TLS 1.2 ensures the download succeeds on older Windows 10 builds.
            & powershell -NoProfile -ExecutionPolicy Unrestricted -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; &([scriptblock]::Create((Invoke-WebRequest -UseBasicParsing 'https://dot.net/v1/dotnet-install.ps1')))"
            Write-Host ".NET SDK install script completed." -ForegroundColor Green
        }

        # Keep npm defaults grouped here so additional setup can be added later.
        function Set-NpmConfiguration {
            # On 5.1 redirected npm warnings must not abort the remaining installers.
            $ErrorActionPreference = 'Continue'
            & npm config set fund false
        }

        # Install global npm packages if npm available
        if (Get-Command npm -ErrorAction SilentlyContinue) {
            Write-InstallStage 'npm global packages'
            # Never persist diagnostics from a failed or ambiguous prefix lookup.
            $global:LASTEXITCODE = -1
            $prefixLines = @(& { $ErrorActionPreference = 'Continue'; & npm prefix -g 2>$null })
            $npmPrefix = "$($prefixLines[0])".Trim()
            if ($global:LASTEXITCODE -eq 0 -and $prefixLines.Count -eq 1 -and
                $npmPrefix -match '^(?:[a-z]:[\\/]|\\\\)' -and -not $npmPrefix.Contains(';')) {
                $null = Add-UserPathEntry -Path $npmPrefix
            }
            else {
                Write-Warning 'Could not determine a single global npm prefix; not adding it to PATH.'
            }

            Set-NpmConfiguration
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "npm funding configuration failed with exit code $LASTEXITCODE; continuing."
            }

            $inventory = Get-GlobalNpmInventory
            $totalNpm = $npmPackages.Count
            $npmCheckIdx = 0
            $missingNpmPackages = @()
            foreach ($np in $npmPackages) {
                $npmCheckIdx++
                if ($inventory.Available -and $inventory.Packages.ContainsKey($np)) {
                    Write-Host "[$npmCheckIdx/$totalNpm] installed:   $np $($inventory.Packages[$np])" -ForegroundColor Green
                }
                else {
                    Write-Host "[$npmCheckIdx/$totalNpm] not installed: $np" -ForegroundColor Yellow
                    $missingNpmPackages += $np
                }
            }

            if ($missingNpmPackages.Count -eq 0) {
                Write-Host "All selected global npm packages are already installed." -ForegroundColor Green
            }
            else {
                $npmArgs = @('install', '-g') + $missingNpmPackages
                Write-Host "Installing missing npm packages: $($missingNpmPackages -join ', ')" -ForegroundColor Cyan
                & { $ErrorActionPreference = 'Continue'; & npm @npmArgs }
                $npmInstallExitCode = $LASTEXITCODE
                if ($npmInstallExitCode -ne 0) {
                    Write-Warning "npm install failed with exit code $npmInstallExitCode for: $($missingNpmPackages -join ', ')"
                }

                $refreshedInventory = Get-GlobalNpmInventory
                if ($refreshedInventory.Available) {
                    $stillMissing = @($missingNpmPackages | Where-Object { -not $refreshedInventory.Packages.ContainsKey($_) })
                    if ($stillMissing.Count -gt 0) {
                        Write-Warning "The following global npm packages remain missing or invalid: $($stillMissing -join ', ')"
                    }
                    elseif ($npmInstallExitCode -eq 0) {
                        Write-Host "All missing global npm packages installed successfully." -ForegroundColor Green
                    }
                }
            }
        }
        else {
            Write-Host "npm not found - aborting Install-AiTools. Please inspect your Node/npm installation and re-run." -ForegroundColor Red
            return
        }

        Write-InstallStage 'CLIs and AI tool settings'
        Write-Host "CLIs to verify:" -ForegroundColor Cyan
        Write-Host " - agy (Antigravity CLI)"
        Write-Host " - claude (Claude CLI)"
        Write-Host " - codex (Codex CLI)"
        Write-Host " - omp (oh-my-pi CLI)"
        Write-Host " - opencode (opencode CLI)"
        if ($MoreAi) {
            Write-Host " - kimi (Kimi Code CLI)"
            Write-Host " - grok (Grok CLI)"
            Write-Host " - herdr-app (Herdr desktop app)"
        }
        Write-Host " - paseo (Paseo CLI daemon via npm)"
        # Install Antigravity and Claude CLIs using their recommended installers
        Write-Host "Verifying CLIs and Configuring AI tool settings..." -ForegroundColor Cyan

        if (-not (Get-Command agy -ErrorAction SilentlyContinue)) {
            Write-Host "agy CLI not found; installing via $($_AiToolsInternal.Urls.AgyCli)..." -ForegroundColor Yellow
            try { & powershell -NoProfile -Command "iex (irm '$($_AiToolsInternal.Urls.AgyCli)')" } catch { Write-Host "Failed to install agy: $_" -ForegroundColor Red }
        } else {
            # If agy is present, ensure it's configured with the default settings
            Install-AgySettings
        }

        if (-not (Get-Command claude -ErrorAction SilentlyContinue)) {
            Write-Host "claude CLI not found; installing via Install-ClaudeCode..." -ForegroundColor Yellow
            try { Install-ClaudeCode } catch { Write-Host "Failed to install claude: $_" -ForegroundColor Red }
            # The claude installer places the binary in ~/.local/bin; ensure it's on the user PATH.
            $claudeBin = Join-Path $env:USERPROFILE '.local\bin'
            $null = Add-UserPathEntry -Path $claudeBin
        } else {
            # If claude is present, ensure it's configured with the default settings
            Install-ClaudeGlobalSettings
        }

        if (-not (Get-Command codex -ErrorAction SilentlyContinue)) {
            Write-Host "codex CLI not found; installing via $($_AiToolsInternal.Urls.CodexCli)..." -ForegroundColor Yellow
            # Run the official installer in a child process. When Windows refuses a junction in the
            # install path ("untrusted mount point", Win32 error 448 ERROR_UNTRUSTED_MOUNT_POINT),
            # the child exits with 448 so we can fall back to the npm package instead.
            $codexScript = @'
try { irm '__URL__' | iex } catch {
    $e = $_.Exception
    while ($e) {
        if (($e -is [System.ComponentModel.Win32Exception] -and $e.NativeErrorCode -eq 448) -or $e.Message -match 'untrusted mount point') {
            Write-Host $_ -ForegroundColor Red
            exit 448
        }
        $e = $e.InnerException
    }
    throw
}
'@ -replace '__URL__', $_AiToolsInternal.Urls.CodexCli
            try {
                $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($codexScript))
                & powershell -NoProfile -ExecutionPolicy ByPass -EncodedCommand $encoded
                if ($LASTEXITCODE -eq 448) {
                    Write-Host "codex installer hit an untrusted mount point; falling back to 'npm install -g @openai/codex'..." -ForegroundColor Yellow
                    & { $ErrorActionPreference = 'Continue'; & npm install -g '@openai/codex' }
                    if ($LASTEXITCODE -ne 0) { Write-Warning "Failed to install @openai/codex with npm exit code $LASTEXITCODE." }
                } elseif ($LASTEXITCODE -ne 0) {
                    Write-Host "Failed to install codex: installer exited with code $LASTEXITCODE" -ForegroundColor Red
                }
            } catch { Write-Host "Failed to install codex: $_" -ForegroundColor Red }
        } else {
            # If codex is present, ensure it's configured with the default settings
            Install-CodexSettings
        }

        # If omp is present (installed via npm package @oh-my-pi/pi-coding-agent), ensure it's configured with the default settings
        if (Get-Command omp -ErrorAction SilentlyContinue) {
            $ompArgs = if ($Auto) { @{ SkipDownload = $true; NoPrompt = $true } } else { @{} }
            Install-OmpSettings @ompArgs
        }

        # Install opencode via npm (@opencode/cli, not winget) so the package is managed by npm
        # and the native `opencode upgrade` command works as upstream intended.
        if (-not (Get-Command opencode -ErrorAction SilentlyContinue)) {
            Write-Host "opencode CLI not found; installing via 'npm install -g @opencode/cli'..." -ForegroundColor Yellow
            & { $ErrorActionPreference = 'Continue'; & npm install -g '@opencode/cli' }
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Failed to install @opencode/cli with npm exit code $LASTEXITCODE."
            }
        }

        # Install/refresh the oc-advisor plugin when the opencode CLI is available.
        # A plugin failure must not abort the rest of the setup run.
        if (Get-Command opencode -ErrorAction SilentlyContinue) {
            try {
                Install-OpenCodeSettings
            }
            catch {
                Write-Warning "oc-advisor plugin installation failed: $($_.Exception.Message)"
            }
        }

        # Configure Qwen Code, Kimi Code, and Grok when MoreAi is requested. Qwen and Kimi
        # ship as npm packages installed by the global npm stage above; Grok comes from
        # xAI's own installer (Install-GrokCli) and is installed before its settings.
        if ($MoreAi) {
            Install-QwenSettings
            Install-KimiSettings
            Install-GrokCli
            Install-GrokSettings
        }

        # Herdr installs and updates itself; keep this install-only so aiu does not
        # own an updater that upstream may change (background update on next launch).
        if ($MoreAi) {
            Install-HerdrApp
        }

        # Paseo defaults to the npm CLI daemon; Install-PaseoCli skips (with a
        # note) when the desktop app is installed, and its notes about first-run
        # setup and Install-PaseoApp print after this run's wall-time line.
        try {
            Install-PaseoCli
        }
        catch {
            Write-Warning "Paseo CLI installation failed: $($_.Exception.Message)"
        }

        # Install the REA reverse-engineering toolchain (REA CLI + Ghidra) on request.
        if ($REA) {
            Write-InstallStage 'REA toolchain'
            Install-ReaToolchain -UserScope:$UserScope
        }

        # Create a docker.bat shim so tools that hardcode `docker` commands
        # (compose files, scripts) transparently route through podman.
        if ($Podman) {
            Write-InstallStage 'Podman aliases'
            Write-Host "Configuring Podman aliases..." -ForegroundColor Cyan
            $wingetLinksDir = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links"
            if (-not (Test-Path -LiteralPath $wingetLinksDir)) {
                $null = New-Item -ItemType Directory -Path $wingetLinksDir -Force -Verbose
            }
            $dockerBat = Join-Path $wingetLinksDir "docker.bat"
            "@echo off`r`npodman %*" | Out-File -FilePath $dockerBat -Encoding ascii
            Write-Host "Created docker alias (docker.bat) for podman in Winget Links directory." -ForegroundColor Green
        }

        Write-Host "Install-AiTools finished. You may need to restart PowerShell to pick up new PATH or env changes." -ForegroundColor Green
        $runCompleted = $true
    }
    finally {
        $runClock.Stop()
        $outcome = if ($runCompleted) { 'completed' } else { 'stopped early' }
        Write-Host ('Install-AiTools {0} at {1}; wall time {2}.' -f $outcome, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), (Format-InstallElapsed)) -ForegroundColor Cyan
        Exit-DeferredNoteScope
    }
}

function Set-AiApiKeysCS {
    <#
    .SYNOPSIS
        Interactive helper to view and set AI provider API keys in Windows Credential Manager.

    .DESCRIPTION
        Checks for existing values of AI API keys in the Windows Credential Manager (PasswordVault).
        Presents a summary and prompts the user to enter missing keys (or optionally overwrite existing ones).
        Values are securely saved using Windows Credential Manager (DPAPI-encrypted), keeping plaintext
        credentials out of your registry. Saving QWEN_TOKEN_PLAN_API_KEY also saves the same value as
        BAILIAN_TOKEN_PLAN_API_KEY without an additional prompt. OpenCode Go uses its own
        OPENCODE_GO_API_KEY credential; the shared OPENCODE_API_KEY is not changed.

    .PARAMETER Force
        When supplied, prompt to overwrite existing keys instead of skipping them.

    .NOTES
        Author: jjw(@thejjw)
        Last Edit: 2026-08
    #>
    [CmdletBinding()]
    param(
        [switch]$Force
    )

    # WinRT PasswordVault is per-user and DPAPI-encrypted at rest -- no plaintext
    # credentials in the registry. The explicit type load is required for both
    # Windows PowerShell 5.1 and PowerShell 7+ on Windows.
    [void][Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType=WindowsRuntime]
    $vault = New-Object Windows.Security.Credentials.PasswordVault
    $names = $_AiKeysInternal.Names
    $userName = $_AiKeysInternal.UserName

    # Retrieve a stored key's plaintext value from vault
    function Get-StoredKey($n) {
        try {
            $cred = $vault.Retrieve($n, $userName)
            $cred.RetrievePassword()
            return $cred.Password
        }
        catch {
            return $null
        }
    }

    # Format the masked key display status
    function MaskValue($v) {
        if (-not $v) { return '<missing>' }
        return "<secured in Credential Manager, length=$($v.Length)>"
    }

    Write-Host "Checking existing keys in Windows Credential Manager:" -ForegroundColor Cyan
    $found = @{}
    foreach ($n in $names) {
        $v = Get-StoredKey $n
        $found[$n] = $v
        Write-Host " - $($n) : $(MaskValue $v)"
    }

    # Show aliases too, so a missing alias is visible instead of silently desynced.
    foreach ($alias in @($_AiKeysInternal.Aliases)) {
        $found[$alias.Alias] = Get-StoredKey $alias.Alias
        Write-Host " - $($alias.Alias) : $(MaskValue $found[$alias.Alias]) (alias of $($alias.Source))"
    }

    Write-Host ""
    Write-Host "You can press Enter to skip setting a key. To keep an existing value, leave it blank when prompted." -ForegroundColor Yellow

    foreach ($n in $names) {
        $current = $found[$n]
        if ($current -and -not $Force) {
            # Backfill a missing alias from the stored source value so a key set
            # before the alias existed gets repaired without prompting (aliases
            # are otherwise only written as a side effect of saving the source).
            foreach ($alias in @($_AiKeysInternal.Aliases | Where-Object { $_.Source -eq $n })) {
                if (-not $found[$alias.Alias]) {
                    try {
                        $aliasCred = New-Object Windows.Security.Credentials.PasswordCredential($alias.Alias, $userName, $current)
                        $vault.Add($aliasCred)
                        Write-Host "Backfilled $($alias.Alias) from existing $n." -ForegroundColor Cyan
                    }
                    catch {
                        Write-Host "Failed to backfill $($alias.Alias): $_" -ForegroundColor Red
                    }
                }
            }
            Write-Host "Skipping $n (already set in vault). Use -Force to overwrite." -ForegroundColor DarkGray
            continue
        }

        if ($current -and $Force) {
            $resp = Read-Host -Prompt "$n already set in vault. Overwrite? (y/N)"
            if ($resp -notin @('y', 'Y')) { Write-Host "Keeping existing $n." -ForegroundColor DarkGray; continue }
        }

        # Read hidden input as SecureString. Skip if empty.
        $secure = Read-Host -AsSecureString -Prompt "Enter value for $n (input hidden, blank to skip)"
        if ($null -eq $secure -or -not ($secure -is [System.Security.SecureString]) -or $secure.Length -eq 0) {
            Write-Host "Skipped $n." -ForegroundColor DarkGray
            continue
        }

        $ptr = [IntPtr]::Zero
        try {
            $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringAuto($ptr)

            # Store inside the vault
            $newCred = New-Object Windows.Security.Credentials.PasswordCredential($n, $userName, $plain)
            $vault.Add($newCred)
            Write-Host "Successfully saved $n to Windows Credential Manager." -ForegroundColor Green

            # Aliases ride along with their source key instead of being prompted for.
            foreach ($alias in @($_AiKeysInternal.Aliases | Where-Object { $_.Source -eq $n })) {
                try {
                    $aliasCred = New-Object Windows.Security.Credentials.PasswordCredential($alias.Alias, $userName, $plain)
                    $vault.Add($aliasCred)
                    Write-Host "Duplicated $n to $($alias.Alias) in Windows Credential Manager." -ForegroundColor Cyan
                }
                catch {
                    Write-Host "Failed to duplicate $n to $($alias.Alias): $_" -ForegroundColor Red
                }
            }
        }
        catch {
            Write-Host "Failed to save secure input for $($n): $_" -ForegroundColor Red
            continue
        }
        finally {
            if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
        }
    }

    Write-Host ""
    Write-Host "Done! Run 'Load-AiApiKeysFromCS' to load these into your current terminal process." -ForegroundColor Cyan
}

function Load-AiApiKeysFromCS {
    <#
    .SYNOPSIS
        Loads secure API keys from Windows Credential Manager into the current process environment.

    .DESCRIPTION
        Retrieves saved credentials from the Windows PasswordVault and registers them as
        session-level (Process) environment variables. This makes them immediately available
        to all CLI tools, scripts, and processes run from this PowerShell terminal (e.g. claude, python, etc.),
        without saving them as plaintext in registry variables.

    .PARAMETER Quiet
        When supplied, skips detailed output and only prints a short status message.

    .NOTES
        Author: jjw(@thejjw)
        Last Edit: 2026-08
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseApprovedVerbs', '')]
    [CmdletBinding()]
    param(
        [switch]$Quiet
    )
    [void][Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType=WindowsRuntime]
    $vault = New-Object Windows.Security.Credentials.PasswordVault
    $names = @($_AiKeysInternal.Names) + @($_AiKeysInternal.Aliases | ForEach-Object { $_.Alias })
    $userName = $_AiKeysInternal.UserName

    $loadedCount = 0
    foreach ($n in $names) {
        try {
            $cred = $vault.Retrieve($n, $userName)
            $cred.RetrievePassword()
            $envKey = $cred.Password
            if ($envKey) {
                [Environment]::SetEnvironmentVariable($n, $envKey, 'Process')
                $loadedCount++
            }
        }
        catch {
            # Silent skip if credential is not in vault
        }
    }
    if ($loadedCount -gt 0) {
        if ($Quiet) {
            Write-Host "Credential storage load completed." -ForegroundColor Green
        } else {
            Write-Host "Loaded $loadedCount API key(s) from Windows Credential Manager into session environment." -ForegroundColor Green
        }
    } else {
        Write-Host "No saved API keys found in Windows Credential Manager." -ForegroundColor DarkGray
    }
}

function Remove-AiApiKeysFromCS {
    <#
    .SYNOPSIS
        Removes the profile's API keys from Windows Credential Manager and the current process.

    .DESCRIPTION
        Removes every credential grouped under the api-key username in Windows PasswordVault.
        Also clears the corresponding current-process environment variable for each grouped
        credential resource. User- and Machine-scope variables are not changed.

    .EXAMPLE
        Remove-AiApiKeysFromCS -WhatIf

    .EXAMPLE
        Remove-AiApiKeysFromCS -Confirm:$false

    .EXAMPLE
        Remove-AiApiKeysFromCS -Verbose

    .NOTES
        Author: jjw(@thejjw)
        Last Edit: 2026-08
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param()

    $target = "Windows Credential Manager entries grouped as '$($_AiKeysInternal.UserName)' and matching process variables"
    if (-not $PSCmdlet.ShouldProcess($target, 'Remove AI API keys')) {
        return
    }

    [void][Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType=WindowsRuntime]
    $vault = New-Object Windows.Security.Credentials.PasswordVault
    try {
        # RetrieveAll returns a stable snapshot, so removing entries while iterating is safe.
        $credentials = @($vault.RetrieveAll() | Where-Object { $_.UserName -eq $_AiKeysInternal.UserName })
    }
    catch {
        Write-Error "Failed to enumerate Windows Credential Manager: $_"
        return
    }

    $names = @($credentials.Resource | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique)

    $removedCount = 0
    $failureCount = 0
    foreach ($credential in $credentials) {
        try {
            $vault.Remove($credential)
            $removedCount++
            Write-Verbose "Scrubbed credential: $($credential.Resource)"
        }
        catch {
            $failureCount++
            Write-Error "Failed to remove credential '$($credential.Resource)': $_" -ErrorAction Continue
        }
    }

    $clearedCount = 0
    foreach ($name in $names) {
        try {
            if ($null -ne [Environment]::GetEnvironmentVariable($name, 'Process')) {
                [Environment]::SetEnvironmentVariable($name, $null, 'Process')
                $clearedCount++
            }
        }
        catch {
            $failureCount++
            Write-Error "Failed to clear process variable '$name': $_" -ErrorAction Continue
        }
    }

    $message = "Scrubbed $removedCount credential(s) from the $($_AiKeysInternal.UserName) group and cleared $clearedCount process variable(s)."
    Write-Host $message -ForegroundColor Green
    if ($failureCount -gt 0) {
        Write-Warning "$failureCount operation(s) failed."
    }
}

# https://code.claude.com/docs/en/model-config#special-model-behavior
# default model setting
# The behavior of default depends on your account type:
# Pro, Max, Team, Enterprise, and Anthropic API: defaults to Opus 5.5
# Claude Platform on AWS, Amazon Bedrock, and Google Cloud's Agent Platform: defaults to Opus 5.5
# Microsoft Foundry: defaults to Sonnet 4.5
# (Before v2.1.280: Sonnet 5 on Pro/Team Standard, Opus 5 on Max/Team Premium/Enterprise/API.)
# opusplan model setting
# The opusplan model alias provides an automated hybrid approach:
# In plan mode - Uses opus for complex reasoning and architecture decisions
# In execution mode - Automatically switches to sonnet for code generation and implementation
# This gives you the best of both worlds: Opus's superior reasoning for planning, and Sonnet's efficiency for execution.
# The plan-mode Opus phase uses the same context window as the opus model setting.
# When opus and sonnet resolve to models that run with the 1M context window by default (as the
# current models do on the Anthropic API), both phases run with it.
# To force 1M context for both phases where they don't, set the model to opusplan[1m] (via /model requires v2.1.265 or later).
# For a hybrid approach where Claude decides mid-task when to consult a second model rather than switching at the plan boundary, see the advisor tool.
# https://code.claude.com/docs/en/advisor
# The advisor tool lets Claude consult a second, typically stronger model at key moments during a task, such as before committing to an approach, when stuck on a recurring error, 
# or before declaring a task complete. The advisor receives the full conversation, including every tool call and result, and returns guidance that Claude applies before continuing.
# Pairing	When to use
# Sonnet main + Opus advisor	Sonnet handles routine work and escalates planning, ambiguous failures, and completion checks to Opus
# Sonnet main + Fable advisor	Fable 5.1 guidance at decision points without running Fable 5.1 throughout. Requires v2.1.257 or later and Fable access
# Haiku main + Opus advisor	Lowest-cost main model with strong planning. Expect higher cost than Haiku alone but lower than switching the main model to Sonnet or Opus
# Opus main + Opus advisor	A second Opus reviews the first. Useful for high-stakes tasks where an independent check matters more than cost
# Fable main + Fable advisor	Highest-capability pairing when Fable is available. Fable is a higher tier than Opus and Sonnet, so it is the only accepted advisor for a Fable main model (a Fable 5.1 main accepts only a Fable 5.1 advisor)
# Sonnet main + Sonnet advisor	A lower-cost second opinion for catching routine oversights
# Claude decides when to call the advisor. It tends to consult before committing to an approach, when an error keeps recurring, and before declaring a task done, but the timing is model-driven rather than rule-based.
# Claude calls the advisor at decision points rather than on every turn, so pairing a faster main model with a stronger advisor typically costs less than running the stronger model throughout. Advisor usage counts toward the session totals shown by /usage.

function ccd {
    <#
.SYNOPSIS
Shorthand for running claude with the --dangerously-skip-permissions flag.

.DESCRIPTION
Equivalent of the bash alias: alias ccd='claude --dangerously-skip-permissions'
Checks whether the claude CLI is installed before invoking it.

.EXAMPLE
ccd

Runs Claude Code with permissions skipped.

.EXAMPLE
ccd --model claude-opus

Runs Claude Code with a specific model and permissions skipped.

.NOTES
Author: jjw(@thejjw)
Last Edit: 2026-09
#>
    if (-not (Get-Command claude -ErrorAction SilentlyContinue)) {
        Write-Host 'claude CLI not found.' -ForegroundColor Red
        Write-Host 'Install via: irm https://claude.ai/install.ps1 | iex' -ForegroundColor Yellow
        Write-Host 'Or visit:    https://claude.com/product/claude-code' -ForegroundColor Yellow
        return
    }
    claude --dangerously-skip-permissions @args
}

function agyd {
    <#
.SYNOPSIS
    Launches agy with permissions skipped.

.DESCRIPTION
    Forwards all arguments to agy and appends --dangerously-skip-permissions.
    Checks whether the agy CLI is installed before invoking it.

.EXAMPLE
    agyd

.EXAMPLE
    agyd "Summarize the changed files"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-05
#>
    if (-not (Get-Command agy -ErrorAction SilentlyContinue)) {
        Write-Host 'agy CLI not found.' -ForegroundColor Red
        Write-Host 'Install via: irm https://antigravity.google/cli/install.ps1 | iex' -ForegroundColor Yellow
        Write-Host 'Or visit:    https://antigravity.google' -ForegroundColor Yellow
        return
    }
    agy --dangerously-skip-permissions @args
}

function Test-AnthropicApi {
    <#
.SYNOPSIS
    Tests connectivity to an Anthropic-compatible API endpoint.

.DESCRIPTION
    Sends a minimal chat-completion request to the specified Anthropic Messages API
    endpoint and reports whether the API key, URL, and model combination is working.
    Useful for verifying credentials and endpoint reachability before integrating
    with tools or scripts.

.PARAMETER ApiKey
    The API key used for authentication (sent as x-api-key header).

.PARAMETER ApiUrl
    The base URL of the Anthropic-compatible API (e.g. "https://api.anthropic.com"
    or "https://api.z.ai/api/anthropic").

.PARAMETER Model
    The model identifier to use for the test request (e.g. "claude-sonnet-5").

.EXAMPLE
    Test-AnthropicApi -ApiKey $env:ANTHROPIC_API_KEY -ApiUrl "https://api.anthropic.com" -Model "claude-sonnet-5"

.EXAMPLE
    Test-AnthropicApi $env:SOME_AUTH_TOKEN "https://api.z.ai/api/anthropic" "glm-5.1"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-09
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string]$ApiKey,

        [Parameter(Mandatory, Position = 1)]
        [string]$ApiUrl,

        [Parameter(Mandatory, Position = 2)]
        [string]$Model
    )

    Write-Host "Testing API connectivity..."
    Write-Host "URL: $ApiUrl"
    Write-Host "Model: $Model"
    Write-Host ("-" * 40)

    $headers = @{
        "x-api-key"         = $ApiKey
        "Content-Type"      = "application/json"
        "anthropic-version" = "2023-06-01"
    }

    $body = @{
        model      = $Model
        max_tokens = 100
        messages   = @(
            @{
                role    = "user"
                content = "Say 'API is working'"
            }
        )
    } | ConvertTo-Json -Depth 10

    try {
        $response = Invoke-WebRequest2 -Uri "$ApiUrl/v1/messages" `
            -Method POST `
            -Headers $headers `
            -Body $body `
            -TimeoutSec 30 `
            -UseBasicParsing

        Write-Host "Status Code: $($response.StatusCode)"

        if ($response.StatusCode -eq 200) {
            $data = $response.Content | ConvertFrom-Json
            Write-Host "[OK] API is responding!"
            if ($data.content -and $data.content.Count -gt 0) {
                Write-Host "Response: $($data.content[0].text)"
            }
        }
    }
    catch {
        Write-Host "[ERROR] $($_.Exception.Message)"
        if ($_.Exception.Response) {
            $errorBody = $_.Exception.Response.GetResponseStream()
            $reader = New-Object System.IO.StreamReader($errorBody)
            $errorText = $reader.ReadToEnd()
            Write-Host $errorText
        }
    }
}

function Test-OpenAiApi {
    <#
.SYNOPSIS
    Tests connectivity to an OpenAI-compatible API endpoint.

.DESCRIPTION
    Sends a minimal chat-completion request to the specified OpenAI Chat Completions
    API endpoint and reports whether the API key, URL, and model combination is working.
    Useful for verifying credentials and endpoint reachability before integrating
    with tools or scripts.

.PARAMETER ApiKey
    The API key used for authentication (sent as Bearer token in Authorization header).

.PARAMETER ApiUrl
    The base URL of the OpenAI-compatible API (e.g. "https://api.openai.com/v1"
    or "https://api.deepseek.com/v1").

.PARAMETER Model
    The model identifier to use for the test request (e.g. "gpt-6-luna", "deepseek-chat").

.EXAMPLE
    Test-OpenAiApi -ApiKey $env:OPENAI_API_KEY -ApiUrl "https://api.openai.com/v1" -Model "gpt-6-luna"

.EXAMPLE
    Test-OpenAiApi $env:DEEPSEEK_API_KEY "https://api.deepseek.com/v1" "deepseek-chat"

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-09
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [string]$ApiKey,

        [Parameter(Mandatory, Position = 1)]
        [string]$ApiUrl,

        [Parameter(Mandatory, Position = 2)]
        [string]$Model
    )

    Write-Host "Testing API connectivity..."
    Write-Host "URL: $ApiUrl"
    Write-Host "Model: $Model"
    Write-Host ("-" * 40)

    $headers = @{
        "Authorization" = "Bearer $ApiKey"
        "Content-Type"  = "application/json"
    }

    $body = @{
        model      = $Model
        max_tokens = 100
        messages   = @(
            @{
                role    = "user"
                content = "Say 'API is working'"
            }
        )
    } | ConvertTo-Json -Depth 10

    try {
        $response = Invoke-WebRequest2 -Uri "$ApiUrl/chat/completions" `
            -Method POST `
            -Headers $headers `
            -Body $body `
            -TimeoutSec 30 `
            -UseBasicParsing

        Write-Host "Status Code: $($response.StatusCode)"

        if ($response.StatusCode -eq 200) {
            $data = $response.Content | ConvertFrom-Json
            Write-Host "[OK] API is responding!"
            if ($data.choices -and $data.choices.Count -gt 0) {
                Write-Host "Response: $($data.choices[0].message.content)"
            }
        }
    }
    catch {
        Write-Host "[ERROR] $($_.Exception.Message)"
        if ($_.Exception.Response) {
            $errorBody = $_.Exception.Response.GetResponseStream()
            $reader = New-Object System.IO.StreamReader($errorBody)
            $errorText = $reader.ReadToEnd()
            Write-Host $errorText
        }
    }
}

function Invoke-AiUpgrade {
    <#
.SYNOPSIS
    Updates all AI CLI tools in one shot.
.DESCRIPTION
    Runs the native update/upgrade command for each available CLI registered in
    $_AiToolsInternal.UpgradeCommands (agy, Claude, Codex, OpenCode, Grok, and REA),
    checks and updates configured PowerShell modules (e.g. Pester) from PSGallery,
    and updates every npm-installed managed package -- from
    $_AiToolsInternal.NpmPackages and MoreAiNpmPackages -- through one global
    npm command. Packages registered in $_AiToolsInternal.NpmUpgradeHooks
    (e.g. @getpaseo/cli) are updated too while installed, between their pre-
    and post-upgrade hooks. The Paseo hook defers updates while agents are busy
    or a safe restart cannot be confirmed. Hooks explain deferrals in the notes printed
    after the wall-time line. Winget packages are upgraded only when -Winget is supplied.
    Preserves and restores the terminal window title so npm commands cannot
    leave the tab title stuck. Reports stage timestamps and cumulative wall time.
    Normal skips count as completed runs. Use the alias 'aiu' for convenience.
.PARAMETER Winget
    Upgrade the reported managed Winget packages. Without this switch, Winget
    updates are listed only because they may be large or require elevation.
    Upgrades accept agreements and request silent operation; UAC may still appear.
.PARAMETER UserScope
    When supplied with -Winget, restricts winget upgrades to the current user's profile
    (--scope user), enables unattended/silent switches, suppresses UAC elevation prompts via
    RunAsInvoker, and requires a non-elevated PowerShell session. Cannot be specified without -Winget.
.EXAMPLE
    Invoke-AiUpgrade
.EXAMPLE
    aiu -winget
.EXAMPLE
    aiu -Winget -UserScope
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
    [CmdletBinding()]
    param(
        [switch]$Winget,
        [switch]$UserScope
    )

    if ($UserScope -and -not $Winget) {
        throw "Cannot specify -UserScope without -Winget. In Invoke-AiUpgrade (aiu), Winget upgrades only execute when -Winget is specified."
    }

    if ($UserScope -and (Test-IsAdministrator)) {
        throw "Cannot use -UserScope in an elevated PowerShell session. Run from a standard, non-elevated session."
    }

    $originalTitle = $null
    try {
        $originalTitle = $Host.UI.RawUI.WindowTitle
    }
    catch {
        # Host environment may not support WindowTitle (e.g. non-interactive/headless).
    }

    $runClock = [System.Diagnostics.Stopwatch]::StartNew()
    $runCompleted = $false

    # Format cumulative hours without wrapping at 24 hours.
    function Format-UpgradeElapsed {
        $elapsed = $runClock.Elapsed
        return ('{0:00}:{1:mm\:ss}' -f [math]::Floor($elapsed.TotalHours), $elapsed)
    }

    # Print a local timestamp and cumulative elapsed time for each stage.
    function Write-UpgradeStage {
        param([string]$Title)
        Write-Host ('[{0} | +{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), (Format-UpgradeElapsed), $Title) -ForegroundColor DarkCyan
    }

    Write-Host "Invoke-AiUpgrade started at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')." -ForegroundColor Cyan

    # Upgrade hooks queue their notes here; they print after the wall-time line.
    Enter-DeferredNoteScope

    try {
    Write-UpgradeStage 'Native CLI upgrades'
    foreach ($tool in $_AiToolsInternal.UpgradeCommands) {
        $probe = if ($tool.Probe) { $tool.Probe } else { $tool.Cmd }
        if (-not (Get-Command $probe -ErrorAction SilentlyContinue)) {
            continue
        }
        if ($probe -ne $tool.Cmd -and -not (Get-Command $tool.Cmd -ErrorAction SilentlyContinue)) {
            continue
        }
        # VersionArgs probe (see registry comment): show the currently installed
        # version on the stage header before the updater's own output.
        $versionNote = ''
        if ($tool.VersionArgs) {
            $currentVersion = (& $probe @($tool.VersionArgs) 2>$null | Select-Object -First 1)
            if ($currentVersion) { $versionNote = " [$currentVersion]" }
        }
        Write-Host ">>> $($tool.Label)$versionNote`: $($tool.Cmd) $($tool.Args -join ' ')" -ForegroundColor Cyan
        & $tool.Cmd @($tool.Args)
    }

    # Native updaters that shell out to npm (codex, opencode) can leave npm's
    # retired package folders behind; sweep them now that the updaters exited.
    Remove-NpmRetiredPackageDir

    # PowerShell modules stage: check and update configured modules (e.g. Pester)
    if ($_AiToolsInternal.PowerShellModules -and (Get-Command Find-Module -ErrorAction SilentlyContinue) -and (Get-Command Update-Module -ErrorAction SilentlyContinue)) {
        Write-UpgradeStage 'PowerShell modules'
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $moduleUpdates = @()
        foreach ($mod in $_AiToolsInternal.PowerShellModules) {
            $installedMod = Get-Module -ListAvailable -Name $mod.Name |
                Where-Object { $_.Version -ge [version]$mod.MinimumVersion } |
                Sort-Object Version -Descending | Select-Object -First 1
            if ($installedMod) {
                try {
                    $onlineMod = Find-Module -Name $mod.Name -Repository $mod.Repository -ErrorAction Stop | Select-Object -First 1
                    if ($onlineMod -and [version]$onlineMod.Version -gt [version]$installedMod.Version) {
                        $moduleUpdates += [pscustomobject]@{
                            Config    = $mod
                            Current   = $installedMod.Version
                            Available = $onlineMod.Version
                        }
                    }
                }
                catch {
                    Write-Warning "Could not check updates for PowerShell module $($mod.Name): $($_.Exception.Message)"
                }
            }
        }

        if ($moduleUpdates.Count -eq 0) {
            Write-Host '>>> powershell modules: all managed modules are already up to date.' -ForegroundColor Green
        }
        else {
            Write-Host ">>> powershell modules: $($moduleUpdates.Count) update(s) available:" -ForegroundColor Cyan
            $modNameWidth = ($moduleUpdates.Config.Name | ForEach-Object { $_.Length } | Measure-Object -Maximum).Maximum
            foreach ($up in $moduleUpdates) {
                Write-Host ("      {0}  {1} -> {2}" -f $up.Config.Name.PadRight($modNameWidth), $up.Current, $up.Available) -ForegroundColor Cyan
            }
            $moduleFailures = @()
            $modulePruneWarnings = @()
            $modUpIndex = 0
            foreach ($up in $moduleUpdates) {
                $modUpIndex++
                Write-Host (">>> powershell modules: [{0}/{1}] updating {2}  {3} -> {4}" -f $modUpIndex, $moduleUpdates.Count, $up.Config.Name, $up.Current, $up.Available) -ForegroundColor Cyan
                try {
                    # Update-Module only gained -Scope in PowerShellGet 2.x; the inbox
                    # 1.x build on Windows PowerShell 5.1 has no -Scope, so install the
                    # newer version with Install-Module (which does support -Scope) --
                    # the same cmdlet the Install-AiTools stage already uses.
                    Install-Module -Name $up.Config.Name -MinimumVersion $up.Available -Repository $up.Config.Repository -Scope $up.Config.Scope -Force -SkipPublisherCheck -Confirm:$false -ErrorAction Stop

                    # Install-Module places the new version beside the old one. Once the
                    # new version is discoverable, delete older version folders under the
                    # SAME module folder so stale copies do not linger. The parent-name
                    # and version-leaf checks restrict deletion to this module in this
                    # scope -- e.g. the inbox Pester under Program Files is never touched.
                    $newModule = Get-Module -ListAvailable -Name $up.Config.Name |
                        Where-Object { $_.Version -ge [version]$up.Available } |
                        Sort-Object Version -Descending |
                        Select-Object -First 1
                    if (-not $newModule) {
                        throw "$($up.Config.Name) >= $($up.Available) was not discoverable after installation."
                    }
                    $moduleRoot = Split-Path -Parent $newModule.ModuleBase
                    $parsedInstalledVersion = $null
                    if ([version]::TryParse((Split-Path -Leaf $newModule.ModuleBase), [ref]$parsedInstalledVersion) -and
                        (Split-Path -Leaf $moduleRoot) -ieq $up.Config.Name) {
                        foreach ($oldDir in @(Get-ChildItem -LiteralPath $moduleRoot -Directory -ErrorAction SilentlyContinue)) {
                            $oldVersion = $null
                            if ([version]::TryParse($oldDir.Name, [ref]$oldVersion) -and $oldVersion -lt $newModule.Version) {
                                try {
                                    Remove-Item -LiteralPath $oldDir.FullName -Recurse -Force -ErrorAction Stop
                                    Write-Host ("      removed old version {0}" -f $oldVersion) -ForegroundColor DarkGray
                                }
                                catch {
                                    $modulePruneWarnings += ("{0} {1} ({2})" -f $up.Config.Name, $oldVersion, $_.Exception.Message)
                                }
                            }
                        }
                    }
                }
                catch {
                    $moduleFailures += "$($up.Config.Name) ($($_.Exception.Message))"
                }
            }
            if ($moduleFailures.Count -eq 0) {
                Write-Host 'PowerShell-managed modules updated successfully.' -ForegroundColor Green
            }
            else {
                Write-Warning "PowerShell module update failed for: $($moduleFailures -join ', ')"
            }
            if ($modulePruneWarnings.Count -gt 0) {
                Write-Warning "Some old module versions could not be removed: $($modulePruneWarnings -join ', ')"
            }
        }
    }

    Write-UpgradeStage 'Winget checks and upgrades'
    # Winget stage: discover updates once, restrict the results to every package
    # Install-AiTools may manage, and require an explicit switch before installing.
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        Write-Host '>>> winget: skipped (winget is not available).' -ForegroundColor Yellow
    }
    elseif (-not (Test-WingetRunnable)) {
        # Installed but not launchable (see Test-WingetRunnable warnings); later stages still run.
        Write-Host '>>> winget: skipped (winget is installed but failed to start).' -ForegroundColor Yellow
    }
    else {
        $managedWinget = @(
            @($_AiToolsInternal.WingetPackages) +
            @($_AiToolsInternal.ExtendedWingetPackages) +
            @($_AiToolsInternal.SdkWingetPackages) +
            @($_AiToolsInternal.DbWingetPackages) +
            @($_AiToolsInternal.MoreAiWingetPackages) +
            @(
                $_AiToolsInternal.DockerWingetPackage,
                $_AiToolsInternal.PodmanWingetPackage,
                $_AiToolsInternal.GitWingetPackage
            ) | Where-Object { $_ } | Sort-Object -Unique
        )

        Write-Host ">>> winget: checking $($managedWinget.Count) managed package(s) for updates..." -ForegroundColor Cyan
        # A launch failure throws and leaves a stale $LASTEXITCODE, so track it separately
        # to avoid reporting "up to date" from empty output.
        $wingetLaunchError = $null
        try {
            $wingetOutput = @(& winget list --upgrade-available --source winget --accept-source-agreements --disable-interactivity 2>$null)
        }
        catch {
            $wingetLaunchError = $_.Exception.Message
        }
        $wingetExitCode = $LASTEXITCODE
        if ($wingetLaunchError) {
            Write-Warning "Could not start winget to query managed updates: $wingetLaunchError"
        }
        elseif ($wingetExitCode -ne 0) {
            Write-Warning "Could not query managed Winget updates (exit code $wingetExitCode)."
        }
        else {
            $wingetUpdates = @()
            foreach ($packageId in $managedWinget) {
                $escapedId = [regex]::Escape($packageId)
                # A source-restricted query may omit the Source column; older
                # Winget versions can still include it in redirected output.
                $pattern = "(?i)(?:^|\s)$escapedId\s+(?<Current>\S+)\s+(?<Available>\S+)(?:\s+winget)?\s*$"
                $matchingRow = $wingetOutput | Where-Object { $_ -match $pattern } | Select-Object -First 1
                if ($matchingRow -and $matchingRow -match $pattern) {
                    $wingetUpdates += [pscustomobject]@{
                        Id        = $packageId
                        Current   = $Matches.Current
                        Available = $Matches.Available
                    }
                }
            }

            if ($wingetUpdates.Count -eq 0) {
                Write-Host '>>> winget: all managed packages are already up to date.' -ForegroundColor Green
            }
            else {
                Write-Host ">>> winget: $($wingetUpdates.Count) managed update(s) available:" -ForegroundColor Cyan
                $nameWidth = ($wingetUpdates.Id | ForEach-Object { $_.Length } | Measure-Object -Maximum).Maximum
                foreach ($update in $wingetUpdates) {
                    Write-Host ("      {0}  {1} -> {2}" -f $update.Id.PadRight($nameWidth), $update.Current, $update.Available) -ForegroundColor Cyan
                }

                if (-not $Winget) {
                    Write-Host ">>> winget: report only; run 'aiu -Winget' to install these updates." -ForegroundColor Yellow
                }
                else {
                    $wingetFailures = @()
                    $wingetUpgradeIndex = 0
                    foreach ($update in $wingetUpdates) {
                        $wingetUpgradeIndex++
                        $scopeTag = if ($UserScope) { ' [user scope]' } else { '' }
                        Write-Host (">>> winget: [{0}/{1}] upgrading {2}  {3} -> {4}{5}" -f $wingetUpgradeIndex, $wingetUpdates.Count, $update.Id, $update.Current, $update.Available, $scopeTag) -ForegroundColor Cyan
                        try {
                            $exitCode = Invoke-WingetPackage -Action upgrade -PackageId $update.Id -UserScope:$UserScope -Unattended
                            if ($exitCode -ne 0) {
                                $wingetFailures += "$($update.Id) (exit code $exitCode)"
                            }
                        }
                        catch {
                            $wingetFailures += "$($update.Id) ($($_.Exception.Message))"
                        }
                    }
                    if ($wingetFailures.Count -eq 0) {
                        Write-Host 'Winget-managed packages updated successfully.' -ForegroundColor Green
                    }
                    else {
                        Write-Warning "Winget update failed for: $($wingetFailures -join ', ')"
                    }
                }
            }
        }
    }

    Write-UpgradeStage 'npm global packages'
    # npm stage: update all npm-installed managed packages in one command.
    # Candidates come from the Install-AiTools npm lists (single source of
    # truth). @opencode/cli is deliberately excluded: the native
    # 'opencode upgrade' command above owns its updates.
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
        Write-Host '>>> npm: skipped (npm is not available).' -ForegroundColor Yellow
        $runCompleted = $true
        return
    }

    $inventory = Get-GlobalNpmInventory
    if (-not $inventory.Available) {
        Write-Host '>>> npm: skipped (global package inventory is unavailable).' -ForegroundColor Yellow
        $runCompleted = $true
        return
    }

    # Hooked packages (NpmUpgradeHooks) are managed only while installed, so
    # they never show up in the not-installed report below.
    $npmHooks = @($_AiToolsInternal.NpmUpgradeHooks | Where-Object { $_ })
    $hookedNpm = @($npmHooks | ForEach-Object { $_.Package })
    foreach ($name in $hookedNpm) {
        if ($name -in $inventory.Unhealthy) {
            Add-DeferredNote -Message "$name not updated: npm reported a broken package. Check npm ls -g --depth=0."
        }
    }
    $managedNpm = @(@($_AiToolsInternal.NpmPackages) + @($_AiToolsInternal.MoreAiNpmPackages) + $hookedNpm | Where-Object { $_ } | Sort-Object -Unique)
    $npmPackages = @($managedNpm | Where-Object { $inventory.Packages.ContainsKey($_) })
    if ($npmPackages.Count -eq 0) {
        Write-Host '>>> npm: no managed npm packages are installed.' -ForegroundColor DarkGray
        $runCompleted = $true
        return
    }

    # Phase 1: show the checked set (managed packages that are actually
    # installed) with installed versions, plus managed packages skipped
    # because they are not installed.
    $candidateList = ($npmPackages | ForEach-Object { "$_ ($($inventory.Packages[$_]))" }) -join ', '
    Write-Host ">>> npm: checking $($npmPackages.Count) managed package(s): $candidateList" -ForegroundColor Cyan
    $skippedNpm = @($managedNpm | Where-Object { -not $inventory.Packages.ContainsKey($_) -and $_ -notin $hookedNpm })
    if ($skippedNpm.Count -gt 0) {
        Write-Host ">>> npm: not installed, skipped: $($skippedNpm -join ', ')" -ForegroundColor DarkGray
    }

    # Exit 1 can mean updates exist. An error object or a failed command
    # without JSON cannot confirm which daemons need to be stopped.
    $global:LASTEXITCODE = -1
    $outdatedJson = @(& { $ErrorActionPreference = 'Continue'; & npm outdated -g --json @npmPackages 2>$null })
    $outdatedExit = $global:LASTEXITCODE
    $outdatedText = ($outdatedJson -join [Environment]::NewLine).Trim()
    $outdatedData = $null
    if ($outdatedExit -notin @(0, 1) -or (-not $outdatedText -and $outdatedExit -ne 0)) {
        Add-DeferredNote -Message "npm updates skipped: npm outdated failed (exit $outdatedExit)."
        $runCompleted = $true
        return
    }
    if ($outdatedText) {
        try {
            $outdatedData = $outdatedText | ConvertFrom-Json -ErrorAction Stop
            if ($outdatedData -isnot [System.Management.Automation.PSCustomObject] -or $outdatedData.error) {
                Add-DeferredNote -Message "npm updates skipped: unexpected npm outdated response (exit $outdatedExit)."
                $runCompleted = $true
                return
            }
        }
        catch {
            Write-Warning "Could not determine which managed npm packages are outdated. $($_.Exception.Message)"
        }
    }
    $outdatedPackages = @()
    $nestedOnlyPackages = @()
    $unconfirmed = @()
    if ($outdatedData) {
        # With package arguments, npm outdated reports every copy of a name in
        # the global tree, including nested ones (e.g. gloomberb's own
        # typescript under node_modules\gloomberb\node_modules). Only the entry
        # located at the top-level global install is an update for the managed
        # package: a nested copy must not trigger 'npm up -g <name>', which
        # reinstalls <name> even when the managed copy is already at latest.
        $globalNpmRoot = ''
        $rootOutput = @(& { $ErrorActionPreference = 'Continue'; & npm root -g 2>$null })
        if ($rootOutput.Count -gt 0) { $globalNpmRoot = "$($rootOutput[0])".Trim() }

        # Returns the outdated entry for the top-level global copy of $Name, or
        # $null when npm only reported nested copies of it.
        function Select-GlobalOutdatedEntry {
            param($Entry, [string]$Name)
            foreach ($item in @($Entry)) {
                if (-not $item) { continue }
                $location = if ($item.PSObject.Properties['location']) { [string]$item.location } else { '' }
                if ($location -and $globalNpmRoot) {
                    $expected = Join-Path $globalNpmRoot ($Name -replace '/', '\')
                    if ([string]::Equals($location.TrimEnd('\', '/'), $expected, [System.StringComparison]::OrdinalIgnoreCase)) {
                        return $item
                    }
                }
                elseif (-not $item.PSObject.Properties['dependent'] -or $item.dependent -eq 'global') {
                    # npm builds that omit location mark the root edge as 'global'.
                    return $item
                }
            }
            return $null
        }

        foreach ($name in $npmPackages) {
            $property = $outdatedData.PSObject.Properties[$name]
            if (-not $property) { continue }
            if ($name -in $hookedNpm -and -not $property.Value) {
                $unconfirmed += $name
                continue
            }
            $entry = Select-GlobalOutdatedEntry -Entry $property.Value -Name $name
            if ($entry) {
                # A package key alone (e.g. an empty object) must not stop a daemon.
                if ($name -in $hookedNpm) {
                    $target = $entry.latest
                    if (-not $target) { $target = $entry.wanted }
                    if ($target -isnot [string] -or $target -notmatch '^\d+\.\d+\.\d+([-+].+)?$' -or
                        $target -eq $inventory.Packages[$name]) {
                        $unconfirmed += $name
                        continue
                    }
                }
                $outdatedPackages += $name
            }
            else {
                $nestedOnlyPackages += $name
            }
        }
    }
    elseif ($outdatedText) {
        # Preserve the usual fallback for packages without disruptive hooks.
        $outdatedPackages = @($npmPackages | Where-Object { $_ -notin $hookedNpm })
        $unconfirmed = @($npmPackages | Where-Object { $_ -in $hookedNpm })
    }
    if ($unconfirmed.Count) {
        Add-DeferredNote -Message "$($unconfirmed -join ', ') not updated: could not verify an available update from npm outdated."
        if (-not $outdatedPackages.Count) {
            $runCompleted = $true
            return
        }
    }

    if ($nestedOnlyPackages.Count -gt 0) {
        Write-Host ">>> npm: outdated only as a nested dependency, left alone: $($nestedOnlyPackages -join ', ')" -ForegroundColor DarkGray
    }

    if ($outdatedPackages.Count -eq 0) {
        Write-Host '>>> npm: all managed npm packages are already up to date.' -ForegroundColor Green
        $runCompleted = $true
        return
    }

    # Phase 2: show current -> latest per package before touching
    # anything. For -g, wanted == latest in practice; fall back to
    # wanted (then the inventory version) when a field is absent.
    Write-Host ">>> npm: $($outdatedPackages.Count) update(s) available:" -ForegroundColor Cyan
    $nameWidth = ($outdatedPackages | ForEach-Object { $_.Length } | Measure-Object -Maximum).Maximum
    foreach ($name in $outdatedPackages) {
        # npm groups several outdated edges for one name into an array; only the
        # top-level global entry describes the managed install.
        $info = if ($outdatedData) { Select-GlobalOutdatedEntry -Entry $outdatedData.PSObject.Properties[$name].Value -Name $name } else { $null }
        $latest = if ($info -and $info.latest) { $info.latest } elseif ($info -and $info.wanted) { $info.wanted } else { '?' }
        $current = if ($info -and $info.current) { $info.current } else { $inventory.Packages[$name] }
        Write-Host ("      {0}  {1} -> {2}" -f $name.PadRight($nameWidth), $current, $latest) -ForegroundColor Cyan
    }

    # Pre-upgrade hooks run only for hooked packages about to update. A hook
    # that vetoes (or fails) drops its package; the hook records why.
    $postHooks = @()
    try {
    foreach ($hook in $npmHooks) {
        if ($hook.Package -notin $outdatedPackages) { continue }
        $preResult = $null
        try {
            $preResult = & $hook.Pre
            # A string such as "false" and multi-item arrays are truthy.
            if ($preResult -is [array] -or $preResult.Proceed -isnot [bool]) {
                throw 'Expected one result with a Boolean Proceed property.'
            }
        }
        catch {
            $preResult = $null
            Add-DeferredNote -Message "$($hook.Package) not updated: its pre-upgrade hook failed. $($_.Exception.Message)"
        }
        if ($preResult -and $preResult.Proceed) {
            $postHooks += [pscustomobject]@{ Hook = $hook; PreResult = $preResult }
        }
        else {
            $outdatedPackages = @($outdatedPackages | Where-Object { $_ -ne $hook.Package })
            Write-Host ">>> npm: $($hook.Package) deferred by its upgrade hook (see the notes at the end)." -ForegroundColor Yellow
        }
    }
    if ($outdatedPackages.Count -eq 0) {
        Write-Host '>>> npm: no updates left to apply.' -ForegroundColor DarkGray
        $runCompleted = $true
        return
    }

    $npmArgs = @('up', '-g') + $outdatedPackages
    Write-Host ">>> npm: npm $($npmArgs -join ' ')" -ForegroundColor Cyan
    # Stream npm's output while collecting it, so a long 'npm up -g' is never
    # silent, and so its allowScripts warning can be reported: npm 12+ blocks
    # dependency install scripts by default, so an update can exit 0 while
    # leaving native/binary packages unbuilt.
    $global:LASTEXITCODE = -1
    $npmOutput = @(& { $ErrorActionPreference = 'Continue'; & npm @npmArgs 2>&1 } | ForEach-Object { Write-Host "$_"; $_ })
    $npmExitCode = $global:LASTEXITCODE
    $skippedScriptPackages = @(
        $npmOutput |
            Where-Object { "$_" -match 'install-scripts' } |
            ForEach-Object { if ("$_" -match '(?<pkg>[^\s(]+)\s+\((?:preinstall|install|postinstall|prepare):') { $Matches.pkg } } |
            Where-Object { $_ } |
            Sort-Object -Unique
    )
    if ($npmExitCode -eq 0) {
        if ($skippedScriptPackages.Count -gt 0) {
            Write-Warning ("npm skipped install scripts for {0} package(s) (npm allowScripts policy): {1}. Packages that need those scripts (native builds, binary downloads) can be left broken; npm printed the --allow-scripts remediation above." -f $skippedScriptPackages.Count, ($skippedScriptPackages -join ', '))
            Write-Host 'npm-managed packages updated, but npm skipped install scripts.' -ForegroundColor Yellow
        }
        else {
            Write-Host 'npm-managed packages updated successfully.' -ForegroundColor Green
        }
    }
    else {
        Write-Warning "npm update failed with exit code $npmExitCode for: $($outdatedPackages -join ', ')"
    }
    # 'npm up -g' can retire a package folder it then fails to delete.
    Remove-NpmRetiredPackageDir
    }
    finally {
        # Post hooks run even when npm failed, e.g. to restart a stopped daemon.
        foreach ($entry in $postHooks) {
            try {
                & $entry.Hook.Post -PreResult $entry.PreResult
            }
            catch {
                Add-DeferredNote -Message "$($entry.Hook.Package): post-upgrade hook failed. $($_.Exception.Message)"
            }
        }
    }
    $runCompleted = $true
    }
    finally {
        $runClock.Stop()
        try {
            if ($originalTitle -and $originalTitle -notmatch '^(?:npm|node)\b') {
                $Host.UI.RawUI.WindowTitle = $originalTitle
            }
            else {
                $defaultTitle = if ($PSEdition -eq 'Core') { 'PowerShell' } else { 'Windows PowerShell' }
                $isAdmin = if (Get-Command Test-IsAdministrator -ErrorAction SilentlyContinue) { Test-IsAdministrator } else { $false }
                $Host.UI.RawUI.WindowTitle = if ($isAdmin) { "Administrator: $defaultTitle" } else { $defaultTitle }
            }
        }
        catch {
            # Ignore when host does not support setting WindowTitle.
        }
        $outcome = if ($runCompleted) { 'completed' } else { 'stopped early' }
        Write-Host ('Invoke-AiUpgrade {0} at {1}; wall time {2}.' -f $outcome, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), (Format-UpgradeElapsed)) -ForegroundColor Cyan
        Exit-DeferredNoteScope
    }
}
function Install-ClaudeCode {
    <#
.SYNOPSIS
    Downloads and installs Claude Code (native binary launcher).
.DESCRIPTION
    Fetches the latest release from downloads.claude.ai, verifies its SHA-256
    against the manifest, then runs `claude install <Target>`. Complements
    Invoke-AiUpgrade (aiu), which only self-updates an already-installed
    Claude Code via `claude update`.
.PARAMETER Target
    stable | latest | x.y.z[-suffix]. Default latest.
.EXAMPLE
    Install-ClaudeCode
.EXAMPLE
    Install-ClaudeCode -Target stable
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
    Source reference (upstream installer this mirrors): https://claude.ai/install.ps1
#>
    [CmdletBinding()]
    param(
        [ValidatePattern('^(stable|latest|\d+\.\d+\.\d+(-[^\s]+)?)$')]
        [string]$Target = 'latest'
    )

    if (-not [Environment]::Is64BitProcess) { throw 'Claude Code requires 64-bit Windows.' }

    $base = $_ClaudeInternal.DownloadBaseUrl
    $platform = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'win32-arm64' } else { 'win32-x64' }
    $downloadDir = Join-Path $env:USERPROFILE '.claude\downloads'
    New-Item -ItemType Directory -Force -Path $downloadDir | Out-Null

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $version = Invoke-RestMethod -Uri "$base/latest" -ErrorAction Stop
    if ($version -notmatch '^\d+\.\d+\.\d+') { throw "Invalid version from $base (got '$version')." }

    $manifest = Invoke-RestMethod -Uri "$base/$version/manifest.json" -ErrorAction Stop
    $checksum = $manifest.platforms.$platform.checksum
    if (-not $checksum) { throw "Platform $platform not present in manifest for $version." }

    $binaryPath = Join-Path $downloadDir "claude-$version-$platform.exe"

    $prevProgress = $ProgressPreference
    $ProgressPreference = 'SilentlyContinue'
    try {
        Invoke-WebRequest -Uri "$base/$version/$platform/claude.exe" -OutFile $binaryPath -UseBasicParsing -ErrorAction Stop
    } finally {
        $ProgressPreference = $prevProgress
    }

    $actual = (Get-FileHash -Path $binaryPath -Algorithm SHA256).Hash.ToLower()
    if ($actual -ne $checksum.ToLower()) {
        Remove-Item -Force $binaryPath -ErrorAction SilentlyContinue
        throw 'Checksum verification failed; downloaded file removed.'
    }

    Write-Host "Setting up Claude Code $version ($platform)..." -ForegroundColor Cyan
    $installExit = 0
    try {
        & $binaryPath install $Target
        $installExit = $LASTEXITCODE
    } finally {
        Start-Sleep -Seconds 1
        Remove-Item -Force $binaryPath -ErrorAction SilentlyContinue
    }

    if ($installExit -ne 0) { throw "Installation failed (exit code $installExit)." }
    # The claude installer places the binary in ~/.local/bin; ensure it's on the
    # user PATH (and in this session) so `claude` is usable immediately -- but
    # only when `claude` does not already resolve, to avoid duplicate entries.
    if (-not (Get-Command claude -ErrorAction SilentlyContinue)) {
        $claudeBin = Join-Path $env:USERPROFILE '.local\bin'
        $null = Add-UserPathEntry -Path $claudeBin
    }
    Write-Host "Installation complete." -ForegroundColor Green
    [pscustomobject]@{ Version = $version; Platform = $platform }
}

Set-Alias -Name aiu -Value Invoke-AiUpgrade

# === AI provider usage-query functions ===
# Provides provider-specific Get-*Usage functions and Get-AllAiUsage to discover
# and run the currently loaded usage functions. Call the provider functions after
# the vault credentials load further down (Load-AiApiKeysFromCS) so
# $env:MINIMAX_CODE_API_KEY, $env:ZAI_API_KEY, $env:DEEPSEEK_API_KEY, and
# $env:KIMI_CODE_PLAN_API_KEY and $env:OPENCODE_GO_API_KEY are populated.

# --- Get-MinimaxUsage ------------------------------------------------------
# Queries MiniMax's token-plan endpoint for remaining quotas and burn rates
# over the current interval and the current week. Stashes the parsed
# response in $Global:minimaxLastQuery and returns it.

function Get-MinimaxUsage {
<#
.SYNOPSIS
    Queries MiniMax's token-plan endpoint and reports per-model remaining quotas and burn rate.
.DESCRIPTION
    Calls https://www.minimax.io/v1/token_plan/remains with the API key in
    $env:MINIMAX_CODE_API_KEY, computes time-until-reset and burn rate
    (used / elapsed) for both the current interval and the current week per
    model, and flags concerns when remaining percent drops below threshold
    or burn outpaces linear consumption. Stores the parsed response in
    $Global:minimaxLastQuery and returns it.
.PARAMETER ApiKey
    MiniMax API key. Defaults to $env:MINIMAX_CODE_API_KEY.
.PARAMETER LowPercent
    Remaining-percent threshold below which a model is reported as LOW.
.PARAMETER CriticalPercent
    Remaining-percent threshold below which a model is reported as CRITICAL.
.PARAMETER ResetWarnHours
    Flag an interval that resets within this many hours.
.PARAMETER BurnWarnRatio
    Flag a model whose burn rate exceeds this multiple of linear consumption.
.PARAMETER All
    When supplied, prints the raw API response inline. Otherwise the raw
    response stays in $Global:minimaxLastQuery.
.EXAMPLE
    Get-MinimaxUsage
.EXAMPLE
    $r = Get-MinimaxUsage
    $r.model_remains | Where-Object { $_.current_interval_remaining_percent -lt 10 }
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-06
#>
    [CmdletBinding()]
    param(
        [string]$ApiKey = $env:MINIMAX_CODE_API_KEY,
        [int]$LowPercent = 30,
        [int]$CriticalPercent = 10,
        [int]$ResetWarnHours = 1,
        [double]$BurnWarnRatio = 1.0,
        [switch]$All
    )

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    if (-not $ApiKey) { $ApiKey = $_ProfileHelpers.GetAiApiKey('MINIMAX_CODE_API_KEY') }
    if (-not $ApiKey) { Write-Error 'MINIMAX_CODE_API_KEY not set (env var or -ApiKey).'; return }

    $headers = @{
        'Content-Type'  = 'application/json'
        'Authorization' = "Bearer $ApiKey"
    }
    try {
        $resp = Invoke-RestMethod -Uri 'https://www.minimax.io/v1/token_plan/remains' -Headers $headers -Method GET -TimeoutSec 20
    } catch {
        Write-Error "API call failed: $($_.Exception.Message)"
        return
    }

    $Global:minimaxLastQuery = $resp

    $_ProfileHelpers.WriteSection('Raw API response (MiniMax)')
    if ($All) { $resp | ConvertTo-Json -Depth 8 | Out-Host }
    else      { Write-Host '  (suppressed; stored in $Global:minimaxLastQuery. Use -All to display inline.)' -ForegroundColor DarkGray }

    $now = Get-Date
    $_ProfileHelpers.WriteSection('Per-model insights (MiniMax)')
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($m in $resp.model_remains) {
        $intervalStart   = $_ProfileHelpers.FromEpochMs([long]$m.start_time)
        $intervalEnd     = $_ProfileHelpers.FromEpochMs([long]$m.end_time)
        $intervalTotal   = $intervalEnd - $intervalStart
        $intervalElapsed = $now - $intervalStart
        if ($intervalElapsed.TotalSeconds -lt 0) { $intervalElapsed = [TimeSpan]::Zero }
        if ($intervalElapsed -gt $intervalTotal)  { $intervalElapsed = $intervalTotal }

        $weeklyStart   = $_ProfileHelpers.FromEpochMs([long]$m.weekly_start_time)
        $weeklyEnd     = $_ProfileHelpers.FromEpochMs([long]$m.weekly_end_time)
        $weeklyTotal   = $weeklyEnd - $weeklyStart
        $weeklyElapsed = $now - $weeklyStart
        if ($weeklyElapsed.TotalSeconds -lt 0) { $weeklyElapsed = [TimeSpan]::Zero }
        if ($weeklyElapsed -gt $weeklyTotal)   { $weeklyElapsed = $weeklyTotal }

        $iRemain = [int]$m.current_interval_remaining_percent
        $wRemain = [int]$m.current_weekly_remaining_percent
        # remains_time / weekly_remains_time come back in ms, not s.
        $iReset  = [TimeSpan]::FromMilliseconds([double]$m.remains_time)
        $wReset  = [TimeSpan]::FromMilliseconds([double]$m.weekly_remains_time)

        $flags = New-Object System.Collections.Generic.List[string]
        $iRatio = $null
        if ($m.current_interval_total_count -gt 0 -and $intervalTotal.TotalSeconds -gt 0) {
            $fracElapsed = $intervalElapsed.TotalSeconds / $intervalTotal.TotalSeconds
            if ($fracElapsed -gt 0) {
                $fracUsed = [double]$m.current_interval_usage_count / [double]$m.current_interval_total_count
                $iRatio = $fracUsed / $fracElapsed
            }
        }
        $wRatio = $null
        if ($m.current_weekly_total_count -gt 0 -and $weeklyTotal.TotalSeconds -gt 0) {
            $fracElapsed = $weeklyElapsed.TotalSeconds / $weeklyTotal.TotalSeconds
            if ($fracElapsed -gt 0) {
                $fracUsed = [double]$m.current_weekly_usage_count / [double]$m.current_weekly_total_count
                $wRatio = $fracUsed / $fracElapsed
            }
        }
        if ($null -ne $iRatio -and $iRatio -gt $BurnWarnRatio) { $flags.Add('INTERVAL BURN > LINEAR') }
        if ($null -ne $wRatio -and $wRatio -gt $BurnWarnRatio) { $flags.Add('WEEKLY BURN > LINEAR') }

        if ($m.current_interval_total_count -gt 0) {
            $iUsedStr = '{0}/{1} (burn {2}x)' -f ($_ProfileHelpers.FormatInvariant($m.current_interval_usage_count, 'G')), ($_ProfileHelpers.FormatInvariant($m.current_interval_total_count, 'G')), ($_ProfileHelpers.FormatInvariant([double]$iRatio, 'N2'))
        } else {
            # No countable total means burn math cannot run: say so instead of
            # leaving a blank cell that reads as a healthy zero.
            $iUsedStr = 'no countable quota (total=0)'
        }
        if ($m.current_weekly_total_count -gt 0) {
            $wUsedStr = '{0}/{1} (burn {2}x)' -f ($_ProfileHelpers.FormatInvariant($m.current_weekly_usage_count, 'G')), ($_ProfileHelpers.FormatInvariant($m.current_weekly_total_count, 'G')), ($_ProfileHelpers.FormatInvariant([double]$wRatio, 'N2'))
        } else {
            $wUsedStr = 'no countable quota (total=0)'
        }

        $rows.Add([pscustomobject]@{
            Model              = $m.model_name
            Interval_Remaining = ('{0}%' -f $iRemain)
            Interval_Reset     = ($_ProfileHelpers.FormatDuration($iReset))
            Interval_Used      = $iUsedStr
            Weekly_Remaining   = ('{0}%' -f $wRemain)
            Weekly_Reset       = ($_ProfileHelpers.FormatDuration($wReset))
            Weekly_Used        = $wUsedStr
            Alerts             = ($flags -join ', ')
        })
    }
    $rows | Format-Table -AutoSize -Wrap | Out-Host

    $_ProfileHelpers.WriteSection('Concerns (MiniMax)')
    $concerns = New-Object System.Collections.Generic.List[string]
    foreach ($m in $resp.model_remains) {
        $name    = [string]$m.model_name
        $iRemain = [int]$m.current_interval_remaining_percent
        $wRemain = [int]$m.current_weekly_remaining_percent
        $iReset  = [TimeSpan]::FromMilliseconds([double]$m.remains_time)
        if ($iRemain -le $CriticalPercent) {
            $concerns.Add(('[CRITICAL] {0}: only {1}% left in current interval' -f $name, $iRemain))
        } elseif ($iRemain -le $LowPercent) {
            $concerns.Add(('[LOW]      {0}: {1}% left in current interval' -f $name, $iRemain))
        }
        if ($wRemain -le $CriticalPercent) {
            $concerns.Add(('[CRITICAL] {0}: only {1}% left this week' -f $name, $wRemain))
        } elseif ($wRemain -le $LowPercent) {
            $concerns.Add(('[LOW]      {0}: {1}% left this week' -f $name, $wRemain))
        }
        if ($iReset.TotalSeconds -gt 0 -and $iReset.TotalHours -le $ResetWarnHours) {
            $concerns.Add(('[INFO]     {0}: interval resets in {1}' -f $name, ($_ProfileHelpers.FormatDuration($iReset))))
        }
    }
    if ($concerns.Count -eq 0) {
        Write-Host '  No concerns flagged.' -ForegroundColor Green
    } else {
        foreach ($c in $concerns) { Write-Host ('  - ' + $c) -ForegroundColor Yellow }
    }

    return $resp
}

# --- Get-ZaiUsage ----------------------------------------------------------
# Hits Z.AI's three monitoring endpoints (model-usage, tool-usage,
# quota/limit) over the last 24h, prints summaries, flags spikes and
# threshold breaches. Stashes the three responses in
# $Global:zaiLastQuery as @{ Model; Tool; Quota } and returns the
# hashtable.

function Get-ZaiUsage {
<#
.SYNOPSIS
    Queries Z.AI's model-usage, tool-usage, and quota-limit endpoints over
    the trailing 24 hours.
.DESCRIPTION
    Calls api.z.ai with the bearer token in $env:ZAI_API_KEY over a
    yesterday-at-current-hour to end-of-current-hour window. Prints model
    and tool usage totals, hourly averages, peak hours, hourly spikes
    (configurable multiplier), and quota usage with reset times. Stores
    the three responses in $Global:zaiLastQuery as @{ Model; Tool; Quota }
    and returns the same.
.PARAMETER Token
    Z.AI auth token. Defaults to $env:ZAI_API_KEY.
.PARAMETER McpWarnPercent
    Quota-percent threshold for the MCP/month window.
.PARAMETER TokenWarnPercent
    Quota-percent threshold for the 5-hour token window.
.PARAMETER SpikeRatio
    Multiplier used to flag hourly tool-usage spikes.
.PARAMETER All
    When supplied, prints the raw API responses inline. Otherwise the
    raw responses stay in $Global:zaiLastQuery.
.EXAMPLE
    Get-ZaiUsage
.EXAMPLE
    Get-ZaiUsage -McpWarnPercent 50 -All
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    [CmdletBinding()]
    param(
        [string]$Token = $env:ZAI_API_KEY,
        [int]$McpWarnPercent = 80,
        [int]$TokenWarnPercent = 80,
        [double]$SpikeRatio = 3.0,
        [switch]$All
    )

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    if (-not $Token) { $Token = $_ProfileHelpers.GetAiApiKey('ZAI_API_KEY') }
    if (-not $Token) { Write-Error 'ZAI_API_KEY not set (env var or -Token).'; return }

    $base = 'https://api.z.ai'
    $now  = Get-Date
    # Time window matches the upstream skill: yesterday at the current
    # hour through end of the current hour.
    $start = Get-Date $now.AddDays(-1).Date.AddHours($now.Hour) -Format 'yyyy-MM-dd HH:mm:ss'
    $end   = Get-Date $now.Date.AddHours($now.Hour).AddMinutes(59).AddSeconds(59) -Format 'yyyy-MM-dd HH:mm:ss'
    $q = "?startTime=$([uri]::EscapeDataString($start))&endTime=$([uri]::EscapeDataString($end))"
    $headers = @{ Authorization = $Token; Accept = 'application/json' }

    function Invoke-Zai-Internal {
        param([string]$Path)
        try {
            return Invoke-RestMethod -Uri ($base + $Path) -Headers $headers -Method GET
        } catch {
            Write-Error "API call failed for $Path`: $($_.Exception.Message)"
            return $null
        }
    }

    $modelResp = Invoke-Zai-Internal "/api/monitor/usage/model-usage$q"
    $toolResp  = Invoke-Zai-Internal "/api/monitor/usage/tool-usage$q"
    $quotaResp = Invoke-Zai-Internal '/api/monitor/usage/quota/limit'

    $Global:zaiLastQuery = @{
        Model = $modelResp
        Tool  = $toolResp
        Quota = $quotaResp
    }

    $_ProfileHelpers.WriteSection('Raw API responses (Z.AI)')
    if ($All) {
        Write-Host '--- model-usage ---'
        if ($modelResp) { $modelResp | ConvertTo-Json -Depth 8 | Out-Host } else { Write-Host '(no response)' }
        Write-Host ''
        Write-Host '--- tool-usage ---'
        if ($toolResp) { $toolResp | ConvertTo-Json -Depth 8 | Out-Host } else { Write-Host '(no response)' }
        Write-Host ''
        Write-Host '--- quota/limit ---'
        if ($quotaResp) { $quotaResp | ConvertTo-Json -Depth 8 | Out-Host } else { Write-Host '(no response)' }
    } else {
        Write-Host '  (suppressed; stored in $Global:zaiLastQuery as @{ Model; Tool; Quota }.' -ForegroundColor DarkGray
        Write-Host '   Use -All to display inline.)' -ForegroundColor DarkGray
    }

    try {
        $modelData = $_ProfileHelpers.UnwrapZaiData($modelResp)
        $toolData  = $_ProfileHelpers.UnwrapZaiData($toolResp)
        $quotaData = $_ProfileHelpers.UnwrapZaiData($quotaResp)
    } catch {
        # A rejected key or rate limit arrives as HTTP 200 + success:false.
        Write-Error $_.Exception.Message
        Write-Host '  Quota and usage tables suppressed: the API rejected the request.' -ForegroundColor DarkGray
        return $Global:zaiLastQuery
    }

    $_ProfileHelpers.WriteSection('Model usage summary (Z.AI, last 24h)')
    if ($modelData) {
        $callStats = $_ProfileHelpers.GetSeriesStats($modelData.x_time, $modelData.modelCallCount)
        $tokStats  = $_ProfileHelpers.GetSeriesStats($modelData.x_time, $modelData.tokensUsage)
        [pscustomobject]@{
            Total_Calls    = $_ProfileHelpers.FormatInvariant($callStats.Total, 'G')
            Hourly_Avg     = $_ProfileHelpers.FormatInvariant($callStats.Avg, 'N2')
            Peak_Calls     = ('{0} at {1}' -f $callStats.Peak, $callStats.PeakHour)
            Total_Tokens   = $_ProfileHelpers.FormatInvariant($tokStats.Total, 'G')
            Hourly_Tok_Avg = $_ProfileHelpers.FormatInvariant($tokStats.Avg, 'N0')
            Peak_Tokens    = ('{0} at {1}' -f $tokStats.Peak, $tokStats.PeakHour)
        } | Format-Table -AutoSize | Out-Host
    } else {
        Write-Host '  (no data)' -ForegroundColor DarkGray
    }

    $_ProfileHelpers.WriteSection('Tool usage summary (Z.AI, last 24h)')
    if ($toolData) {
        $netStats = $_ProfileHelpers.GetSeriesStats($toolData.x_time, $toolData.networkSearchCount)
        $webStats = $_ProfileHelpers.GetSeriesStats($toolData.x_time, $toolData.webReadMcpCount)
        $zreStats = $_ProfileHelpers.GetSeriesStats($toolData.x_time, $toolData.zreadMcpCount)
        [pscustomobject]@{
            Tool       = 'network-search (search-prime)'
            Total      = $_ProfileHelpers.FormatInvariant($netStats.Total, 'G')
            Hourly_Avg = $_ProfileHelpers.FormatInvariant($netStats.Avg, 'N2')
            Peak       = ('{0} at {1}' -f $netStats.Peak, $netStats.PeakHour)
        },
        [pscustomobject]@{
            Tool       = 'web-reader'
            Total      = $_ProfileHelpers.FormatInvariant($webStats.Total, 'G')
            Hourly_Avg = $_ProfileHelpers.FormatInvariant($webStats.Avg, 'N2')
            Peak       = ('{0} at {1}' -f $webStats.Peak, $webStats.PeakHour)
        },
        [pscustomobject]@{
            Tool       = 'zread'
            Total      = $_ProfileHelpers.FormatInvariant($zreStats.Total, 'G')
            Hourly_Avg = $_ProfileHelpers.FormatInvariant($zreStats.Avg, 'N2')
            Peak       = ('{0} at {1}' -f $zreStats.Peak, $zreStats.PeakHour)
        } | Format-Table -AutoSize | Out-Host

        $spikes = @()
        $spikes += $_ProfileHelpers.GetSpikes($toolData.x_time, $toolData.networkSearchCount, $netStats.Avg, $SpikeRatio)
        $spikes += $_ProfileHelpers.GetSpikes($toolData.x_time, $toolData.webReadMcpCount, $webStats.Avg, $SpikeRatio)
        $spikes += $_ProfileHelpers.GetSpikes($toolData.x_time, $toolData.zreadMcpCount, $zreStats.Avg, $SpikeRatio)
        if ($spikes.Count -gt 0) {
            Write-Host ''
            Write-Host ('  Spikes (> {0}x hourly avg):' -f ($_ProfileHelpers.FormatInvariant($SpikeRatio, 'N1')))
            $spikes | ForEach-Object { Write-Host ('    {0}  ->  {1}' -f $_.Hour, $_.Value) }
        } else {
            Write-Host ''
            Write-Host ('  No hourly spikes above {0}x average.' -f ($_ProfileHelpers.FormatInvariant($SpikeRatio, 'N1'))) -ForegroundColor DarkGray
        }
    } else {
        Write-Host '  (no data)' -ForegroundColor DarkGray
    }

    $_ProfileHelpers.WriteSection('Quota summary (Z.AI)')
    if ($quotaData -and $quotaData.limits) {
        # Use the API's nextResetTime when present, else fall back to a
        # label derived from the (unit, number) pair. unit codes
        # observed: 3=hours, 5=months.
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($lim in $quotaData.limits) {
            $type  = [string]$lim.type
            $pct   = if ($null -ne $lim.percentage) { [int]$lim.percentage } else { 0 }
            $cur   = $lim.currentValue
            $tot   = $lim.usage
            $used  = if ($null -eq $cur) { 'n/a' } else { [string]$cur }
            $limit = if ($null -eq $tot) { 'n/a' } else { [string]$tot }
            $reset = 'n/a'
            if ($lim.PSObject.Properties['nextResetTime'] -and $null -ne $lim.nextResetTime) {
                $resetDt = [DateTimeOffset]::FromUnixTimeMilliseconds([long]$lim.nextResetTime).LocalDateTime
                $delta   = $resetDt - (Get-Date)
                $reset   = ('{0} ({1} from now)' -f $resetDt.ToString('yyyy-MM-dd HH:mm'), ($_ProfileHelpers.FormatDuration($delta)))
            } elseif ($lim.PSObject.Properties['unit'] -and $lim.PSObject.Properties['number']) {
                # No absolute reset time reported: say so instead of a bare
                # "(window)" that reads like a reset date.
                $reset = ('reset not reported ({0} rolling)' -f ($_ProfileHelpers.GetZaiWindowLabel([int]$lim.unit, [int]$lim.number)))
            }
            $rows.Add([pscustomobject]@{
                Type    = $type
                Used    = $used
                Limit   = $limit
                Percent = ('{0}%' -f $pct)
                Reset   = $reset
            })
        }
        $rows | Format-Table -AutoSize -Wrap | Out-Host

        # Per-tool counters attached to a window (usageDetails) render as
        # indented lines under the table; zero counters are skipped.
        foreach ($lim in $quotaData.limits) {
            if (-not ($lim.PSObject.Properties['usageDetails'] -and $lim.usageDetails)) { continue }
            $label = $_ProfileHelpers.GetZaiWindowLabel([int]$lim.unit, [int]$lim.number)
            foreach ($d in $lim.usageDetails) {
                if ([int]$d.usage -le 0) { continue }
                Write-Host ('    [{0}] {1}: {2}' -f $label, $d.modelCode, ($_ProfileHelpers.FormatInvariant($d.usage, 'G')))
            }
        }
    } else {
        Write-Host '  (no data)' -ForegroundColor DarkGray
    }

    $_ProfileHelpers.WriteSection('Concerns (Z.AI)')
    $concerns = New-Object System.Collections.Generic.List[string]
    if ($quotaData -and $quotaData.limits) {
        foreach ($lim in $quotaData.limits) {
            $pct  = if ($null -ne $lim.percentage) { [int]$lim.percentage } else { 0 }
            $type = [string]$lim.type
            if ($type -match 'TOKEN' -and $pct -ge $TokenWarnPercent) {
                $concerns.Add(('[HIGH] Token window: {0}% used (>= {1}%)' -f $pct, $TokenWarnPercent))
            }
            if (($type -match 'TIME_LIMIT' -or $type -match 'MCP') -and $pct -ge $McpWarnPercent) {
                $concerns.Add(('[HIGH] MCP/month window: {0}% used (>= {1}%)' -f $pct, $McpWarnPercent))
            }
        }
    }
    if ($toolData) {
        foreach ($seriesName in @('networkSearchCount', 'webReadMcpCount', 'zreadMcpCount')) {
            $stats = $_ProfileHelpers.GetSeriesStats($toolData.x_time, $toolData.$seriesName)
            $spikes = $_ProfileHelpers.GetSpikes($toolData.x_time, $toolData.$seriesName, $stats.Avg, $SpikeRatio)
            if ($spikes.Count -gt 0) {
                $concerns.Add(('[SPIKE] {0}: {1} hour(s) above {2}x hourly avg' -f $seriesName, $spikes.Count, ($_ProfileHelpers.FormatInvariant($SpikeRatio, 'N1'))))
            }
        }
    }
    if ($concerns.Count -eq 0) {
        Write-Host '  No concerns flagged.' -ForegroundColor Green
    } else {
        foreach ($c in $concerns) { Write-Host ('  - ' + $c) -ForegroundColor Yellow }
    }

    return $Global:zaiLastQuery
}

# --- Get-DeepseekUsage -----------------------------------------------------
# Queries DeepSeek's user-balance endpoint and estimates the token budget
# remaining under V4.1 Flash / V4 Pro pricing for each currency with a
# non-zero balance. Stashes the parsed response in
# $Global:deepseekLastQuery and returns it.

function Get-DeepseekUsage {
<#
.SYNOPSIS
    Queries DeepSeek's user-balance endpoint and estimates remaining token
    and tool-request budgets under current pricing.
.DESCRIPTION
    Calls https://api.deepseek.com/user/balance with the API key in
    $env:DEEPSEEK_API_KEY, prints the per-currency balances, and for each
    currency with a non-zero balance projects the token count available
    under every (model, scenario) pricing row in the embedded $pricing
    table and request capacity for Search/Fetch tools. Flags concerns when the account
    is unavailable or balances are at or below threshold. Stores the parsed response in
    $Global:deepseekLastQuery and returns it.
.PARAMETER ApiKey
    DeepSeek API key. Defaults to $env:DEEPSEEK_API_KEY.
.PARAMETER LowBalanceUsd
    USD-balance threshold below which a LOW concern is raised.
.PARAMETER LowBalanceCny
    CNY-balance threshold below which a LOW concern is raised.
.PARAMETER All
    When supplied, prints the raw API response inline. Otherwise the raw
    response stays in $Global:deepseekLastQuery.
.EXAMPLE
    Get-DeepseekUsage
.EXAMPLE
    $d = Get-DeepseekUsage
    $d.balance_infos | Where-Object { $_.currency -eq 'CNY' }
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
    Note: Per DeepSeek's Sept 2026 announcement, V4 Pro API service continues
    after Sept 14, 2026 with billing unchanged (own rates, no Flash routing).
    Web Search & Fetch APIs are billed at $0.75 (5 CNY) per 1,000 successful requests.
#>
    [CmdletBinding()]
    param(
        [string]$ApiKey = $env:DEEPSEEK_API_KEY,
        [double]$LowBalanceUsd = 5.0,
        [double]$LowBalanceCny = 35.0,
        [switch]$All
    )

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    # Pricing per 1M tokens (cache_hit, cache_miss, output).
    # deepseek-v4-pro bills at its own rates; per DeepSeek's announcement, V4 Pro API
    # service continues after Sept 14, 2026 with billing unchanged (no Flash routing).
    # Source: api-docs.deepseek.com/quick_start/pricing
    $pricing = @(
        [pscustomobject]@{ Model = 'deepseek-flash';                   Tier = 'Off-Peak'; Scenario = 'Input  (cache hit)';  CostUsd = 0.003; CostCny = 0.02 }
        [pscustomobject]@{ Model = 'deepseek-flash';                   Tier = 'Off-Peak'; Scenario = 'Input  (cache miss)'; CostUsd = 0.15;  CostCny = 1.00 }
        [pscustomobject]@{ Model = 'deepseek-flash';                   Tier = 'Off-Peak'; Scenario = 'Output';              CostUsd = 0.60;  CostCny = 4.00 }
        [pscustomobject]@{ Model = 'deepseek-flash';                   Tier = 'Peak';     Scenario = 'Input  (cache hit)';  CostUsd = 0.006; CostCny = 0.04 }
        [pscustomobject]@{ Model = 'deepseek-flash';                   Tier = 'Peak';     Scenario = 'Input  (cache miss)'; CostUsd = 0.30;  CostCny = 2.00 }
        [pscustomobject]@{ Model = 'deepseek-flash';                   Tier = 'Peak';     Scenario = 'Output';              CostUsd = 1.20;  CostCny = 8.00 }
        [pscustomobject]@{ Model = 'deepseek-v4-pro';                  Tier = 'Off-Peak'; Scenario = 'Input  (cache hit)';  CostUsd = 0.022; CostCny = 0.15 }
        [pscustomobject]@{ Model = 'deepseek-v4-pro';                  Tier = 'Off-Peak'; Scenario = 'Input  (cache miss)'; CostUsd = 0.66;  CostCny = 4.50 }
        [pscustomobject]@{ Model = 'deepseek-v4-pro';                  Tier = 'Off-Peak'; Scenario = 'Output';              CostUsd = 1.98;  CostCny = 13.50 }
        [pscustomobject]@{ Model = 'deepseek-v4-pro';                  Tier = 'Peak';     Scenario = 'Input  (cache hit)';  CostUsd = 0.044; CostCny = 0.30 }
        [pscustomobject]@{ Model = 'deepseek-v4-pro';                  Tier = 'Peak';     Scenario = 'Input  (cache miss)'; CostUsd = 1.32;  CostCny = 9.00 }
        [pscustomobject]@{ Model = 'deepseek-v4-pro';                  Tier = 'Peak';     Scenario = 'Output';              CostUsd = 3.96;  CostCny = 27.00 }
    )

    # Staleness marker: pricing tables go stale quietly, so warn when the
    # verification date ages past six months.
    $pricingAsOf = [datetime]'2026-11-01'

    # Web Search & Fetch pricing per 1,000 requests (introduced Nov 2026).
    # Source: api-docs.deepseek.com
    $requestPricing = @(
        [pscustomobject]@{ Action = 'Web Search (API)'; Unit = '1K req'; CostUsd = 0.75; CostCny = 5.00 }
        [pscustomobject]@{ Action = 'Web Fetch (API)';  Unit = '1K req'; CostUsd = 0.75; CostCny = 5.00 }
    )

    if (-not $ApiKey) { $ApiKey = $_ProfileHelpers.GetAiApiKey('DEEPSEEK_API_KEY') }
    if (-not $ApiKey) { Write-Error 'DEEPSEEK_API_KEY not set (env var or -ApiKey).'; return }

    $headers = @{
        'Content-Type'  = 'application/json'
        'Authorization' = "Bearer $ApiKey"
    }
    try {
        $resp = Invoke-RestMethod -Uri 'https://api.deepseek.com/user/balance' -Headers $headers -Method GET -TimeoutSec 20
    } catch {
        Write-Error "API call failed: $($_.Exception.Message)"
        return
    }

    $Global:deepseekLastQuery = $resp

    $_ProfileHelpers.WriteSection('Raw API response (DeepSeek)')
    if ($All) { $resp | ConvertTo-Json -Depth 8 | Out-Host }
    else      { Write-Host '  (suppressed; stored in $Global:deepseekLastQuery. Use -All to display inline.)' -ForegroundColor DarkGray }

    $balances = @{}
    foreach ($b in $resp.balance_infos) {
        $balances[[string]$b.currency] = [double]$b.total_balance
    }

    $_ProfileHelpers.WriteSection('Balance summary (DeepSeek)')
    $balanceRows = foreach ($b in $resp.balance_infos) {
        [pscustomobject]@{
            Currency     = [string]$b.currency
            Total        = $_ProfileHelpers.FormatInvariant([double]$b.total_balance, 'G')
            Granted      = $_ProfileHelpers.FormatInvariant([double]$b.granted_balance, 'G')
            Topped_Up    = $_ProfileHelpers.FormatInvariant([double]$b.topped_up_balance, 'G')
            Is_Available = [bool]$resp.is_available
        }
    }
    $balanceRows | Format-Table -AutoSize | Out-Host

    $hasAny = $false
    foreach ($cur in @('USD', 'CNY')) {
        if (-not $balances.ContainsKey($cur)) { continue }
        $bal = $balances[$cur]
        if ($bal -le 0) { continue }
        $hasAny = $true
        $rows = New-Object System.Collections.Generic.List[object]
        $costKey = 'Cost' + $cur
        foreach ($p in $pricing) {
            $cost   = [double]$p.$costKey
            $tokens = if ($cost -gt 0) { $bal / $cost * 1e6 } else { 0 }
            $rows.Add([pscustomobject]@{
                Model            = $p.Model
                Tier             = $p.Tier
                Scenario         = $p.Scenario
                Cost_per_1M      = ('{0} {1}' -f $cur, ($_ProfileHelpers.FormatPrice($cost)))
                Available_Tokens = ($_ProfileHelpers.FormatTokens($tokens))
            })
        }
        $title = if ($cur -eq 'USD') { 'Estimated USD token budget (DeepSeek)' } else { 'Estimated CNY token budget (DeepSeek)' }
        $_ProfileHelpers.WriteSection($title)
        $rows | Format-Table -AutoSize -Wrap | Out-Host

        $reqRows = New-Object System.Collections.Generic.List[object]
        $reqCostKey = 'Cost' + $cur
        foreach ($r in $requestPricing) {
            $cost = [double]$r.$reqCostKey
            $reqs = if ($cost -gt 0) { [math]::Floor($bal / $cost * 1000) } else { 0 }
            $reqRows.Add([pscustomobject]@{
                Action             = $r.Action
                Unit               = $r.Unit
                Cost               = ('{0} {1}' -f $cur, ($_ProfileHelpers.FormatPrice($cost)))
                Available_Requests = $_ProfileHelpers.FormatInvariant($reqs, 'N0')
            })
        }
        $reqTitle = if ($cur -eq 'USD') { 'Estimated USD tool request budget (DeepSeek)' } else { 'Estimated CNY tool request budget (DeepSeek)' }
        $_ProfileHelpers.WriteSection($reqTitle)
        $reqRows | Format-Table -AutoSize -Wrap | Out-Host
    }
    if (-not $hasAny) {
        $_ProfileHelpers.WriteSection('Estimated usage budget (DeepSeek)')
        Write-Host '  (no USD or CNY balance > 0 reported)' -ForegroundColor DarkGray
    }
    Write-Host ('  Estimate formula: tokens = balance / cost_per_1M * 1,000,000; requests = balance / cost_per_1K * 1,000.') -ForegroundColor DarkGray
    Write-Host ('  Actual spend depends on cache-hit ratio, prompt size, output length, tool requests, and model mix.') -ForegroundColor DarkGray
    Write-Host ('  Note: deepseek-v4-pro continues after Sept 14, 2026 with billing unchanged (per DeepSeek announcement).') -ForegroundColor DarkGray

    $_ProfileHelpers.WriteSection('Concerns (DeepSeek)')
    $concerns = New-Object System.Collections.Generic.List[string]
    if (-not [bool]$resp.is_available) {
        $concerns.Add('[CRITICAL] is_available=false: account cannot make API calls')
    }
    if ($balances.ContainsKey('USD') -and $balances['USD'] -le $LowBalanceUsd) {
        $concerns.Add(('[LOW] USD balance ${0} at or below threshold ${1}' -f ($_ProfileHelpers.FormatInvariant($balances['USD'], 'N2')), ($_ProfileHelpers.FormatInvariant($LowBalanceUsd, 'N2'))))
    }
    if ($balances.ContainsKey('CNY') -and $balances['CNY'] -le $LowBalanceCny) {
        $concerns.Add(('[LOW] CNY balance {0} at or below threshold {1}' -f ($_ProfileHelpers.FormatInvariant($balances['CNY'], 'N2')), ($_ProfileHelpers.FormatInvariant($LowBalanceCny, 'N2'))))
    }
    # Compare per currency: adding CNY to USD is not a meaningful quantity.
    $positive = @($balances.GetEnumerator() | Where-Object { $_.Value -gt 0 })
    if ($balances.Count -gt 0 -and $positive.Count -eq 0) {
        $concerns.Add('[CRITICAL] All reported balances are zero')
    }
    if ((Get-Date) -gt $pricingAsOf.AddMonths(6)) {
        $concerns.Add(('Pricing table last verified {0:yyyy-MM}; token estimates may be stale.' -f $pricingAsOf))
    }
    if ($concerns.Count -eq 0) {
        Write-Host '  No concerns flagged.' -ForegroundColor Green
    } else {
        foreach ($c in $concerns) { Write-Host ('  - ' + $c) -ForegroundColor Yellow }
    }

    return $resp
}

# --- Get-KimiUsage ---------------------------------------------------------
# Queries Kimi Code's private membership-usage endpoint. The schema is
# observed rather than a documented public contract, so all fields are handled
# defensively. Stashes the parsed response in $Global:kimiLastQuery and returns it.

function Get-KimiUsage {
<#
.SYNOPSIS
    Queries Kimi Code membership quota, rolling limits, and Extra Usage status.
.DESCRIPTION
    Calls the private https://api.kimi.com/coding/v1/usages endpoint with the
    Kimi Code API key in $env:KIMI_CODE_PLAN_API_KEY. Reports membership details, weekly
    quota, rolling rate windows, local reset times, concurrent-session limit,
    aggregate quota, and optional Extra Usage wallet fields. Stores the parsed
    response in $Global:kimiLastQuery and returns it.
.PARAMETER ApiKey
    Kimi Code API key. Defaults to $env:KIMI_CODE_PLAN_API_KEY.
.PARAMETER BaseUrl
    Kimi Code OpenAI-compatible base URL. Defaults to KIMI_CODE_BASE_URL, then
    https://api.kimi.com/coding/v1. The function appends /usages.
.PARAMETER TimeoutSec
    HTTP request timeout in seconds. Defaults to the upstream client's 8 seconds.
.PARAMETER LowPercent
    Remaining-percent threshold at or below which a quota is reported as LOW.
.PARAMETER CriticalPercent
    Remaining-percent threshold at or below which a quota is reported as CRITICAL.
.PARAMETER ResetWarnHours
    Report an informational concern when a quota resets within this many hours.
.PARAMETER All
    When supplied, prints the raw API response inline. Otherwise the raw
    response stays in $Global:kimiLastQuery.
.EXAMPLE
    Get-KimiUsage
.EXAMPLE
    Get-KimiUsage -LowPercent 25 -CriticalPercent 10 -All
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    [CmdletBinding()]
    param(
        [string]$ApiKey = $env:KIMI_CODE_PLAN_API_KEY,
        [string]$BaseUrl = $env:KIMI_CODE_BASE_URL,
        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 8,
        [ValidateRange(0, 100)]
        [int]$LowPercent = 30,
        [ValidateRange(0, 100)]
        [int]$CriticalPercent = 10,
        [ValidateRange(0, 8760)]
        [int]$ResetWarnHours = 1,
        [switch]$All
    )

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    if ([string]::IsNullOrWhiteSpace($ApiKey)) { $ApiKey = $_ProfileHelpers.GetAiApiKey('KIMI_CODE_PLAN_API_KEY') }
    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        Write-Error 'KIMI_CODE_PLAN_API_KEY not set (env var or -ApiKey).'
        return
    }
    if ($CriticalPercent -gt $LowPercent) {
        Write-Error 'CriticalPercent must be less than or equal to LowPercent.'
        return
    }

    $headers = @{
        Accept        = 'application/json'
        Authorization = "Bearer $ApiKey"
    }
    if ([string]::IsNullOrWhiteSpace($BaseUrl)) { $BaseUrl = 'https://api.kimi.com/coding/v1' }
    $usageUrl = $BaseUrl.TrimEnd('/') + '/usages'
    try {
        $resp = Invoke-RestMethod -Uri $usageUrl -Headers $headers -Method GET -TimeoutSec $TimeoutSec -ErrorAction Stop
    } catch {
        Write-Error "Kimi API call failed: $($_.Exception.Message)"
        Write-Host "  Fallback: run '/usage' in Kimi Code CLI or check the Kimi Code Console." -ForegroundColor DarkGray
        return
    }

    $Global:kimiLastQuery = $resp

    $_ProfileHelpers.WriteSection('Raw API response (Kimi Code)')
    if ($All) { $resp | ConvertTo-Json -Depth 8 | Out-Host }
    else      { Write-Host '  (suppressed; stored in $Global:kimiLastQuery. Use -All to display inline.)' -ForegroundColor DarkGray }

    $_ProfileHelpers.WriteSection('Membership summary (Kimi Code)')
    [pscustomobject]@{
        Membership       = if ($resp.user -and $resp.user.membership) { $resp.user.membership.level } else { 'n/a' }
        Subscription     = if ($resp.PSObject.Properties['subType']) { $resp.subType } else { 'n/a' }
        Authentication   = if ($resp.authentication) { $resp.authentication.method } else { 'n/a' }
        Parallel_Limit   = if ($resp.parallel -and $null -ne $resp.parallel.limit) { $_ProfileHelpers.FormatInvariant($resp.parallel.limit, 'G') } else { 'n/a' }
    } | Format-Table -AutoSize | Out-Host

    # Normalize weekly and rolling quota objects before formatting them together.
    # Prefer each available `usages` window independently, then retain legacy
    # windows that have no equivalent in the newer response.
    $quotaItems = New-Object System.Collections.Generic.List[object]
    $usages = if ($null -ne $resp.PSObject.Properties['usages']) { $resp.usages } else { $null }
    if ($usages -and ($usages.limit_5h -or $usages.limit_7d)) {
        foreach ($pair in @(
            @{ Key = 'limit_5h'; Label = '5h' },
            @{ Key = 'limit_7d'; Label = 'Weekly' }
        )) {
            $block = $usages.($pair.Key)
            if (-not $block) { continue }
            $quotaItems.Add([pscustomobject]@{
                Label        = $pair.Label
                UsedRatio    = if ($null -ne $block.used_ratio) { [double]$block.used_ratio } else { $null }
                ResetInstant = ($_ProfileHelpers.ConvertToResetTime($block.reset_time))
                Detail       = $null
            })
        }
    }
    if ($resp.usage -and -not ($usages -and $usages.limit_7d)) {
        $weeklyLabel = if ($resp.usage.name) { $resp.usage.name } elseif ($resp.usage.title) { $resp.usage.title } else { 'Weekly limit' }
        $quotaItems.Add([pscustomobject]@{ Label = $weeklyLabel; Detail = $resp.usage })
    }
    $limitIndex = 0
    foreach ($limitItem in @($resp.limits)) {
        if (-not $limitItem) { continue }
        $limitIndex++
        $detail = if ($limitItem.detail) { $limitItem.detail } else { $limitItem }
        $duration = if ($limitItem.window -and $null -ne $limitItem.window.duration) {
            $limitItem.window.duration
        } elseif ($null -ne $limitItem.duration) {
            $limitItem.duration
        } else {
            $detail.duration
        }
        $unit = if ($limitItem.window -and $limitItem.window.timeUnit) {
            [string]$limitItem.window.timeUnit
        } elseif ($limitItem.timeUnit) {
            [string]$limitItem.timeUnit
        } else {
            [string]$detail.timeUnit
        }
        # Match by duration rather than display name so named legacy windows
        # are not duplicated when the API supplies both response formats.
        $windowHours = if ($null -ne $duration) {
            switch ($unit) {
                'TIME_UNIT_SECOND' { [double]$duration / 3600 }
                'TIME_UNIT_MINUTE' { [double]$duration / 60 }
                'TIME_UNIT_HOUR'   { [double]$duration }
                'TIME_UNIT_DAY'    { [double]$duration * 24 }
            }
        } else { $null }
        if ($usages -and (
            ($usages.limit_5h -and $windowHours -eq 5) -or
            ($usages.limit_7d -and $windowHours -eq 168)
        )) { continue }
        $unitLabel = switch ($unit) {
            'TIME_UNIT_MINUTE' { 'min' }
            'TIME_UNIT_HOUR'   { 'h' }
            'TIME_UNIT_DAY'    { 'd' }
            default            { if ($unit) { $unit } else { 'window' } }
        }
        $label = if ($limitItem.name) {
            [string]$limitItem.name
        } elseif ($limitItem.title) {
            [string]$limitItem.title
        } elseif ($limitItem.scope) {
            [string]$limitItem.scope
        } elseif ($detail.name) {
            [string]$detail.name
        } elseif ($detail.title) {
            [string]$detail.title
        } elseif ($detail.scope) {
            [string]$detail.scope
        } elseif ($null -ne $duration) {
            if ($unit -like '*MINUTE*' -and [double]$duration -ge 60 -and ([double]$duration % 60) -eq 0) {
                '{0}h limit' -f ($_ProfileHelpers.FormatInvariant(([double]$duration / 60), 'N0'))
            } else {
                "$duration$unitLabel limit"
            }
        } else {
            "Limit #$limitIndex"
        }
        $quotaItems.Add([pscustomobject]@{ Label = $label; Detail = $detail })
    }

    $_ProfileHelpers.WriteSection('Quota summary (Kimi Code)')
    $rows = New-Object System.Collections.Generic.List[object]
    $concerns = New-Object System.Collections.Generic.List[string]
    foreach ($item in $quotaItems) {
        $detail = $item.Detail
        $limit = if ($detail -and $null -ne $detail.limit) { [double]$detail.limit } else { $null }
        $used = if ($detail -and $null -ne $detail.used) { [double]$detail.used } else { $null }
        $remaining = if ($detail -and $null -ne $detail.remaining) { [double]$detail.remaining } else { $null }
        if ($null -eq $used -and $null -ne $limit -and $null -ne $remaining) { $used = $limit - $remaining }
        if ($null -eq $remaining -and $null -ne $limit -and $null -ne $used) { $remaining = $limit - $used }
        $remainingPercent = if ($null -ne $limit -and $limit -gt 0 -and $null -ne $remaining) { 100 * $remaining / $limit } else { $null }
        # Normalize both response shapes before the shared rendering and warnings.
        if (-not $detail -and $null -ne $item.UsedRatio) {
            $remainingPercent = 100 * (1 - $item.UsedRatio)
        }

        $resetText = 'n/a'
        $resetDelta = $null
        $resetValue = if (-not $detail) { $item.ResetInstant } else { $null }
        foreach ($resetKey in @('reset_at', 'resetAt', 'reset_time', 'resetTime')) {
            if ($detail -and $detail.PSObject.Properties[$resetKey] -and $detail.$resetKey) {
                # Invariant-culture conversion: a [string] cast is culture
                # sensitive and can drop the UTC offset from ISO timestamps.
                $resetValue = $_ProfileHelpers.ConvertToResetTime($detail.$resetKey)
                break
            }
        }
        if ($resetValue) {
            $resetLocal = $resetValue.LocalDateTime
            $resetDelta = $resetLocal - (Get-Date)
            if ($resetDelta.TotalSeconds -gt 0) {
                $resetText = '{0} ({1} from now)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm'), ($_ProfileHelpers.FormatDuration($resetDelta))
            } else {
                $resetText = '{0} (reset due)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm')
            }
        } else {
            foreach ($relativeKey in @('reset_in', 'resetIn', 'ttl', 'window')) {
                if ($detail -and $detail.PSObject.Properties[$relativeKey] -and $null -ne $detail.$relativeKey) {
                    $relativeSeconds = 0L
                    if ([long]::TryParse([string]$detail.$relativeKey, [ref]$relativeSeconds) -and $relativeSeconds -gt 0) {
                        $resetDelta = [TimeSpan]::FromSeconds($relativeSeconds)
                        $resetText = 'in {0}' -f ($_ProfileHelpers.FormatDuration($resetDelta))
                        break
                    }
                }
            }
        }

        $rows.Add([pscustomobject]@{
            Window            = $item.Label
            Used              = if (-not $detail -and $null -ne $item.UsedRatio) { '{0}% used' -f ($_ProfileHelpers.FormatInvariant(100 * $item.UsedRatio, 'N2')) } elseif ($null -ne $used) { $_ProfileHelpers.FormatInvariant($used, 'G') } else { 'n/a' }
            Limit             = if ($null -ne $limit) { $_ProfileHelpers.FormatInvariant($limit, 'G') } else { 'n/a' }
            Remaining         = if ($null -ne $remaining) { $_ProfileHelpers.FormatInvariant($remaining, 'G') } else { 'n/a' }
            Remaining_Percent = if ($null -ne $remainingPercent) { '{0}%' -f ($_ProfileHelpers.FormatInvariant($remainingPercent, 'N1')) } else { 'n/a' }
            Reset             = $resetText
        })

        if ($null -ne $remainingPercent) {
            if ($remainingPercent -le $CriticalPercent) {
                $concerns.Add(('[CRITICAL] {0}: only {1}% remaining' -f $item.Label, ($_ProfileHelpers.FormatInvariant($remainingPercent, 'N1'))))
            } elseif ($remainingPercent -le $LowPercent) {
                $concerns.Add(('[LOW]      {0}: {1}% remaining' -f $item.Label, ($_ProfileHelpers.FormatInvariant($remainingPercent, 'N1'))))
            }
        }
        if ($null -ne $resetDelta -and $resetDelta.TotalSeconds -gt 0 -and $resetDelta.TotalHours -le $ResetWarnHours) {
            $concerns.Add(('[INFO]     {0}: resets in {1}' -f $item.Label, ($_ProfileHelpers.FormatDuration($resetDelta))))
        }
    }
    if ($rows.Count -gt 0) { $rows | Format-Table -AutoSize -Wrap | Out-Host }
    else { Write-Host '  (no weekly or rolling quota data returned)' -ForegroundColor DarkGray }

    if ($resp.totalQuota) {
        $_ProfileHelpers.WriteSection('Aggregate quota (Kimi Code)')
        [pscustomobject]@{
            Limit     = if ($null -ne $resp.totalQuota.limit) { $_ProfileHelpers.FormatInvariant($resp.totalQuota.limit, 'G') } else { 'n/a' }
            Remaining = if ($null -ne $resp.totalQuota.remaining) { $_ProfileHelpers.FormatInvariant($resp.totalQuota.remaining, 'G') } else { 'n/a' }
        } | Format-Table -AutoSize | Out-Host
    }

    $_ProfileHelpers.WriteSection('Extra Usage (Kimi Code)')
    $wallet = $resp.boosterWallet
    if ($wallet -and $wallet.balance -and $wallet.balance.type -eq 'BOOSTER' -and [double]$wallet.balance.amount -gt 0) {
        # Upstream stores balance amounts as fixed-point cents (1,000,000 units per cent).
        $totalCentsRaw = [double]$wallet.balance.amount / 1000000
        $leftCentsRaw = if ($null -ne $wallet.balance.amountLeft) { [double]$wallet.balance.amountLeft / 1000000 } else { 0 }
        $totalCents = if ($totalCentsRaw -gt 0 -and $totalCentsRaw -lt 1) { 1 } else { [Math]::Round($totalCentsRaw) }
        $leftCents = if ($leftCentsRaw -gt 0 -and $leftCentsRaw -lt 1) { 1 } else { [Math]::Round($leftCentsRaw) }
        $monthlyLimitCents = if ($wallet.monthlyChargeLimit -and $null -ne $wallet.monthlyChargeLimit.priceInCents) { [double]$wallet.monthlyChargeLimit.priceInCents } else { 0 }
        $monthlyUsedCents = if ($wallet.monthlyUsed -and $null -ne $wallet.monthlyUsed.priceInCents) { [double]$wallet.monthlyUsed.priceInCents } else { 0 }
        $currency = if ($wallet.monthlyChargeLimit -and $wallet.monthlyChargeLimit.currency) {
            [string]$wallet.monthlyChargeLimit.currency
        } elseif ($wallet.monthlyUsed -and $wallet.monthlyUsed.currency) {
            [string]$wallet.monthlyUsed.currency
        } else {
            'USD'
        }
        [pscustomobject]@{
            Currency              = $currency
            Balance               = $_ProfileHelpers.FormatInvariant(($leftCents / 100), 'N2')
            Total                 = $_ProfileHelpers.FormatInvariant(($totalCents / 100), 'N2')
            Monthly_Limit_Enabled = [bool]$wallet.monthlyChargeLimitEnabled
            Monthly_Limit         = if ($monthlyLimitCents -gt 0) { $_ProfileHelpers.FormatInvariant(($monthlyLimitCents / 100), 'N2') } else { 'unlimited' }
            Monthly_Used          = $_ProfileHelpers.FormatInvariant(($monthlyUsedCents / 100), 'N2')
        } | Format-Table -AutoSize | Out-Host
    } else {
        Write-Host '  No Extra Usage wallet reported.' -ForegroundColor DarkGray
    }

    $_ProfileHelpers.WriteSection('Concerns (Kimi Code)')
    if (-not $resp.usage) {
        $concerns.Add('[WARN] No weekly quota data returned')
    }
    if ($concerns.Count -eq 0) {
        Write-Host '  No concerns flagged.' -ForegroundColor Green
    } else {
        foreach ($concern in $concerns) { Write-Host ('  - ' + $concern) -ForegroundColor Yellow }
    }

    return $resp
}

# --- QwenCloud Token Plan payload mapping -----------------------------------
# Maps the private console gateway payload onto the quota windows the Token
# Plan console reports. Split out of Get-QwenUsage so the mapping can be
# exercised without the network, and so a change in the console's response
# shape has a single place to be fixed. The JSON property helper it shares
# with the other usage functions lives with them.

# --- Get-QwenUsage ----------------------------------------------------------
# Queries QwenCloud Token Plan's private console quota endpoint. The browser
# session cookie is stored separately in Windows Credential Manager and is
# never copied into an environment variable or returned with query results.

function Get-QwenUsage {
<#
.SYNOPSIS
    Queries QwenCloud Token Plan five-hour, seven-day, and monthly Credit usage.
.DESCRIPTION
    Retrieves a QwenCloud console Cookie header from Windows Credential Manager,
    obtains a temporary console security token, and calls the Token Plan Personal
    quota endpoint. On first use, displays browser DevTools capture instructions
    and prompts for the Cookie using hidden input. A newly entered Cookie is saved
    only after a successful quota query.
.PARAMETER Setup
    Forces the Cookie capture and validation flow, replacing the stored value only
    when the new Cookie successfully queries quota.
.PARAMETER TimeoutSec
    HTTP timeout for each QwenCloud request.
.PARAMETER LowPercent
    Remaining-percent threshold at or below which a quota is reported as LOW.
.PARAMETER CriticalPercent
    Remaining-percent threshold at or below which a quota is reported as CRITICAL.
.PARAMETER ResetWarnHours
    Reports an informational concern when a quota resets within this many hours.
.PARAMETER All
    Prints the raw quota response. Otherwise it remains in $Global:qwenLastQuery.
.EXAMPLE
    Get-QwenUsage
.EXAMPLE
    Get-QwenUsage -Setup
.EXAMPLE
    Get-QwenUsage -LowPercent 25 -CriticalPercent 10 -All
.NOTES
    The Cookie is sensitive and session-lived. If QwenCloud rejects a stored
    session, rerun Get-QwenUsage -Setup to capture and validate a replacement.
#>
    [CmdletBinding()]
    param(
        [switch]$Setup,
        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 15,
        [ValidateRange(0, 100)]
        [int]$LowPercent = 30,
        [ValidateRange(0, 100)]
        [int]$CriticalPercent = 10,
        [ValidateRange(0, 8760)]
        [int]$ResetWarnHours = 1,
        [switch]$All,
        [Parameter(DontShow = $true)]
        [scriptblock]$QueryInvoker
    )

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    $credentialResource = 'QWEN_TOKEN_PLAN_COOKIE'
    $credentialUserName = 'qwencloud-cookie'
    $consoleOrigin = 'https://home.qwencloud.com'
    $dashboardUrl = "$consoleOrigin/billing/subscription/token-plan-individual"
    $userInfoUrl = "$consoleOrigin/tool/user/info.json"
    $gatewayAction = 'IntlBroadScopeAspnGateway'
    $usageApi = 'zeldaHttp.apikeyMgr./tokenplan/personal/api/v2/usage'
    $usageUrl = "https://cs-data.qwencloud.com/data/api.json?product=sfm_bailian&action=$gatewayAction&api=$([Uri]::EscapeDataString($usageApi))"
    $browserUserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36'

    # Read the Cookie directly from the per-user Credential Locker. It is
    # deliberately not routed through GetAiApiKey or an environment variable.
    function Get-StoredCookie {
        [void][Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType=WindowsRuntime]
        $vault = New-Object Windows.Security.Credentials.PasswordVault
        try {
            $credential = $vault.Retrieve($credentialResource, $credentialUserName)
            $credential.RetrievePassword()
            return $credential.Password
        } catch {
            return $null
        }
    }

    # Persist an already validated Cookie in the same Credential Locker used by
    # the profile's API keys, but under a distinct resource and user name.
    function Save-StoredCookie([string]$Cookie) {
        [void][Windows.Security.Credentials.PasswordVault, Windows.Security.Credentials, ContentType=WindowsRuntime]
        $vault = New-Object Windows.Security.Credentials.PasswordVault
        $credential = New-Object Windows.Security.Credentials.PasswordCredential(
            $credentialResource,
            $credentialUserName,
            $Cookie
        )
        $vault.Add($credential)
    }

    # Prompt without echoing the Cookie, then normalize and reject malformed or
    # multiline input before it can reach an HTTP header.
    function Read-NewCookie {
        Write-Host ''
        Write-Host 'QwenCloud Token Plan Cookie setup' -ForegroundColor Cyan
        Write-Host "  1. Sign in and open: $dashboardUrl"
        Write-Host '  2. Open browser DevTools > Network and reload the page.'
        Write-Host '  3. Filter for api.json, then inspect the api query parameter.'
        Write-Host "  4. Select exactly: $usageApi" -ForegroundColor Yellow
        Write-Host '     Do not select: zeldaEasy.bailian-telemetry.platform-model.getModelMonitorDataWithOss' -ForegroundColor DarkGray
        Write-Host '  5. Copy the complete Request Headers > Cookie value.'
        Write-Host ''

        $secure = Read-Host -AsSecureString -Prompt 'Paste the complete Cookie header (input hidden; blank to cancel)'
        if ($null -eq $secure -or $secure.Length -eq 0) { return $null }

        $pointer = [IntPtr]::Zero
        try {
            $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
            $cookie = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        } finally {
            if ($pointer -ne [IntPtr]::Zero) {
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
            }
        }

        $cookie = ($cookie.Trim() -replace '^Cookie:\s*', '').Trim()
        if (-not $cookie) { return $null }
        if ($cookie -match '[\r\n]') {
            throw 'The Cookie must be a single-line request-header value.'
        }
        $validPairs = @(
            $cookie.Split(';') |
                Where-Object { $_ -match '^\s*[^=;]+\s*=\s*.+$' }
        )
        if ($validPairs.Count -eq 0) {
            throw 'The Cookie does not contain a complete name=value pair.'
        }
        return $cookie
    }

    # Execute both private console requests and return only the raw quota payload
    # plus normalized limits. Cookie and secToken never leave this helper.
    function Invoke-QwenCloudUsageQuery([string]$Cookie) {
        function Send-JsonRequest(
            [System.Net.Http.HttpClient]$Client,
            [System.Net.Http.HttpRequestMessage]$Request,
            [string]$Stage
        ) {
            $response = $null
            try {
                $response = $Client.SendAsync($Request).GetAwaiter().GetResult()
                $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                $status = [int]$response.StatusCode
                if ($status -in @(301, 302, 303, 307, 308, 401, 403)) {
                    throw "[QwenAuth] $Stage rejected the console session (HTTP $status)."
                }
                if (-not $response.IsSuccessStatusCode) {
                    throw "[QwenTransient] $Stage failed with HTTP $status $($response.ReasonPhrase)."
                }
                try {
                    return $body | ConvertFrom-Json
                } catch {
                    throw "[QwenResponse] $Stage returned invalid JSON."
                }
            } finally {
                if ($null -ne $response) { $response.Dispose() }
                $Request.Dispose()
            }
        }

        function Get-CookieValue([string]$Name) {
            foreach ($segment in $Cookie.Split(';')) {
                $separator = $segment.IndexOf('=')
                if ($separator -lt 0 -or $segment.Substring(0, $separator).Trim() -cne $Name) { continue }
                $value = $segment.Substring($separator + 1).Trim()
                if ($value) { return $value }
            }
            return $null
        }

        Add-Type -AssemblyName System.Net.Http
        $handler = New-Object System.Net.Http.HttpClientHandler
        $handler.AllowAutoRedirect = $false
        # Automatic cookie management replaces a manually supplied Cookie header
        # with the handler's empty CookieContainer, producing ConsoleNeedLogin.
        $handler.UseCookies = $false
        $client = New-Object System.Net.Http.HttpClient($handler)
        $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)

        try {
            $userRequest = New-Object System.Net.Http.HttpRequestMessage(
                [System.Net.Http.HttpMethod]::Get,
                $userInfoUrl
            )
            [void]$userRequest.Headers.TryAddWithoutValidation('Accept', 'application/json, text/plain, */*')
            [void]$userRequest.Headers.TryAddWithoutValidation('Cookie', $Cookie)
            [void]$userRequest.Headers.TryAddWithoutValidation('Referer', "$consoleOrigin/")
            [void]$userRequest.Headers.TryAddWithoutValidation('User-Agent', $browserUserAgent)
            $userPayload = Send-JsonRequest $client $userRequest 'QwenCloud session lookup'
            $userData = $_ProfileHelpers.GetAiUsageJsonProperty($userPayload, 'data')
            $secToken = $_ProfileHelpers.GetAiUsageJsonProperty($userData, 'secToken')
            $errorCode = [string]($_ProfileHelpers.GetAiUsageJsonProperty($userPayload, 'code'))
            if ($errorCode -eq 'ConsoleNeedLogin' -or $secToken -isnot [string] -or -not $secToken) {
                throw '[QwenAuth] QwenCloud requires a fresh console login.'
            }

            $cornerstoneParam = [ordered]@{
                domain      = 'home.qwencloud.com'
                consoleSite = 'QWENCLOUD'
                console     = 'ONE_CONSOLE'
                xsp_lang    = 'en-US'
                protocol    = 'V2'
                productCode = 'p_efm'
            }
            $requestParams = [ordered]@{
                Api  = $usageApi
                Data = @{ cornerstoneParam = $cornerstoneParam }
                V    = '1.0'
            } | ConvertTo-Json -Depth 6 -Compress
            $form = New-Object 'System.Collections.Generic.Dictionary[string,string]'
            $form.Add('product', 'sfm_bailian')
            $form.Add('action', $gatewayAction)
            $form.Add('region', 'ap-southeast-1')
            $form.Add('sec_token', $secToken)
            $form.Add('params', $requestParams)

            $usageRequest = New-Object System.Net.Http.HttpRequestMessage(
                [System.Net.Http.HttpMethod]::Post,
                $usageUrl
            )
            $usageRequest.Content = New-Object System.Net.Http.FormUrlEncodedContent($form)
            [void]$usageRequest.Headers.TryAddWithoutValidation('Accept', 'application/json, text/plain, */*')
            [void]$usageRequest.Headers.TryAddWithoutValidation('Cookie', $Cookie)
            [void]$usageRequest.Headers.TryAddWithoutValidation('Origin', $consoleOrigin)
            [void]$usageRequest.Headers.TryAddWithoutValidation('Referer', $dashboardUrl)
            [void]$usageRequest.Headers.TryAddWithoutValidation('User-Agent', $browserUserAgent)
            [void]$usageRequest.Headers.TryAddWithoutValidation('X-Requested-With', 'XMLHttpRequest')
            $csrf = Get-CookieValue 'login_aliyunid_csrf'
            if (-not $csrf) { $csrf = Get-CookieValue 'csrf' }
            if ($csrf) {
                [void]$usageRequest.Headers.TryAddWithoutValidation('x-xsrf-token', $csrf)
                [void]$usageRequest.Headers.TryAddWithoutValidation('x-csrf-token', $csrf)
            }

            $payload = Send-JsonRequest $client $usageRequest 'QwenCloud usage lookup'
            return $_ProfileHelpers.ConvertFromQwenCloudUsagePayload($payload)
        } catch [System.Threading.Tasks.TaskCanceledException] {
            throw '[QwenTransient] QwenCloud usage query timed out.'
        } catch [System.Net.Http.HttpRequestException] {
            throw "[QwenTransient] QwenCloud usage query failed: $($_.Exception.Message)"
        } finally {
            $client.Dispose()
            $handler.Dispose()
            $secToken = $null
        }
    }

    if ($CriticalPercent -gt $LowPercent) {
        Write-Error 'CriticalPercent must be less than or equal to LowPercent.'
        return
    }

    $newCookie = $false
    $cookie = if ($Setup) { $null } else { Get-StoredCookie }
    if (-not $cookie) {
        if (-not $Setup) {
            Write-Host 'No stored QwenCloud Cookie was found; starting setup.' -ForegroundColor Yellow
        }
        try {
            $cookie = Read-NewCookie
        } catch {
            Write-Error $_.Exception.Message
            return
        }
        if (-not $cookie) {
            Write-Host 'QwenCloud Cookie setup cancelled; no credential was changed.' -ForegroundColor Yellow
            return
        }
        $newCookie = $true
    }

    try {
        $query = if ($QueryInvoker) {
            & $QueryInvoker $cookie
        } else {
            Invoke-QwenCloudUsageQuery $cookie
        }
    } catch {
        $message = $_.Exception.Message
        if ($message.StartsWith('[QwenAuth]', [StringComparison]::Ordinal)) {
            $prefix = if ($newCookie) { 'The entered QwenCloud Cookie was rejected and was not saved.' } else { 'The stored QwenCloud Cookie is invalid or expired.' }
            Write-Error "$prefix Run: Get-QwenUsage -Setup"
        } elseif ($message.StartsWith('[QwenTransient]', [StringComparison]::Ordinal)) {
            Write-Error "$($message.Substring('[QwenTransient]'.Length).Trim()) The stored Cookie was retained."
        } else {
            Write-Error $message
        }
        $cookie = $null
        return
    }

    if ($newCookie) {
        try {
            Save-StoredCookie $cookie
            Write-Host 'Validated and saved the QwenCloud Cookie in Windows Credential Manager.' -ForegroundColor Green
        } catch {
            Write-Error "Quota query succeeded, but the Cookie could not be saved: $($_.Exception.Message)"
            $cookie = $null
            return
        }
    }
    $cookie = $null

    $Global:qwenLastQuery = $query.Raw
    $_ProfileHelpers.WriteSection('Raw API response (QwenCloud Token Plan)')
    if ($All) { $query.Raw | ConvertTo-Json -Depth 10 | Out-Host }
    else      { Write-Host '  (suppressed; stored in $Global:qwenLastQuery. Use -All to display inline.)' -ForegroundColor DarkGray }

    $_ProfileHelpers.WriteSection('Quota summary (QwenCloud Token Plan)')
    $rows = New-Object System.Collections.Generic.List[object]
    $concerns = New-Object System.Collections.Generic.List[string]
    $now = [DateTimeOffset]::Now
    foreach ($limit in @($query.Limits)) {
        $usedPercent = [Math]::Max(0.0, [Math]::Min(100.0, [double]$limit.UsedPercent))
        $remainingPercent = 100 - $usedPercent
        $status = if ($usedPercent -ge 100) {
            'EXHAUSTED'
        } elseif ($remainingPercent -le $CriticalPercent) {
            'CRITICAL'
        } elseif ($remainingPercent -le $LowPercent) {
            'LOW'
        } else {
            'OK'
        }

        $resetText = 'n/a'
        if ($limit.ResetAt -is [DateTimeOffset]) {
            $resetLocal = $limit.ResetAt.ToLocalTime()
            $delta = $resetLocal - $now
            if ($delta.TotalSeconds -gt 0) {
                $resetText = '{0} ({1} from now)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm'), ($_ProfileHelpers.FormatDuration($delta))
                if ($delta.TotalHours -le $ResetWarnHours) {
                    $concerns.Add(('[INFO] {0}: resets in {1}' -f $limit.Window, ($_ProfileHelpers.FormatDuration($delta))))
                }
            } else {
                $resetText = '{0} (reset due)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm')
            }
        }

        $rows.Add([pscustomobject]@{
            Window    = $limit.Window
            Used      = '{0:N1}%' -f $usedPercent
            Remaining = '{0:N1}%' -f $remainingPercent
            Status    = $status
            Reset     = $resetText
        })
        if ($status -ne 'OK') {
            $concerns.Add(('[{0}] {1}: {2:N1}% remaining' -f $status, $limit.Window, $remainingPercent))
        }
    }
    $rows | Format-Table -AutoSize -Wrap | Out-Host

    $_ProfileHelpers.WriteSection('Concerns (QwenCloud Token Plan)')
    if ($concerns.Count -eq 0) {
        Write-Host '  No concerns flagged.' -ForegroundColor Green
    } else {
        foreach ($concern in $concerns) { Write-Host ('  - ' + $concern) -ForegroundColor Yellow }
    }

    return $query.Raw
}

# --- Get-AgyUsage ----------------------------------------------------------
# Queries Antigravity's private cloudcode-pa retrieveUserQuotaSummary API endpoint.
# Extracts generic credentials from Windows Credential Manager under 'gemini:antigravity'.
# Stashes the parsed response in $Global:agyLastQuery and returns it.

function Get-AgyUsage {
<#
.SYNOPSIS
    Queries Google Antigravity CLI model quotas and remaining requests.
.DESCRIPTION
    Retrieves the active Google OAuth token for "gemini:antigravity" from the Windows
    Credential Manager using Win32 CredRead, reads the active project from the Antigravity cache,
    and calls the private cloudcode-pa retrieveUserQuotaSummary API endpoint. Reports remaining fraction,
    limit status, and reset times for each Gemini model.
.PARAMETER Project
    Google Cloud Project ID. Defaults to the value cached in ~/.gemini/antigravity-cli/cache/default_project_id.txt.
.PARAMETER TimeoutSec
    HTTP request timeout in seconds. Defaults to 8.
.PARAMETER All
    When supplied, prints the raw API response inline. Otherwise, the raw response is stored in $Global:agyLastQuery.
.EXAMPLE
    Get-AgyUsage
.EXAMPLE
    Get-AgyUsage -All
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    [CmdletBinding()]
    param(
        [string]$Project,
        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 8,
        [ValidateRange(0, 100)]
        [int]$LowPercent = 30,
        [ValidateRange(0, 100)]
        [int]$CriticalPercent = 10,
        [ValidateRange(0, 8760)]
        [int]$ResetWarnHours = 1,
        [switch]$All
    )

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    if ($CriticalPercent -gt $LowPercent) {
        Write-Error 'CriticalPercent must be less than or equal to LowPercent.'
        return
    }

    # 1. Define C# type for CredRead if not already loaded in the session
    if (-not ([System.Management.Automation.PSTypeName]'AgyCredentialHelper').Type) {
        $code = @"
        using System;
        using System.Runtime.InteropServices;
        using System.Text;

        public class AgyCredentialHelper {
            [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
            public static extern bool CredRead(string target, uint type, int reserved, out IntPtr credentialPtr);
            
            [DllImport("advapi32.dll", EntryPoint = "CredFree", SetLastError = true)]
            public static extern void CredFree(IntPtr credentialPtr);
            
            [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
            public struct CREDENTIAL {
                public uint Flags;
                public uint Type;
                public string TargetName;
                public string Comment;
                public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
                public uint CredentialBlobSize;
                public IntPtr CredentialBlob;
                public uint Persist;
                public uint AttributeCount;
                public IntPtr Attributes;
                public string TargetAlias;
                public string UserName;
            }
            
            public static string GetSecret(string target) {
                IntPtr credPtr;
                if (CredRead(target, 1, 0, out credPtr)) {
                    try {
                        CREDENTIAL cred = (CREDENTIAL)Marshal.PtrToStructure(credPtr, typeof(CREDENTIAL));
                        if (cred.CredentialBlobSize > 0) {
                            byte[] blob = new byte[cred.CredentialBlobSize];
                            Marshal.Copy(cred.CredentialBlob, blob, 0, (int)cred.CredentialBlobSize);
                            return Encoding.UTF8.GetString(blob);
                        }
                    } finally {
                        CredFree(credPtr);
                    }
                }
                return null;
            }
        }
"@
        Add-Type -TypeDefinition $code -ErrorAction SilentlyContinue
    }

    # 2. Extract token from the Windows Credential Manager keyring
    $secretRaw = [AgyCredentialHelper]::GetSecret("gemini:antigravity")
    if (-not $secretRaw) {
        Write-Error "Failed to retrieve Antigravity credentials from Windows Credential Manager."
        Write-Host "Ensure that agy is logged in and active." -ForegroundColor Yellow
        return
    }

    $secretJson = $null
    try {
        $secretJson = ConvertFrom-Json $secretRaw
    } catch {
        Write-Error "Failed to parse keyring secret JSON."
        return
    }

    $accessToken = $secretJson.token.access_token
    if (-not $accessToken) {
        Write-Error "No access_token found in Antigravity credentials."
        return
    }

    # 3. Resolve Project ID
    if ([string]::IsNullOrWhiteSpace($Project)) {
        $projectFile = "$env:USERPROFILE\.gemini\antigravity-cli\cache\default_project_id.txt"
        if (Test-Path $projectFile) {
            $Project = (Get-Content $projectFile).Trim()
        } else {
            $Project = "default-cli-project"
        }
    }

    # 4. Invoke Quota Summary endpoints with fallback
    $headers = @{
        "Authorization" = "Bearer $accessToken"
        "Content-Type"  = "application/json"
        "User-Agent"    = "vscode/1.X.X (Antigravity/4.3.0)"
    }
    $body = @{ "project" = $Project } | ConvertTo-Json

    $endpoints = @(
        "https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary",
        "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary"
    )

    $resp = $null
    $success = $false
    foreach ($url in $endpoints) {
        try {
            $resp = Invoke-RestMethod -Uri $url -Method Post -Headers $headers -Body $body -TimeoutSec $TimeoutSec -ErrorAction Stop
            $success = $true
            break
        } catch {
            # Fallback to the next endpoint
        }
    }

    if (-not $success) {
        Write-Error "Antigravity retrieveUserQuotaSummary API call failed on all endpoints."
        return
    }

    $Global:agyLastQuery = $resp

    $_ProfileHelpers.WriteSection('Raw API response (Antigravity)')
    if ($All) { 
        $resp | ConvertTo-Json -Depth 8 | Out-Host 
    } else { 
        Write-Host '  (suppressed; stored in $Global:agyLastQuery. Use -All to display inline.)' -ForegroundColor DarkGray 
    }

    $_ProfileHelpers.WriteSection('Antigravity Grouped Quota Status')

    $concerns = New-Object System.Collections.Generic.List[string]

    foreach ($group in $resp.groups) {
        $groupDesc = if ($group.description) { " ($($group.description))" } else { "" }
        Write-Host "  * Group: $($group.displayName)$groupDesc" -ForegroundColor Cyan
        
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($bucket in $group.buckets) {
            $percentVal = [double]($bucket.remainingFraction * 100)
            
            $statusText = 'Quota available'
            if ($percentVal -lt 100.0) {
                if ($bucket.resetTime) {
                    $resetDto = [DateTimeOffset]::MinValue
                    if ([DateTimeOffset]::TryParse($bucket.resetTime, [ref]$resetDto)) {
                        $resetLocal = $resetDto.ToLocalTime().LocalDateTime
                        $resetDelta = $resetLocal - (Get-Date)
                        if ($resetDelta.TotalSeconds -gt 0) {
                            $h = [math]::Floor($resetDelta.TotalHours)
                            $m = $resetDelta.Minutes
                            $statusText = 'Refreshes in {0}h {1}m' -f $h, $m
                        } else {
                            $statusText = 'Reset due'
                        }
                    }
                }
            }

            $resetLocalStr = 'n/a'
            if ($bucket.resetTime) {
                $resetDto = [DateTimeOffset]::MinValue
                if ([DateTimeOffset]::TryParse($bucket.resetTime, [ref]$resetDto)) {
                    $resetLocalStr = $resetDto.ToLocalTime().LocalDateTime.ToString('yyyy-MM-dd HH:mm')
                }
            }

            $rows.Add([pscustomobject]@{
                Window      = $bucket.window
                Limit_Name  = $bucket.displayName
                Remaining   = '{0:N2}%' -f $percentVal
                Status      = $statusText
                Reset_Local = $resetLocalStr
            })

            # Check concerns thresholds
            if ($percentVal -le $CriticalPercent) {
                $concerns.Add(("[CRITICAL] {0} ({1}): only {2:N2}% remaining" -f $group.displayName, $bucket.displayName, $percentVal))
            } elseif ($percentVal -le $LowPercent) {
                $concerns.Add(("[LOW]      {0} ({1}): {2:N2}% remaining" -f $group.displayName, $bucket.displayName, $percentVal))
            }

            # Check reset time proximity warnings
            if ($bucket.resetTime) {
                $resetDto = [DateTimeOffset]::MinValue
                if ([DateTimeOffset]::TryParse($bucket.resetTime, [ref]$resetDto)) {
                    $resetLocal = $resetDto.ToLocalTime().LocalDateTime
                    $resetDelta = $resetLocal - (Get-Date)
                    if ($resetDelta.TotalSeconds -gt 0 -and $resetDelta.TotalHours -le $ResetWarnHours) {
                        $concerns.Add(("[INFO]     {0} ({1}): resets in {2}" -f $group.displayName, $bucket.displayName, ($_ProfileHelpers.FormatDuration($resetDelta))))
                    }
                }
            }
        }
        $rows | Format-Table -AutoSize | Out-Host
    }

    $_ProfileHelpers.WriteSection('Concerns (Antigravity)')
    if ($concerns.Count -eq 0) {
        Write-Host '  No concerns flagged.' -ForegroundColor Green
    } else {
        foreach ($concern in $concerns) {
            if ($concern -like '*CRITICAL*') {
                Write-Host ('  - ' + $concern) -ForegroundColor Red
            } elseif ($concern -like '*LOW*') {
                Write-Host ('  - ' + $concern) -ForegroundColor Yellow
            } else {
                Write-Host ('  - ' + $concern) -ForegroundColor Gray
            }
        }
    }

    return $resp
}

# --- Get-OpencodeGoUsage ---------------------------------------------------
# Queries OpenCode Go's usage-window API with the workspace API key issued by
# the OpenCode Console. Percentages are USED percent, so higher is worse.
# Stashes the parsed response in $Global:opencodeGoLastQuery and returns it.

function Get-OpencodeGoUsage {
    <#
.SYNOPSIS
    Queries OpenCode Go subscription usage windows (rolling, weekly, monthly).
.DESCRIPTION
    Calls https://opencode.ai/zen/go/v1/usage with a workspace API key.
    An explicit -ApiKey takes precedence. Otherwise GetAiApiKey resolves
    OPENCODE_GO_API_KEY from the process environment, Windows Credential Manager,
    then legacy User environment variables. If unavailable, falls back to
    $env:OPENCODE_API_KEY, then the "opencode-go" entry in the OpenCode CLI
    auth store (auth.json).
    Save the Go key with Set-AiApiKeysCS. Load-AiApiKeysFromCS loads it into
    the current process and runs automatically when the profile starts.
    Reports the upstream status, used percent, and local reset time for each
    window.

    Percentages are USED percent, so higher is worse. OpenCode documents the
    allowances as a 5-hour window worth 20% of the monthly limit, a weekly
    window worth 50%, and the monthly window itself at 100%. The upstream
    'rate-limited' status is reported as CRITICAL regardless of percent.

    Stores the parsed response in $Global:opencodeGoLastQuery and returns it.
.PARAMETER ApiKey
    OpenCode Go workspace API key. When omitted, uses GetAiApiKey for
    OPENCODE_GO_API_KEY, then $env:OPENCODE_API_KEY (shared with the Zen
    provider), then the OpenCode CLI auth store. Save the Go key with Set-AiApiKeysCS.
.PARAMETER TimeoutSec
    HTTP request timeout in seconds. Defaults to 15.
.PARAMETER LowPercent
    Used-percent threshold at or above which a window is reported as LOW.
.PARAMETER CriticalPercent
    Used-percent threshold at or above which a window is reported as CRITICAL.
.PARAMETER ResetWarnHours
    Report an informational concern when a window resets within this many hours.
.PARAMETER All
    When supplied, prints the raw API response inline. Otherwise the raw
    response stays in $Global:opencodeGoLastQuery.
.EXAMPLE
    Get-OpencodeGoUsage
.EXAMPLE
    Get-OpencodeGoUsage -LowPercent 60 -CriticalPercent 85 -All
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
    Requires an active Go or Go Plus subscription; the API returns HTTP 403
    otherwise. Upstream does not expose the credit balance on this endpoint
    (anomalyco/opencode#44189), so only the three usage windows are reported.
#>
    [CmdletBinding()]
    param(
        [string]$ApiKey,
        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 15,
        [ValidateRange(0, 100)]
        [int]$LowPercent = 80,
        [ValidateRange(0, 100)]
        [int]$CriticalPercent = 95,
        [ValidateRange(0, 8760)]
        [int]$ResetWarnHours = 1,
        [switch]$All,
        [Parameter(DontShow = $true)]
        [scriptblock]$QueryInvoker
    )

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    # These are used-percent thresholds, so the critical level sits above the low
    # level (the opposite ordering from the remaining-percent providers).
    if ($CriticalPercent -lt $LowPercent) {
        Write-Error 'CriticalPercent must be greater than or equal to LowPercent.'
        return
    }

    # Reuse the profile's credential lookup so a newly saved Go key works even
    # before Load-AiApiKeysFromCS runs. Keep the shared Zen key as a fallback.
    if ([string]::IsNullOrWhiteSpace($ApiKey)) { $ApiKey = $_ProfileHelpers.GetAiApiKey('OPENCODE_GO_API_KEY') }
    if ([string]::IsNullOrWhiteSpace($ApiKey)) { $ApiKey = $env:OPENCODE_API_KEY }

    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        $authFile = if ($env:XDG_DATA_HOME) {
            Join-Path $env:XDG_DATA_HOME 'opencode\auth.json'
        } else {
            Join-Path $HOME '.local\share\opencode\auth.json'
        }
        if (Test-Path -LiteralPath $authFile) {
            try {
                $entry = (Get-Content -LiteralPath $authFile -Raw | ConvertFrom-Json).'opencode-go'
                if ($entry -and $entry.type -eq 'api' -and $entry.key) { $ApiKey = [string]$entry.key }
            } catch {
                Write-Host ("  Could not read the OpenCode auth store: {0}" -f $_.Exception.Message) -ForegroundColor DarkGray
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($ApiKey)) {
        Write-Error 'No OpenCode Go API key found. Save OPENCODE_GO_API_KEY with Set-AiApiKeysCS, run /connect in OpenCode, or set OPENCODE_GO_API_KEY / OPENCODE_API_KEY; keys are issued at https://opencode.ai/auth.'
        return
    }

    # Translate the documented HTTP failures into tagged messages so the caller
    # can tell a bad key from a missing subscription from a transient fault.
    function Invoke-OpencodeGoUsageQuery([string]$Key) {
        try {
            return Invoke-RestMethod -Uri 'https://opencode.ai/zen/go/v1/usage' -Headers @{ Authorization = "Bearer $Key"; Accept = 'application/json' } -Method GET -TimeoutSec $TimeoutSec -ErrorAction Stop
        } catch [System.Threading.Tasks.TaskCanceledException] {
            throw '[GoTransient] The OpenCode Go usage query timed out.'
        } catch {
            $status = $null
            if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
                $status = [int]$_.Exception.Response.StatusCode
            }
            if ($status -eq 401) {
                throw '[GoAuth] OpenCode Go rejected the API key. Get a fresh key from https://opencode.ai/auth. To replace a saved Go key, run Set-AiApiKeysCS -Force, then Load-AiApiKeysFromCS. If using -ApiKey, OPENCODE_API_KEY, or /connect credentials, update that source instead.'
            }
            if ($status -eq 403) {
                throw '[GoSubscription] An OpenCode Go subscription is required for this key.'
            }
            if ($null -ne $status) {
                throw ("[GoTransient] The OpenCode Go usage query failed with HTTP {0}." -f $status)
            }
            throw ("[GoTransient] The OpenCode Go usage query failed: {0}" -f $_.Exception.Message)
        }
    }

    try {
        $resp = if ($QueryInvoker) { & $QueryInvoker $ApiKey } else { Invoke-OpencodeGoUsageQuery $ApiKey }
    } catch {
        Write-Error $_.Exception.Message
        return
    }

    # Defensive: an intermediary can return HTTP 200 with an error envelope.
    if ($null -eq $resp -or ($resp.PSObject.Properties['type'] -and $resp.type -eq 'error')) {
        Write-Error 'OpenCode Go returned no usage payload.'
        return
    }

    $Global:opencodeGoLastQuery = $resp

    $_ProfileHelpers.WriteSection('Raw API response (OpenCode Go)')
    if ($All) { $resp | ConvertTo-Json -Depth 8 | Out-Host }
    else      { Write-Host '  (suppressed; stored in $Global:opencodeGoLastQuery. Use -All to display inline.)' -ForegroundColor DarkGray }

    $usage = if ($resp.PSObject.Properties['usage'] -and $resp.usage) { $resp.usage } else { $resp }

    $_ProfileHelpers.WriteSection('Usage summary (OpenCode Go)')
    $windowNames = [ordered]@{ Rolling = 'Rolling'; Weekly = 'Weekly'; Monthly = 'Monthly' }
    $rows = New-Object System.Collections.Generic.List[object]
    $concerns = New-Object System.Collections.Generic.List[string]
    $now = Get-Date
    foreach ($key in $windowNames.Keys) {
        $window = $usage.$key
        if ($null -eq $window) { continue }
        $label = $windowNames[$key]

        # percent arrives as a JSON number; parse tolerantly in case it is a string.
        $percent = $null
        if ($null -ne $window.percent) {
            $parsed = 0.0
            if ([double]::TryParse([string]$window.percent, [ref]$parsed)) { $percent = $parsed }
        }
        $status = if ($window.status) { [string]$window.status } else { 'unknown' }

        $resetText = 'n/a'
        $resetDelta = $null
        if ($window.resetsAt) {
            $resetDto = [DateTimeOffset]::MinValue
            if ([DateTimeOffset]::TryParse([string]$window.resetsAt, [ref]$resetDto)) {
                $resetLocal = $resetDto.ToLocalTime().LocalDateTime
                $resetDelta = $resetLocal - $now
                if ($resetDelta.TotalSeconds -gt 0) {
                    $resetText = '{0} ({1} from now)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm'), ($_ProfileHelpers.FormatDuration($resetDelta))
                } else {
                    $resetText = '{0} (reset due)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm')
                }
            }
        }

        $rows.Add([pscustomobject]@{
            Window = $label
            Status = $status
            Used   = if ($null -ne $percent) { '{0:N1}%' -f $percent } else { 'n/a' }
            Resets = $resetText
        })

        if ($status -eq 'rate-limited') {
            $concerns.Add(('[CRITICAL] {0}: upstream reports rate-limited' -f $label))
        } elseif ($null -ne $percent) {
            if ($percent -ge $CriticalPercent) {
                $concerns.Add(('[CRITICAL] {0}: {1:N1}% used (>= {2}%)' -f $label, $percent, $CriticalPercent))
            } elseif ($percent -ge $LowPercent) {
                $concerns.Add(('[LOW]      {0}: {1:N1}% used (>= {2}%)' -f $label, $percent, $LowPercent))
            }
        }
        if ($null -ne $resetDelta -and $resetDelta.TotalSeconds -gt 0 -and $resetDelta.TotalHours -le $ResetWarnHours) {
            $concerns.Add(('[INFO]     {0}: resets in {1}' -f $label, ($_ProfileHelpers.FormatDuration($resetDelta))))
        }
    }
    if ($rows.Count -gt 0) { $rows | Format-Table -AutoSize -Wrap | Out-Host }
    else { Write-Host '  (no usage windows returned)' -ForegroundColor DarkGray }

    $_ProfileHelpers.WriteSection('Concerns (OpenCode Go)')
    if ($concerns.Count -eq 0) {
        Write-Host '  No concerns flagged.' -ForegroundColor Green
    } else {
        foreach ($concern in $concerns) { Write-Host ('  - ' + $concern) -ForegroundColor Yellow }
    }

    return $resp
}

# --- Shared helpers for the Claude and Codex usage queries ------------------
# Both providers expose subscription quota only through private endpoints that
# their own CLIs call, and both CLIs keep an OAuth token on disk. These helpers
# read those tokens, speak to the endpoints, and map the responses onto the
# same window rows the other Get-*Usage functions report.

function Get-CodexUsage {
    <#
.SYNOPSIS
    Queries the Codex (ChatGPT plan) rate-limit windows and credit balance.
.DESCRIPTION
    Reads the ChatGPT OAuth token that the Codex CLI stores in
    %USERPROFILE%\.codex\auth.json (or $CODEX_HOME\auth.json) and calls
    https://chatgpt.com/backend-api/wham/usage, the endpoint the Codex CLI
    itself uses. Reports the used percent and reset time of every rate-limit
    window the account has, plus the credit balance and the workspace spend
    limit when the backend returns them.

    The window a response slot belongs to is decided by its
    limit_window_seconds, never by its position: a Team plan reports the
    weekly window in primary_window and leaves secondary_window null, and
    OpenAI has both added and removed the short window without notice.

    The percentages are used percent, so higher is worse.

    A Codex access token lasts about an hour. When the stored token has
    expired the refresh token is used to obtain a new one; the rotated pair is
    written back to auth.json so the Codex CLI keeps working, but only when
    the stored refresh token still matches the one that was used.
.PARAMETER AccessToken
    ChatGPT OAuth access token. When omitted, the token is read from the
    Codex CLI auth store, then from $env:CODEX_ACCESS_TOKEN.
.PARAMETER AccountId
    ChatGPT account id sent in the ChatGPT-Account-Id header. When omitted,
    it is read from the auth store, then from the account id claim of the
    stored id token.
.PARAMETER TimeoutSec
    HTTP request timeout in seconds. Defaults to 15.
.PARAMETER LowPercent
    Used-percent threshold at or above which a window is reported as LOW.
.PARAMETER CriticalPercent
    Used-percent threshold at or above which a window is reported as CRITICAL.
.PARAMETER ResetWarnHours
    Reports an informational concern when a window resets within this many hours.
.PARAMETER Strict
    Requires a trusted server certificate. Without it the query accepts the
    certificate an inspection proxy presents, which a corporate network may
    re-sign.
.PARAMETER All
    Prints the raw API response inline. Otherwise the raw response stays in
    $Global:codexLastQuery.
.EXAMPLE
    Get-CodexUsage
.EXAMPLE
    Get-CodexUsage -All
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
    The endpoint is private and undocumented; its shape is pinned by the Codex
    CLI's own test suite, not by a published contract.
#>
    [CmdletBinding()]
    param(
        [string]$AccessToken,
        [string]$AccountId,
        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 15,
        [ValidateRange(0, 100)]
        [int]$LowPercent = 80,
        [ValidateRange(0, 100)]
        [int]$CriticalPercent = 95,
        [ValidateRange(0, 8760)]
        [int]$ResetWarnHours = 1,
        [switch]$Strict,
        [switch]$All,
        [Parameter(DontShow = $true)]
        [scriptblock]$QueryInvoker
    )

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    # These are used-percent thresholds, so the critical level sits above the
    # low level (the opposite ordering from the remaining-percent providers).
    if ($CriticalPercent -lt $LowPercent) {
        Write-Error 'CriticalPercent must be greater than or equal to LowPercent.'
        return
    }

    $codexHome = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $env:USERPROFILE '.codex' }
    $authPath = Join-Path $codexHome 'auth.json'
    $auth = $null
    if (Test-Path -LiteralPath $authPath) {
        try {
            $auth = Get-Content -LiteralPath $authPath -Raw | ConvertFrom-Json
        } catch {
            Write-Host ("  Could not read the Codex auth store: {0}" -f $_.Exception.Message) -ForegroundColor DarkGray
        }
    }

    $refreshToken = $null
    if ($auth -and $auth.tokens) {
        if ([string]::IsNullOrWhiteSpace($AccessToken) -and $auth.tokens.access_token) {
            $AccessToken = [string]$auth.tokens.access_token
        }
        if ([string]::IsNullOrWhiteSpace($AccountId) -and $auth.tokens.account_id) {
            $AccountId = [string]$auth.tokens.account_id
        }
        if ($auth.tokens.refresh_token) { $refreshToken = [string]$auth.tokens.refresh_token }
    }
    if ([string]::IsNullOrWhiteSpace($AccessToken) -and $env:CODEX_ACCESS_TOKEN) {
        $AccessToken = [string]$env:CODEX_ACCESS_TOKEN
    }
    if ([string]::IsNullOrWhiteSpace($AccountId) -and $auth -and $auth.tokens -and $auth.tokens.id_token) {
        $claims = $_ProfileHelpers.GetAiUsageJwtClaims(([string]$auth.tokens.id_token))
        $namespace = $_ProfileHelpers.GetAiUsageJsonProperty($claims, 'https://api.openai.com/auth')
        if ($namespace -and $namespace.chatgpt_account_id) {
            $AccountId = [string]$namespace.chatgpt_account_id
        }
    }

    if ([string]::IsNullOrWhiteSpace($AccessToken)) {
        Write-Error ("No Codex access token found in {0} or `$env:CODEX_ACCESS_TOKEN. Run ""codex login"" to sign in to ChatGPT, then retry; or pass -AccessToken." -f $authPath)
        return
    }

    function Invoke-CodexUsageQuery([string]$Token, [string]$Account) {
        $session = $_ProfileHelpers.NewAiUsageHttpSession($TimeoutSec, $false)
        try {
            $request = New-Object System.Net.Http.HttpRequestMessage(
                [System.Net.Http.HttpMethod]::Get,
                'https://chatgpt.com/backend-api/wham/usage'
            )
            [void]$request.Headers.TryAddWithoutValidation('Authorization', "Bearer $Token")
            [void]$request.Headers.TryAddWithoutValidation('Accept', 'application/json')
            [void]$request.Headers.TryAddWithoutValidation('User-Agent', 'codex_cli_rs/0.164.0 (windows; x86_64)')
            if ($Account) { [void]$request.Headers.TryAddWithoutValidation('ChatGPT-Account-Id', $Account) }
            $response = $session.Client.SendAsync($request).GetAwaiter().GetResult()
            $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $status = [int]$response.StatusCode
            if ($status -ne 200) {
                $detail = ''
                try {
                    $parsed = $body | ConvertFrom-Json
                    $detail = [string]($_ProfileHelpers.GetAiUsageJsonProperty($parsed, 'detail'))
                    if (-not $detail) {
                        $apiError = $_ProfileHelpers.GetAiUsageJsonProperty($parsed, 'error')
                        $detail = [string]($_ProfileHelpers.GetAiUsageJsonProperty($apiError, 'message'))
                    }
                } catch {
                    $detail = $body
                }
                if ($status -eq 401) {
                    throw "[CodexAuth] ChatGPT rejected the Codex session token ($detail). Run ""codex login"" to sign in again."
                }
                if ($status -eq 403) {
                    throw "[CodexAuth] ChatGPT refused the usage request for this account ($detail). A Business workspace needs its own account id."
                }
                if ($status -eq 404) {
                    throw "[CodexResponse] The Codex usage endpoint was not found ($detail). The ChatGPT base URL may have changed, or chatgpt_base_url in config.toml points elsewhere."
                }
                if ($status -eq 429) {
                    throw "[CodexTransient] The Codex usage endpoint is rate limiting this session ($detail)."
                }
                throw "[CodexTransient] The Codex usage query failed with HTTP $status ($detail)."
            }
            return $body | ConvertFrom-Json
        } catch [System.Threading.Tasks.TaskCanceledException] {
            throw '[CodexTransient] The Codex usage query timed out.'
        } finally {
            $_ProfileHelpers.CloseAiUsageHttpSession($session)
        }
    }

    # The Codex access token lives about an hour. The refresh token is
    # single-use, so the rotated pair is written back to the auth store: the
    # CLI holds the same refresh token and would be signed out otherwise.
    function Invoke-CodexTokenRefresh([string]$Token) {
        $clientId = 'app_EMoamEEZ73f0CkXaXp7hrann'
        $session = $_ProfileHelpers.NewAiUsageHttpSession($TimeoutSec, $false)
        try {
            foreach ($url in @(
                'https://auth.openai.com/api/accounts/oauth/token',
                'https://auth.openai.com/oauth/token'
            )) {
                $request = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, $url)
                $body = "grant_type=refresh_token&refresh_token=$([Uri]::EscapeDataString($Token))&client_id=$clientId"
                $request.Content = New-Object System.Net.Http.StringContent($body, [Text.Encoding]::UTF8, 'application/x-www-form-urlencoded')
                [void]$request.Headers.TryAddWithoutValidation('Accept', 'application/json')
                [void]$request.Headers.TryAddWithoutValidation('User-Agent', 'codex_cli_rs/0.164.0 (windows; x86_64)')
                $response = $session.Client.SendAsync($request).GetAwaiter().GetResult()
                $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                if ([int]$response.StatusCode -eq 200) {
                    return $text | ConvertFrom-Json
                }
            }
            return $null
        } catch {
            return $null
        } finally {
            $_ProfileHelpers.CloseAiUsageHttpSession($session)
        }
    }

    try {
        $payload = if ($QueryInvoker) { & $QueryInvoker $AccessToken $AccountId } else { Invoke-CodexUsageQuery $AccessToken $AccountId }
    } catch {
        $message = $_.Exception.Message
        # An expired access token is recoverable while the refresh token is
        # still alive; try once before giving up.
        if ($message.StartsWith('[CodexAuth]', [StringComparison]::Ordinal) -and $refreshToken) {
            $refreshed = Invoke-CodexTokenRefresh $refreshToken
            if ($refreshed -and $refreshed.access_token) {
                Write-Host 'Refreshed the expired Codex access token.' -ForegroundColor DarkGray
                if ($auth -and $refreshed.refresh_token) {
                    $current = $null
                    try { $current = Get-Content -LiteralPath $authPath -Raw | ConvertFrom-Json } catch { }
                    if ($current -and [string]$current.tokens.refresh_token -eq $refreshToken) {
                        $current.tokens.access_token = [string]$refreshed.access_token
                        $current.tokens.refresh_token = [string]$refreshed.refresh_token
                        if ($refreshed.id_token) { $current.tokens.id_token = [string]$refreshed.id_token }
                        $current.last_refresh = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
                        try {
                            Set-Content -LiteralPath $authPath -Value ($current | ConvertTo-Json -Depth 20) -Encoding UTF8
                            Write-Host 'Wrote the rotated token back to the Codex auth store so the CLI keeps working.' -ForegroundColor DarkGray
                        } catch {
                            Write-Host ("  Could not update the Codex auth store: {0}" -f $_.Exception.Message) -ForegroundColor DarkGray
                        }
                    } else {
                        Write-Host 'The Codex auth store changed while refreshing; the rotated token was not written back.' -ForegroundColor DarkGray
                    }
                }
                try {
                    $payload = if ($QueryInvoker) { & $QueryInvoker ([string]$refreshed.access_token) $AccountId } else { Invoke-CodexUsageQuery ([string]$refreshed.access_token) $AccountId }
                } catch {
                    Write-Error $_.Exception.Message
                    return
                }
            } else {
                Write-Error $message
                Write-Host 'The stored refresh token is no longer accepted; run "codex login" to sign in again.' -ForegroundColor Yellow
                return
            }
        } else {
            Write-Error $message
            return
        }
    }

    $query = $_ProfileHelpers.ConvertFromCodexUsagePayload($payload)
    if (-not $query.Windows -or $query.Windows.Count -eq 0) {
        Write-Error 'Codex returned no rate-limit windows.'
        return
    }

    $Global:codexLastQuery = $query.Raw

    $_ProfileHelpers.WriteSection('Raw API response (Codex)')
    if ($All) { $query.Raw | ConvertTo-Json -Depth 10 | Out-Host }
    else      { Write-Host '  (suppressed; stored in $Global:codexLastQuery. Use -All to display inline.)' -ForegroundColor DarkGray }

    $_ProfileHelpers.WriteSection('Quota summary (Codex)')
    if ($query.Plan) {
        Write-Host ("  Plan: {0}" -f $query.Plan) -ForegroundColor DarkGray
    }
    $rows = New-Object System.Collections.Generic.List[object]
    $concerns = New-Object System.Collections.Generic.List[string]
    $now = [DateTimeOffset]::Now
    foreach ($limit in @($query.Windows)) {
        $usedPercent = [Math]::Max(0.0, [Math]::Min(100.0, [double]$limit.UsedPercent))
        $remainingPercent = 100 - $usedPercent
        $status = if ($usedPercent -ge 100) {
            'EXHAUSTED'
        } elseif ($usedPercent -ge $CriticalPercent) {
            'CRITICAL'
        } elseif ($usedPercent -ge $LowPercent) {
            'LOW'
        } else {
            'OK'
        }

        $resetText = 'n/a'
        if ($limit.ResetAt -is [DateTimeOffset]) {
            $resetLocal = $limit.ResetAt.ToLocalTime()
            $delta = $resetLocal - $now
            if ($delta.TotalSeconds -gt 0) {
                $resetText = '{0} ({1} from now)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm'), ($_ProfileHelpers.FormatDuration($delta))
                if ($delta.TotalHours -le $ResetWarnHours) {
                    $concerns.Add(('[INFO] {0}: resets in {1}' -f $limit.Window, ($_ProfileHelpers.FormatDuration($delta))))
                }
            } else {
                $resetText = '{0} (reset due)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm')
            }
        }

        $rows.Add([pscustomobject]@{
            Window    = $limit.Window
            Used      = '{0:N1}%' -f $usedPercent
            Remaining = '{0:N1}%' -f $remainingPercent
            Status    = $status
            Reset     = $resetText
        })
        if ($status -ne 'OK') {
            $concerns.Add(('[{0}] {1}: {2:N1}% remaining' -f $status, $limit.Window, $remainingPercent))
        }
    }
    $rows | Format-Table -AutoSize -Wrap | Out-Host

    if ($query.Balance) {
        Write-Host ("  Credit balance: {0}" -f $query.Balance) -ForegroundColor DarkGray
    }
    if ($query.SpendLimit) {
        Write-Host ("  Workspace spend limit: {0} used of {1}{2}" -f $query.SpendLimit.Used, $query.SpendLimit.Limit, $(if ($query.SpendLimit.ResetAt) { ', resets ' + $query.SpendLimit.ResetAt.ToLocalTime().ToString('yyyy-MM-dd HH:mm') } else { '' })) -ForegroundColor DarkGray
    }

    $_ProfileHelpers.WriteSection('Concerns (Codex)')
    if ($concerns.Count -eq 0) {
        Write-Host '  No concerns flagged.' -ForegroundColor Green
    } else {
        foreach ($concern in $concerns) { Write-Host ('  - ' + $concern) -ForegroundColor Yellow }
    }

    return $query.Raw
}

function Get-ClaudeUsage {
    <#
.SYNOPSIS
    Queries the Claude Code (Pro and Max plan) credit windows.
.DESCRIPTION
    Reads the Claude OAuth token that Claude Code stores in
    %USERPROFILE%\.claude\.credentials.json and calls
    https://api.anthropic.com/api/oauth/usage, the endpoint Claude Code itself
    uses for its own usage bars. Reports the used percent and reset time of
    every credit window the account has, including the model-scoped weekly
    windows, plus the extra-usage block when the plan has one.

    The percentages are used percent, so higher is worse.

    The endpoint is rate limited per access token, so a query that is refused
    is retried only after a fresh token is obtained.
.PARAMETER AccessToken
    Claude OAuth access token. When omitted, the token is read from the
    Claude Code credential store, then from $env:CLAUDE_CODE_OAUTH_TOKEN.
.PARAMETER TimeoutSec
    HTTP request timeout in seconds. Defaults to 15.
.PARAMETER LowPercent
    Used-percent threshold at or above which a window is reported as LOW.
.PARAMETER CriticalPercent
    Used-percent threshold at or above which a window is reported as CRITICAL.
.PARAMETER ResetWarnHours
    Reports an informational concern when a window resets within this many hours.
.PARAMETER Strict
    Requires a trusted server certificate. Without it the query accepts the
    certificate an inspection proxy presents, which a corporate network may
    re-sign.
.PARAMETER All
    Prints the raw API response inline. Otherwise the raw response stays in
    $Global:claudeLastQuery.
.EXAMPLE
    Get-ClaudeUsage
.EXAMPLE
    Get-ClaudeUsage -All
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
    The endpoint is private and undocumented, and Anthropic gates it on the
    Claude Code user agent.
#>
    [CmdletBinding()]
    param(
        [string]$AccessToken,
        [ValidateRange(1, 300)]
        [int]$TimeoutSec = 15,
        [ValidateRange(0, 100)]
        [int]$LowPercent = 80,
        [ValidateRange(0, 100)]
        [int]$CriticalPercent = 95,
        [ValidateRange(0, 8760)]
        [int]$ResetWarnHours = 1,
        [switch]$Strict,
        [switch]$All,
        [Parameter(DontShow = $true)]
        [scriptblock]$QueryInvoker
    )

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    if ($CriticalPercent -lt $LowPercent) {
        Write-Error 'CriticalPercent must be greater than or equal to LowPercent.'
        return
    }

    # Claude Code relocates its whole configuration with CLAUDE_CONFIG_DIR.
    $claudeDir = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $env:USERPROFILE '.claude' }
    $credPath = Join-Path $claudeDir '.credentials.json'
    $credential = $null
    if (Test-Path -LiteralPath $credPath) {
        try {
            $credential = Get-Content -LiteralPath $credPath -Raw | ConvertFrom-Json
        } catch {
            Write-Host ("  Could not read the Claude credential store: {0}" -f $_.Exception.Message) -ForegroundColor DarkGray
        }
    }

    $oauth = $null
    $plan = $null
    $refreshToken = $null
    if ($credential -and $credential.claudeAiOauth) {
        $oauth = $credential.claudeAiOauth
        if ($oauth.subscriptionType) { $plan = [string]$oauth.subscriptionType }
        elseif ($oauth.rateLimitTier) { $plan = [string]$oauth.rateLimitTier }
        if ($oauth.refreshToken) { $refreshToken = [string]$oauth.refreshToken }
    }
    if ([string]::IsNullOrWhiteSpace($AccessToken) -and $oauth -and $oauth.accessToken) {
        $AccessToken = [string]$oauth.accessToken
    }
    if ([string]::IsNullOrWhiteSpace($AccessToken) -and $env:CLAUDE_CODE_OAUTH_TOKEN) {
        $AccessToken = [string]$env:CLAUDE_CODE_OAUTH_TOKEN
    }

    if ([string]::IsNullOrWhiteSpace($AccessToken)) {
        Write-Error ("No Claude access token found in {0} or `$env:CLAUDE_CODE_OAUTH_TOKEN. Run ""claude login"" to sign in, then retry; or pass -AccessToken." -f $credPath)
        return
    }

    function Invoke-ClaudeUsageQuery([string]$Token) {
        $session = $_ProfileHelpers.NewAiUsageHttpSession($TimeoutSec, $false)
        try {
            $request = New-Object System.Net.Http.HttpRequestMessage(
                [System.Net.Http.HttpMethod]::Get,
                'https://api.anthropic.com/api/oauth/usage'
            )
            [void]$request.Headers.TryAddWithoutValidation('Authorization', "Bearer $Token")
            [void]$request.Headers.TryAddWithoutValidation('Accept', 'application/json')
            [void]$request.Headers.TryAddWithoutValidation('Content-Type', 'application/json')
            [void]$request.Headers.TryAddWithoutValidation('anthropic-beta', 'oauth-2025-04-20')
            # The endpoint is gated on the Claude Code user agent; other agents
            # are refused or put into a heavily rate-limited bucket.
            [void]$request.Headers.TryAddWithoutValidation('User-Agent', 'claude-cli/2.1.309 (external, cli)')
            $response = $session.Client.SendAsync($request).GetAwaiter().GetResult()
            $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $status = [int]$response.StatusCode
            if ($status -ne 200) {
                $detail = ''
                try {
                    $parsed = $body | ConvertFrom-Json
                    $apiError = $_ProfileHelpers.GetAiUsageJsonProperty($parsed, 'error')
                    $detail = [string]($_ProfileHelpers.GetAiUsageJsonProperty($apiError, 'message'))
                    if (-not $detail) { $detail = [string]($_ProfileHelpers.GetAiUsageJsonProperty($parsed, 'message')) }
                } catch {
                    $detail = $body
                }
                if ($status -eq 401) {
                    throw "[ClaudeAuth] Anthropic rejected the Claude access token ($detail). Run ""claude login"" to sign in again."
                }
                if ($status -eq 403) {
                    throw "[ClaudeSubscription] Anthropic refused the usage request ($detail). The account has no Claude Pro or Max subscription, or the organization disabled OAuth."
                }
                if ($status -eq 429) {
                    throw "[ClaudeTransient] Anthropic is rate limiting this Claude access token ($detail). The bucket holds about five requests; try again in a few minutes."
                }
                throw "[ClaudeTransient] The Claude usage query failed with HTTP $status ($detail)."
            }
            return $body | ConvertFrom-Json
        } catch [System.Threading.Tasks.TaskCanceledException] {
            throw '[ClaudeTransient] The Claude usage query timed out.'
        } finally {
            $_ProfileHelpers.CloseAiUsageHttpSession($session)
        }
    }

    # Claude OAuth refresh tokens rotate, so the rotated pair is written back
    # to the credential store: Claude Code holds the same token and would be
    # signed out otherwise. The write is skipped when the store changed while
    # the refresh was in flight.
    function Invoke-ClaudeTokenRefresh([string]$Token) {
        $clientId = '9d1c250a-e61b-44d9-88ed-5944d1962f5e'
        $session = $_ProfileHelpers.NewAiUsageHttpSession($TimeoutSec, $false)
        try {
            $body = "grant_type=refresh_token&refresh_token=$([Uri]::EscapeDataString($Token))&client_id=$clientId"
            $request = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, 'https://platform.claude.com/v1/oauth/token')
            $request.Content = New-Object System.Net.Http.StringContent($body, [Text.Encoding]::UTF8, 'application/x-www-form-urlencoded')
            [void]$request.Headers.TryAddWithoutValidation('Accept', 'application/json')
            [void]$request.Headers.TryAddWithoutValidation('User-Agent', 'claude-cli/2.1.309 (external, cli)')
            $response = $session.Client.SendAsync($request).GetAwaiter().GetResult()
            $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            if ([int]$response.StatusCode -ne 200) { return $null }
            return $text | ConvertFrom-Json
        } catch {
            return $null
        } finally {
            $_ProfileHelpers.CloseAiUsageHttpSession($session)
        }
    }

    try {
        $payload = if ($QueryInvoker) { & $QueryInvoker $AccessToken } else { Invoke-ClaudeUsageQuery $AccessToken }
    } catch {
        $message = $_.Exception.Message
        if ($message.StartsWith('[ClaudeAuth]', [StringComparison]::Ordinal) -and $refreshToken) {
            $refreshed = Invoke-ClaudeTokenRefresh $refreshToken
            if ($refreshed -and $refreshed.access_token) {
                Write-Host 'Refreshed the expired Claude access token.' -ForegroundColor DarkGray
                $current = $null
                try { $current = Get-Content -LiteralPath $credPath -Raw | ConvertFrom-Json } catch { }
                if ($current -and $current.claudeAiOauth -and [string]$current.claudeAiOauth.refreshToken -eq $refreshToken) {
                    $current.claudeAiOauth.accessToken = [string]$refreshed.access_token
                    if ($refreshed.refresh_token) { $current.claudeAiOauth.refreshToken = [string]$refreshed.refresh_token }
                    if ($refreshed.expires_in) {
                        $current.claudeAiOauth.expiresAt = [DateTimeOffset]::UtcNow.AddSeconds([double]$refreshed.expires_in).ToUnixTimeMilliseconds()
                    }
                    try {
                        Set-Content -LiteralPath $credPath -Value ($current | ConvertTo-Json -Depth 20) -Encoding UTF8
                        Write-Host 'Wrote the rotated token back to the Claude credential store so Claude Code keeps working.' -ForegroundColor DarkGray
                    } catch {
                        Write-Host ("  Could not update the Claude credential store: {0}" -f $_.Exception.Message) -ForegroundColor DarkGray
                    }
                } else {
                    Write-Host 'The Claude credential store changed while refreshing; the rotated token was not written back.' -ForegroundColor DarkGray
                }
                try {
                    $payload = if ($QueryInvoker) { & $QueryInvoker ([string]$refreshed.access_token) } else { Invoke-ClaudeUsageQuery ([string]$refreshed.access_token) }
                } catch {
                    Write-Error $_.Exception.Message
                    return
                }
            } else {
                Write-Error $message
                Write-Host 'The stored refresh token is no longer accepted; run "claude login" to sign in again.' -ForegroundColor Yellow
                return
            }
        } else {
            Write-Error $message
            return
        }
    }

    $query = $_ProfileHelpers.ConvertFromClaudeUsagePayload($payload)
    if (-not $query.Windows -or $query.Windows.Count -eq 0) {
        Write-Error 'Claude returned no credit windows.'
        return
    }

    $Global:claudeLastQuery = $query.Raw

    $_ProfileHelpers.WriteSection('Raw API response (Claude Code)')
    if ($All) { $query.Raw | ConvertTo-Json -Depth 10 | Out-Host }
    else      { Write-Host '  (suppressed; stored in $Global:claudeLastQuery. Use -All to display inline.)' -ForegroundColor DarkGray }

    $_ProfileHelpers.WriteSection('Quota summary (Claude Code)')
    if ($plan) {
        Write-Host ("  Plan: {0}" -f $plan) -ForegroundColor DarkGray
    }
    $rows = New-Object System.Collections.Generic.List[object]
    $concerns = New-Object System.Collections.Generic.List[string]
    $now = [DateTimeOffset]::Now
    foreach ($limit in @($query.Windows)) {
        $usedPercent = [Math]::Max(0.0, [Math]::Min(100.0, [double]$limit.UsedPercent))
        $remainingPercent = 100 - $usedPercent
        $status = if ($usedPercent -ge 100) {
            'EXHAUSTED'
        } elseif ($usedPercent -ge $CriticalPercent) {
            'CRITICAL'
        } elseif ($usedPercent -ge $LowPercent) {
            'LOW'
        } else {
            'OK'
        }

        $resetText = 'n/a'
        if ($limit.ResetAt -is [DateTimeOffset]) {
            $resetLocal = $limit.ResetAt.ToLocalTime()
            $delta = $resetLocal - $now
            if ($delta.TotalSeconds -gt 0) {
                $resetText = '{0} ({1} from now)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm'), ($_ProfileHelpers.FormatDuration($delta))
                if ($delta.TotalHours -le $ResetWarnHours) {
                    $concerns.Add(('[INFO] {0}: resets in {1}' -f $limit.Window, ($_ProfileHelpers.FormatDuration($delta))))
                }
            } else {
                $resetText = '{0} (reset due)' -f $resetLocal.ToString('yyyy-MM-dd HH:mm')
            }
        }

        $rows.Add([pscustomobject]@{
            Window    = $limit.Window
            Used      = '{0:N1}%' -f $usedPercent
            Remaining = '{0:N1}%' -f $remainingPercent
            Status    = $status
            Reset     = $resetText
        })
        if ($status -ne 'OK') {
            $concerns.Add(('[{0}] {1}: {2:N1}% remaining' -f $status, $limit.Window, $remainingPercent))
        }
    }
    $rows | Format-Table -AutoSize -Wrap | Out-Host

    if ($null -ne $query.ExtraPercent) {
        Write-Host ("  Extra usage: {0:N1}% of the monthly allowance" -f $query.ExtraPercent) -ForegroundColor DarkGray
    }

    $_ProfileHelpers.WriteSection('Concerns (Claude Code)')
    if ($concerns.Count -eq 0) {
        Write-Host '  No concerns flagged.' -ForegroundColor Green
    } else {
        foreach ($concern in $concerns) { Write-Host ('  - ' + $concern) -ForegroundColor Yellow }
    }

    return $query.Raw
}

# --- Get-AllAiUsage --------------------------------------------------------
# Discovers currently loaded Get-*Usage functions, confirms the complete list,
# and invokes each accepted function sequentially.

function Get-AllAiUsage {
<#
.SYNOPSIS
    Discovers and sequentially runs all currently loaded Get-*Usage functions.
.DESCRIPTION
    Finds imported functions whose names match Get-*Usage, excludes this
    aggregate function, and displays the sorted execution list. Prompts once
    before running anything; pressing Enter accepts the default Yes response.
    Each discovered FunctionInfo is invoked directly so the reviewed command
    cannot change through later name resolution. A terminating failure in one
    function is reported without preventing the remaining functions from running.
.EXAMPLE
    Get-AllAiUsage
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-08
#>
    [CmdletBinding()]
    param()

    $_ProfileHelpers.WriteUsageTimestamp($MyInvocation.MyCommand.Name)

    $selfName = $MyInvocation.MyCommand.Name
    $usageFunctions = @(
        Get-Command -Name 'Get-*Usage' -CommandType Function -ListImported -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ine $selfName } |
            Sort-Object Name
    )

    if ($usageFunctions.Count -eq 0) {
        Write-Host 'No other Get-*Usage functions are currently loaded.' -ForegroundColor Yellow
        return
    }

    Write-Host ("Discovered {0} Get-*Usage function(s):" -f $usageFunctions.Count) -ForegroundColor Cyan
    for ($index = 0; $index -lt $usageFunctions.Count; $index++) {
        $usageFunction = $usageFunctions[$index]
        $origin = if ($usageFunction.ModuleName) { " ($($usageFunction.ModuleName))" } else { '' }
        Write-Host ('  {0}. {1}{2}' -f ($index + 1), $usageFunction.Name, $origin)
    }

    while ($true) {
        $choice = (Read-Host -Prompt ("Run these {0} usage function(s) sequentially? (Y/n)" -f $usageFunctions.Count)).Trim()
        if (-not $choice -or $choice -match '^(y|yes)$') { break }
        if ($choice -match '^(n|no)$') {
            Write-Host 'AI usage queries cancelled.' -ForegroundColor Yellow
            return
        }
        Write-Warning 'Enter Y or N, or press Enter to accept the default (Y).'
    }

    for ($index = 0; $index -lt $usageFunctions.Count; $index++) {
        $usageFunction = $usageFunctions[$index]
        Write-Host ("`n>>> [{0}/{1}] {2}" -f ($index + 1), $usageFunctions.Count, $usageFunction.Name) -ForegroundColor Cyan
        try {
            & $usageFunction
        } catch {
            Write-Warning ("{0} failed: {1}" -f $usageFunction.Name, $_.Exception.Message)
        }
    }
}

function Save-WebFile {
    <#
.SYNOPSIS
    Downloads a URL to a file using concurrent HTTP range requests (aria2-style).
.DESCRIPTION
    Wraps an embedded C# program (compiled once per session via Add-Type, the same
    pattern as Clear-WorkingSet) that splits a download into N contiguous byte
    ranges and fetches them over parallel connections, writing each range to its
    offset in a pre-allocated file. On a link where a single connection is
    throttled server-side (e.g. GitHub's release CDN caps one connection to
    ~30 MB/s), this is several times faster than a plain Invoke-WebRequest.

    Range support is detected with a one-byte probe: a 206 response carrying a
    Content-Range total means chunking is possible. Otherwise -- unsupported
    ranges, unknown size, a file below -ChunkThresholdMB, or any hard error --
    it transparently falls back to a single streaming download, so it is never
    slower-by-design than Invoke-WebRequest, only sometimes faster.

    Files smaller than -ChunkThresholdMB are single-streamed on purpose: they
    usually complete within the CDN's initial burst allowance where one
    connection is already full speed, so chunking would only add overhead.
.PARAMETER Uri
    The URL to download. Redirects are followed; the resolved URL is reused for
    every chunk.
.PARAMETER OutFile
    Destination path. If omitted, the (URL-decoded) file name from the URL is used
    in the current directory.
.PARAMETER Chunks
    Number of parallel connections when chunking (default 8, range 1-32). 8
    captures nearly all the available speedup on GitHub's CDN; more barely helps.
.PARAMETER MinChunkMB
    Minimum size per chunk (default 2). Caps the effective chunk count on smaller
    files so each connection still transfers a worthwhile amount.
.PARAMETER ChunkThresholdMB
    Only files at or above this size are chunked (default 16); smaller ones are
    single-streamed.
.PARAMETER TimeoutSec
    Per-connection read/write timeout in seconds (default 600).
.PARAMETER Force
    Replace an existing destination file only after the download succeeds.
.PARAMETER Quiet
    Suppress the live progress line and the completion summary.
.EXAMPLE
    Save-WebFile 'https://example.com/big.zip'
    # Chunked download to .\big.zip with a live progress line.
.EXAMPLE
    Save-WebFile -Uri $url -OutFile C:\tmp\a.zip -Chunks 16 -Force
.OUTPUTS
    System.IO.FileInfo for the downloaded file, or nothing on failure (a
    terminating error is written).
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07

    Correctness note: chunked output is byte-identical to a single download
    (verified by SHA-256). Requires HttpWebRequest (Windows PowerShell / .NET).
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string] $Uri,
        [Parameter(Position = 1)]
        [string] $OutFile,
        [ValidateRange(1, 32)]
        [int]    $Chunks = 8,
        [double] $MinChunkMB = 2,
        [double] $ChunkThresholdMB = 16,
        [int]    $TimeoutSec = 600,
        [switch] $Force,
        [switch] $Quiet
    )

    # Compile the embedded chunked-download program once into the session; repeat
    # calls reuse the loaded type. Guarded by a global flag like Clear-WorkingSet.
    if ($null -eq $Global:hasChunkDownloaderType) {
        $code = @"
using System;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Collections.Generic;

namespace ChunkDownload
{
    public class DownloadResult
    {
        public bool Success;
        public long Bytes;
        public long ExpectedBytes;
        public long ElapsedMs;
        public int Chunks;
        public bool FellBack;
        public string Error;
        public string FinalUrl;
    }

    public class Downloader
    {
        static long _written;

        static Downloader()
        {
            try { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; }
            catch { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; }
            ServicePointManager.DefaultConnectionLimit = 256;
            ServicePointManager.Expect100Continue = false;
        }

        static HttpWebRequest MakeReq(string url, int timeoutMs)
        {
            HttpWebRequest r = (HttpWebRequest)WebRequest.Create(url);
            r.Method = "GET";
            r.AllowAutoRedirect = true;
            r.UserAgent = "$_DefaultUserAgent";
            r.Timeout = 60000;
            r.ReadWriteTimeout = timeoutMs;
            r.KeepAlive = true;
            r.Proxy = WebRequest.DefaultWebProxy;
            return r;
        }

        // Returns total size if the server supports ranges (206 + Content-Range), else -1. Sets finalUrl.
        static long Probe(string url, int timeoutMs, out string finalUrl)
        {
            finalUrl = url;
            HttpWebRequest r = MakeReq(url, timeoutMs);
            r.AddRange(0, 0);
            using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
            {
                finalUrl = resp.ResponseUri.ToString();
                if (resp.StatusCode == HttpStatusCode.PartialContent)
                {
                    string cr = resp.Headers["Content-Range"];
                    if (!string.IsNullOrEmpty(cr))
                    {
                        int slash = cr.LastIndexOf('/');
                        if (slash >= 0)
                        {
                            long t;
                            if (long.TryParse(cr.Substring(slash + 1).Trim(), out t) && t > 0) return t;
                        }
                    }
                }
                return -1;
            }
        }

        static void ProgressLoop(long total, ManualResetEvent done)
        {
            DateTime start = DateTime.UtcNow;
            bool more = true;
            while (more)
            {
                more = !done.WaitOne(400);
                long w = Interlocked.Read(ref _written);
                double secs = (DateTime.UtcNow - start).TotalSeconds;
                double mbps = secs > 0 ? (w / 1048576.0) / secs : 0;
                double pct = total > 0 ? (w * 100.0 / total) : 0;
                Console.Write(string.Format("\r      {0,5:0.0}%  {1,7:0.0} / {2,7:0.0} MB  {3,6:0.0} MB/s   ",
                    pct, w / 1048576.0, total / 1048576.0, mbps));
            }
            Console.Write("\n");
        }

        static void DownloadChunk(string url, string origUrl, string path, long start, long end, int timeoutMs, int maxRetries)
        {
            int attempt = 0;
            string useUrl = url;
            // Resume offset: partial bytes from a truncated connection are kept
            // on disk and the next attempt re-requests only the remainder, so
            // each byte is counted once and a deterministic truncation point
            // cannot trap the retry loop on the same full range.
            long pos = start;
            long totalGot = 0;
            long want = end - start + 1;
            while (true)
            {
                attempt++;
                long reqStart = pos;
                try
                {
                    HttpWebRequest r = MakeReq(useUrl, timeoutMs);
                    r.AddRange(pos, end);
                    using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
                    using (Stream rs = resp.GetResponseStream())
                    using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite))
                    {
                        // Guard against a server that ignores Range: writing a full
                        // 200 body at this offset would silently corrupt the file.
                        if (resp.StatusCode != HttpStatusCode.PartialContent)
                            throw new IOException("Expected 206 for range request, got " + (int)resp.StatusCode);
                        string cr = resp.Headers["Content-Range"];
                        if (string.IsNullOrEmpty(cr) || !cr.StartsWith("bytes " + pos + "-"))
                            throw new IOException("Range mismatch: Content-Range '" + cr + "' does not start at " + pos);
                        fs.Seek(pos, SeekOrigin.Begin);
                        byte[] buf = new byte[81920];
                        int n;
                        long got = 0;
                        while ((n = rs.Read(buf, 0, buf.Length)) > 0)
                        {
                            fs.Write(buf, 0, n);
                            Interlocked.Add(ref _written, n);
                            got += n;
                            totalGot += n;
                            pos += n;
                        }
                        // A dropped connection can surface as a clean end-of-stream
                        // instead of an exception; the pre-allocated file would keep
                        // zeros for the missing tail and pass the final size check.
                        // Resume the remainder instead of re-fetching the whole range.
                        long reqWant = end - reqStart + 1;
                        if (got != reqWant)
                        {
                            if (attempt > maxRetries)
                                throw new IOException(string.Format("Short read: got {0} of {1} bytes for range {2}-{3}", totalGot, want, start, end));
                            Thread.Sleep(500 * attempt);
                            continue;
                        }
                    }
                    return;
                }
                catch (WebException we)
                {
                    // A 403 usually means a time-limited signed CDN URL expired; re-resolve from the original.
                    HttpWebResponse er = we.Response as HttpWebResponse;
                    if (er != null && (int)er.StatusCode == 403 && useUrl != origUrl) useUrl = origUrl;
                    if (attempt > maxRetries)
                    {
                        if (we.Message != null && we.Message.IndexOf("Short read", StringComparison.OrdinalIgnoreCase) >= 0) throw;
                        throw new IOException(string.Format("Short read: got {0} of {1} bytes for range {2}-{3} ({4})", totalGot, want, start, end, we.Message), we);
                    }
                    Thread.Sleep(500 * attempt);
                }
                catch
                {
                    if (attempt > maxRetries) throw;
                    Thread.Sleep(500 * attempt);
                }
            }
        }

        static void SingleStream(string url, string path, int timeoutMs)
        {
            HttpWebRequest r = MakeReq(url, timeoutMs);
            using (HttpWebResponse resp = (HttpWebResponse)r.GetResponse())
            using (Stream rs = resp.GetResponseStream())
            using (FileStream fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                byte[] buf = new byte[81920];
                int n;
                while ((n = rs.Read(buf, 0, buf.Length)) > 0)
                {
                    fs.Write(buf, 0, n);
                    Interlocked.Add(ref _written, n);
                }
                if (resp.ContentLength >= 0 && fs.Length != resp.ContentLength)
                    throw new IOException(string.Format("Short read: got {0} of {1} bytes", fs.Length, resp.ContentLength));
            }
        }

        public static DownloadResult Download(string url, string path, int chunks, long minChunkBytes, long chunkThresholdBytes, int timeoutSec, bool quiet)
        {
            DownloadResult res = new DownloadResult();
            res.ExpectedBytes = -1;
            Interlocked.Exchange(ref _written, 0);
            DateTime t0 = DateTime.UtcNow;
            int timeoutMs = timeoutSec * 1000;

            string finalUrl = url;
            long total = -1;
            try { total = Probe(url, timeoutMs, out finalUrl); }
            catch { total = -1; finalUrl = url; }
            res.FinalUrl = finalUrl;

            if (chunks < 1) chunks = 1;
            int useChunks = chunks;
            bool chunked = total > 0 && total >= chunkThresholdBytes;
            if (chunked)
            {
                res.ExpectedBytes = total;
                long maxByMin = total / Math.Max(minChunkBytes, 1L);
                if (maxByMin < 1) maxByMin = 1;
                if (useChunks > maxByMin) useChunks = (int)maxByMin;
                if (useChunks < 1) useChunks = 1;
                if (useChunks == 1) chunked = false;
            }

            ManualResetEvent done = new ManualResetEvent(false);
            Thread progThread = null;

            try
            {
                if (!chunked)
                {
                    res.FellBack = true;
                    res.Chunks = 1;
                    if (!quiet && total > 0) { progThread = new Thread(delegate() { ProgressLoop(total, done); }); progThread.Start(); }
                    SingleStream(total > 0 ? finalUrl : url, path, timeoutMs);
                }
                else
                {
                    res.Chunks = useChunks;
                    using (FileStream fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.ReadWrite)) { fs.SetLength(total); }
                    if (!quiet) { progThread = new Thread(delegate() { ProgressLoop(total, done); }); progThread.Start(); }
                    long chunkSize = (total + useChunks - 1) / useChunks;
                    List<Task> tasks = new List<Task>();
                    for (int i = 0; i < useChunks; i++)
                    {
                        long s = (long)i * chunkSize;
                        long e = Math.Min(s + chunkSize - 1, total - 1);
                        if (s > e) break;
                        long cs = s, ce = e;
                        tasks.Add(Task.Factory.StartNew(delegate() { DownloadChunk(finalUrl, url, path, cs, ce, timeoutMs, 5); }, TaskCreationOptions.LongRunning));
                    }
                    Task.WaitAll(tasks.ToArray());
                }
                done.Set();
                if (progThread != null) progThread.Join();

                FileInfo fi = new FileInfo(path);
                res.Bytes = fi.Length;
                if (total > 0 && fi.Length != total) { res.Success = false; res.Error = string.Format("size mismatch: got {0}, expected {1}", fi.Length, total); }
                else { res.Success = true; }
            }
            catch (Exception ex)
            {
                done.Set();
                if (progThread != null) { try { progThread.Join(); } catch { } }
                res.Success = false;
                res.Error = Flatten(ex);
            }
            res.ElapsedMs = (long)(DateTime.UtcNow - t0).TotalMilliseconds;
            return res;
        }

        static string Flatten(Exception e)
        {
            AggregateException ae = e as AggregateException;
            if (ae != null)
            {
                StringBuilder sb = new StringBuilder();
                foreach (Exception inner in ae.Flatten().InnerExceptions) sb.Append(inner.Message + "; ");
                return sb.ToString();
            }
            return e.Message;
        }
    }
}
"@
        Add-Type -TypeDefinition $code
        $Global:hasChunkDownloaderType = $true
    }

    # Decode before selecting the leaf: an encoded separator is not part of a filename.
    if (-not $OutFile) {
        $leaf = [IO.Path]::GetFileName([Uri]::UnescapeDataString(([Uri]$Uri).AbsolutePath))
        if ([string]::IsNullOrEmpty($leaf)) { $leaf = 'download.bin' }
        if ($leaf -in @('.', '..') -or $leaf.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0) {
            throw 'Invalid filename in download URL. Supply -OutFile explicitly.'
        }
        $OutFile = $leaf
    }
    # Resolve relative paths against PowerShell's location, not the process directory.
    $OutFile = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutFile)
    $dir = [IO.Path]::GetDirectoryName($OutFile)
    if ((Test-Path -LiteralPath $OutFile) -and -not $Force) {
        Write-Error "File already exists: $OutFile (use -Force to overwrite)."
        return
    }

    # Stage beside the destination so a failed request never truncates the old file.
    $null = [IO.Directory]::CreateDirectory($dir)
    $partial = [IO.Path]::Combine($dir, [IO.Path]::GetRandomFileName())
    try {
        $res = [ChunkDownload.Downloader]::Download(
            $Uri, $partial, $Chunks, [long]($MinChunkMB * 1MB), [long]($ChunkThresholdMB * 1MB), $TimeoutSec, [bool]$Quiet)
        if (-not $res.Success) {
            Write-Error ("Download failed for {0}: {1}" -f $Uri, $res.Error)
            return
        }
        if ($Force -and [IO.File]::Exists($OutFile)) {
            [IO.File]::Replace($partial, $OutFile, [NullString]::Value)
        }
        else {
            [IO.File]::Move($partial, $OutFile)
        }
    }
    finally {
        if ([IO.File]::Exists($partial)) { [IO.File]::Delete($partial) }
    }

    if (-not $Quiet) {
        $mb = $res.Bytes / 1MB
        $sec = $res.ElapsedMs / 1000.0
        $rate = if ($sec -gt 0) { $mb / $sec } else { 0 }
        $mode = if ($res.FellBack) { 'single-stream' } else { ('{0} chunks' -f $res.Chunks) }
        Write-Host ("      {0:N1} MB in {1:N1}s ({2:N1} MB/s, {3})" -f $mb, $sec, $rate, $mode) -ForegroundColor DarkGray
    }

    return (Get-Item -LiteralPath $OutFile)
}

function Install-Fonts {
    <#
.SYNOPSIS
    Downloads and installs a curated catalog of fonts into Windows.
.DESCRIPTION
    Iterates the pinned font catalog in $_FontInstallInternal.Packs. For each
    enabled pack it processes one item fully before moving on -- download ->
    selective extract -> install -> delete temporary files -- so peak disk usage
    stays close to a single archive rather than the whole catalog.

    Installs per-user by default (%LOCALAPPDATA%\Microsoft\Windows\Fonts plus the
    HKCU Fonts registry key), which needs no administrator rights. Pass -AllUsers
    to install machine-wide (C:\Windows\Fonts + HKLM), which requires an elevated
    session.

    Idempotency is filename-based and works at two levels: a cheap pre-download
    probe skips a whole pack when its representative font is already present, and
    each individual font already in the target folder is skipped at install time.
    Pass -Force to re-download and overwrite regardless.

    ZIP extraction uses .NET's System.IO.Compression. Compact 7z packs use the
    libarchive-based tar.exe included with current Windows; 7-Zip is not required.

    Failed downloads are warned (with the URL) and collected into a summary at the
    end so a broken/moved release can be spotted and its Url updated.
.PARAMETER Name
    One or more pack names (see the Name column of -ListOnly) to limit the run to.
    Matching is case-insensitive and substring-based. Omit to process all packs.
.PARAMETER Force
    Reinstall even when the font already appears installed (re-downloads and
    overwrites both the file and its registry entry).
.PARAMETER AllUsers
    Install machine-wide instead of per-user. Requires an elevated (admin) shell.
.PARAMETER Extended
    Also process the extended (opt-in) packs marked Extended=$true in the catalog,
    such as the large Adobe Source Han families and the superseded JetBrainsMono
    fallback.
.PARAMETER ListOnly
    Print the catalog (names, sizes, extended state, notes) and the estimated
    download total, then exit without downloading or installing anything.
.PARAMETER Retries
    How many extra times to re-download and re-extract a pack after a transient
    failure (default 2, so up to 3 attempts total). Only transient errors are
    retried -- corrupt-archive/truncated-zip signatures and common network hiccups
    (e.g. the intermittent "A local file header is corrupt" seen on large chunked
    GitHub downloads). Genuine failures (bad URL, 404) are reported immediately
    without wasting retries. Set 0 to disable retrying.
.EXAMPLE
    Install-Fonts -ListOnly
    # Review the catalog and total download size before committing to a run.
.EXAMPLE
    Install-Fonts
    # Install every standard pack per-user (skips the extended Source Han giants).
.EXAMPLE
    Install-Fonts -Name Pretendard,FiraCode,D2Coding
    # Install just the named packs.
.EXAMPLE
    Install-Fonts -Extended -Name SourceHanMono
    # Opt into one of the large extended CJK packs.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07

    Adding a new pack? Inspect the archive first with the helper:
        $_ProfileHelpers.ShowFontArchive('<zip-url-or-path>')
        $_ProfileHelpers.ShowFontArchive($url, '<candidate-Include-regex>')
    It lists every entry with its size, reads each font's registered family
    name (to pick TTF vs OTF vs variable -- some builds rename the family with
    an "OTF"/"variable" suffix), and, given an Include regex, previews exactly
    which entries would be extracted -- i.e. the Include, Probe, Bytes and Fonts
    values a new Packs entry needs.
#>
    [CmdletBinding()]
    param(
        [string[]] $Name,
        [switch]   $Force,
        [switch]   $AllUsers,
        [switch]   $Extended,
        [switch]   $ListOnly,
        [ValidateRange(0, 10)]
        [int]      $Retries = 2
    )

    $cfg = $_FontInstallInternal

    # Windows PowerShell 5.1 does not load the ZipFile assembly by default
    # (PowerShell 7+ does); load it so selective extraction works on both.
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue

    # Resolve install target (per-user vs machine-wide) up front.
    if ($AllUsers) {
        if (-not (Test-IsAdministrator)) {
            Write-Host "Install-Fonts -AllUsers requires an elevated (Administrator) session." -ForegroundColor Red
            return
        }
        $fontsDir = $cfg.MachineFontsDir
        $regPath  = $cfg.MachineRegPath
        $machine  = $true
    } else {
        $fontsDir = $cfg.UserFontsDir
        $regPath  = $cfg.UserRegPath
        $machine  = $false
    }

    # Select packs: standard packs unless -Extended, then optional -Name filter.
    $packs = $cfg.Packs | Where-Object { -not $_.Extended -or $Extended }
    if ($Name) {
        $packs = $packs | Where-Object {
            $p = $_
            $Name | Where-Object { $p.Name -like "*$_*" }
        }
    }
    $packs = @($packs)

    # Human-readable byte formatter for the size report.
    $fmtSize = {
        param([long]$b)
        if ($b -ge 1GB) { return ('{0:N2} GB' -f ($b / 1GB)) }
        if ($b -ge 1MB) { return ('{0:N1} MB' -f ($b / 1MB)) }
        if ($b -ge 1KB) { return ('{0:N0} KB' -f ($b / 1KB)) }
        return ('{0} B' -f $b)
    }

    if ($packs.Count -eq 0) {
        Write-Host "No matching font packs to install." -ForegroundColor Yellow
        return
    }

    # Pre-run summary: number of packs, per-pack size, and estimated totals.
    $totalBytes = ($packs | Measure-Object -Property Bytes -Sum).Sum
    $totalFonts = ($packs | Measure-Object -Property Fonts -Sum).Sum
    Write-Host ''
    Write-Host ("== Install-Fonts: {0} pack(s), ~{1} font file(s), ~{2} to download ==" -f `
        $packs.Count, $totalFonts, (& $fmtSize $totalBytes)) -ForegroundColor Cyan
    Write-Host ("   Target: {0} ({1})" -f $fontsDir, ($(if ($machine) { 'all users' } else { 'current user' }))) -ForegroundColor DarkGray
    $i = 0
    foreach ($p in $packs) {
        $i++
        $tag = if ($p.Extended) { ' [extended]' } elseif ($p.Bytes -ge 50MB) { ' [LARGE]' } else { '' }
        Write-Host ("   {0,2}. {1,-20} {2,10}  ~{3} fonts{4}" -f $i, $p.Name, (& $fmtSize $p.Bytes), $p.Fonts, $tag)
        if ($ListOnly -and $p.Note) { Write-Host ("       {0}" -f $p.Note) -ForegroundColor DarkGray }
    }

    if ($ListOnly) { return }

    # Fail before confirmation or downloading when a selected 7z pack cannot be
    # handled by Windows' inbox libarchive-based tar.exe.
    if (($packs | Where-Object Kind -eq '7z') -and
        -not (Get-Command tar.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        Write-Error 'Selected font packs require 7z extraction, but Windows tar.exe is unavailable.'
        return
    }

    # Short confirmation before doing any network/disk work (Enter defaults to Yes).
    $choice = Read-Host -Prompt ("Proceed with downloading and installing {0} font pack(s)? (Y/n)" -f $packs.Count)
    if ($choice -in @('n', 'N')) {
        Write-Host "Aborting. Nothing was downloaded or installed." -ForegroundColor Yellow
        return
    }

    # Ensure the target folder and registry key exist before installing.
    if (-not (Test-Path -LiteralPath $fontsDir)) {
        New-Item -ItemType Directory -Path $fontsDir -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $regPath)) {
        New-Item -Path $regPath -Force | Out-Null
    }

    # P/Invoke for live font registration + notifying running apps of the change.
    if (-not ('FontInstaller.NativeMethods' -as [type])) {
        Add-Type -Namespace FontInstaller -Name NativeMethods -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("gdi32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern int AddFontResource(string lpFilename);

[System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Auto)]
public static extern System.IntPtr SendMessageTimeout(System.IntPtr hWnd, uint Msg, System.IntPtr wParam, System.IntPtr lParam, uint fuFlags, uint uTimeout, out System.IntPtr lpdwResult);
'@
    }

    # Copy a single font file to the target folder and register it. Returns
    # 'installed' or 'skipped' (already present and -Force not set).
    $installOne = {
        param([string]$SrcPath)
        $leaf = Split-Path -Path $SrcPath -Leaf
        $dest = Join-Path $fontsDir $leaf
        if ((Test-Path -LiteralPath $dest) -and -not $Force) { return 'skipped' }
        Copy-Item -LiteralPath $SrcPath -Destination $dest -Force
        $ext    = [System.IO.Path]::GetExtension($leaf).ToLowerInvariant()
        $suffix = if ($ext -eq '.otf') { '(OpenType)' } else { '(TrueType)' }
        # Registry value NAME must be unique per file; the font's own name table
        # supplies the family shown in apps, so a filename-based label is safe.
        $valueName = ('{0} {1}' -f [System.IO.Path]::GetFileNameWithoutExtension($leaf), $suffix)
        # Machine scope stores the bare filename (relative to Windows\Fonts);
        # per-user scope requires the full path.
        $regData = if ($machine) { $leaf } else { $dest }
        New-ItemProperty -Path $regPath -Name $valueName -Value $regData -PropertyType String -Force | Out-Null
        [void][FontInstaller.NativeMethods]::AddFontResource($dest)
        return 'installed'
    }

    # Classify a download/extract error as transient (worth re-downloading) vs
    # permanent (bad URL, 404 -- reported immediately, no retry). The dominant
    # transient case is a chunked download that lands a byte-corrupt archive, which
    # surfaces only at extract time as ".ExtractToFile ... A local file header is
    # corrupt" or a truncated central directory; for 7z via tar.exe the same zeroed
    # region surfaces as "Unexpected Property ID" (its header parser reading zero
    # bytes); a truncated HTTP range surfaces as "Short read ... for range" and
    # is resumed within Save-WebFile, retried here only when resume also fails.
    # Network stalls are covered too. Patterns are literal failure signatures so a
    # 4xx status alone never matches.
    $isTransientError = {
        param([string]$Message)
        if ([string]::IsNullOrEmpty($Message)) { return $false }
        return ($Message -match '(?i)(local file header is corrupt|central directory|end of (the )?stream|unexpected end( of archive)?|damaged 7-zip archive|unexpected property id|exit delayed from previous errors|data error|corrupt|crc|block length|compressed data|number of entries|short read|got \d+ of \d+ bytes for range|range mismatch|expected 206 for range request|timed out|timeout|connection|transport|prematurely|reset by|unable to read data|actively refused)')
    }

    # Temp working directory (single archive at a time; cleaned per pack).
    $work = Join-Path ([System.IO.Path]::GetTempPath()) ('fonts_' + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work -Force | Out-Null

    $totalInstalled = 0
    $totalSkipped   = 0
    $failed         = @()

    try {
        $i = 0
        foreach ($p in $packs) {
            $i++
            Write-Host ''
            Write-Host ("[{0}/{1}] {2} ({3})" -f $i, $packs.Count, $p.Name, (& $fmtSize $p.Bytes)) -ForegroundColor White

            # Cheap pre-download skip: representative font already installed?
            $probePath = Join-Path $fontsDir $p.Probe
            if ((Test-Path -LiteralPath $probePath) -and -not $Force) {
                Write-Host ("      already installed ({0}); skipping download." -f $p.Probe) -ForegroundColor DarkGray
                continue
            }

            $dl = Join-Path $work ([System.IO.Path]::GetFileName(([Uri]$p.Url).AbsolutePath))
            Write-Host ("      source: {0}" -f $p.Url) -ForegroundColor DarkGray

            # Download AND extract are retried as one unit: the intermittent
            # "local file header is corrupt" is a byte-corrupt chunked download that
            # only shows up at extract time, so re-extracting the same file cannot
            # help -- only a fresh download can. Each attempt starts its counters
            # from zero and, on the winning attempt, already-installed fonts from a
            # partial earlier attempt are simply skipped (idempotent by filename).
            $maxAttempts   = 1 + $Retries
            $packInstalled = 0
            $packSkipped   = 0
            $packOk        = $false
            $lastError     = $null
            for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
                if ($attempt -gt 1) {
                    Write-Host ("      retry {0}/{1} (transient error: {2})" -f `
                        ($attempt - 1), ($maxAttempts - 1), $lastError) -ForegroundColor Yellow
                    Start-Sleep -Seconds ([math]::Min(10, 2 * ($attempt - 1)))
                }
                $packInstalled = 0
                $packSkipped   = 0
                try {
                    Write-Host "      downloading..." -ForegroundColor DarkGray
                    # Chunked concurrent download; several times faster than a single
                    # connection on GitHub's throttled CDN for the larger packs, with
                    # a transparent single-stream fallback. -ErrorAction Stop routes
                    # any failure into the catch below.
                    Save-WebFile -Uri $p.Url -OutFile $dl -Force -TimeoutSec 1800 -ErrorAction Stop | Out-Null

                    if ($p.Kind -eq 'File') {
                        # URL is itself a font file: install it directly.
                        $r = & $installOne $dl
                        if ($r -eq 'installed') { $packInstalled++ } else { $packSkipped++ }
                    } elseif ($p.Kind -eq '7z') {
                        # Keep 7z handling behind the shared helper; it validates
                        # archive paths and returns only the selected extracted files.
                        $extractDir = Join-Path $work ('extract_' + [System.Guid]::NewGuid().ToString('N'))
                        try {
                            $fontPaths = @($_ProfileHelpers.Expand7ZipArchive($dl, $extractDir, $p.Include))
                            foreach ($fontPath in $fontPaths) {
                                $r = & $installOne $fontPath
                                if ($r -eq 'installed') { $packInstalled++ } else { $packSkipped++ }
                            }
                        } finally {
                            if (Test-Path -LiteralPath $extractDir) {
                                Remove-Item -LiteralPath $extractDir -Recurse -Force -ErrorAction SilentlyContinue
                            }
                        }
                    } elseif ($p.Kind -eq 'Zip') {
                        # Open the archive and extract ONLY the entries we want, one
                        # at a time, so we never expand the full archive to disk.
                        $zip = [System.IO.Compression.ZipFile]::OpenRead($dl)
                        try {
                            foreach ($entry in $zip.Entries) {
                                if ([string]::IsNullOrEmpty($entry.Name)) { continue }   # directory
                                $rel = $entry.FullName
                                # Guard against macOS archive cruft regardless of Include.
                                if ($rel -like '*__MACOSX*' -or $entry.Name -like '._*') { continue }
                                if ($rel -notmatch $p.Include) { continue }
                                $tmp = Join-Path $work $entry.Name
                                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $tmp, $true)
                                $r = & $installOne $tmp
                                if ($r -eq 'installed') { $packInstalled++ } else { $packSkipped++ }
                                Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
                            }
                        } finally {
                            $zip.Dispose()
                        }
                    } else {
                        throw "Unsupported font pack kind '$($p.Kind)' for '$($p.Name)'."
                    }
                    $packOk = $true
                    break
                } catch {
                    $lastError = $_.Exception.Message
                    $canRetry  = ($attempt -lt $maxAttempts) -and (& $isTransientError $lastError)
                    if ($canRetry) {
                        Write-Warning ("Attempt {0}/{1} FAILED for '{2}': {3}" -f $attempt, $maxAttempts, $p.Name, $lastError)
                    } else {
                        $suffix = if ($attempt -gt 1) { (" after {0} attempts" -f $attempt) } else { '' }
                        Write-Warning ("Install FAILED for '{0}'{1}: {2}" -f $p.Name, $suffix, $lastError)
                        Write-Warning ("  URL: {0}  -- verify/update this Url in `$_FontInstallInternal.Packs" -f $p.Url)
                        $failed += $p
                        break
                    }
                } finally {
                    # Always drop the (possibly corrupt) archive so a retry re-downloads.
                    if (Test-Path -LiteralPath $dl) { Remove-Item -LiteralPath $dl -Force -ErrorAction SilentlyContinue }
                }
            }

            if ($packOk) {
                $totalInstalled += $packInstalled
                $totalSkipped   += $packSkipped
                Write-Host ("      installed {0}, skipped {1} (running total installed: {2})" -f `
                    $packInstalled, $packSkipped, $totalInstalled) -ForegroundColor Green
            }
        }
    } finally {
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
    }

    # Notify running applications that the font set changed (WM_FONTCHANGE to
    # HWND_BROADCAST) so new fonts appear without a sign-out.
    if ($totalInstalled -gt 0) {
        $result = [System.IntPtr]::Zero
        [void][FontInstaller.NativeMethods]::SendMessageTimeout(
            [System.IntPtr]0xffff, 0x001D, [System.IntPtr]::Zero, [System.IntPtr]::Zero, 2, 1000, [ref]$result)
    }

    Write-Host ''
    Write-Host ("== Done: {0} installed, {1} skipped, {2} download failure(s). ==" -f `
        $totalInstalled, $totalSkipped, $failed.Count) -ForegroundColor Cyan
    if ($failed.Count -gt 0) {
        Write-Host "   Failed packs (check/update their Url):" -ForegroundColor Yellow
        foreach ($f in $failed) { Write-Host ("     - {0}: {1}" -f $f.Name, $f.Url) -ForegroundColor Yellow }
    }
}

function Enable-WindowsSudo {
    <#
.SYNOPSIS
    Enables the inbox Windows Sudo command in inline mode.
.DESCRIPTION
    Requires Windows 11 version 24H2 (build 26100) or later. Requests elevation
    once and configures sudo.exe to run elevated commands in the current console.
.EXAMPLE
    PS C:\> Enable-WindowsSudo
.OUTPUTS
    System.Boolean. True when inline Windows Sudo is enabled; otherwise false.
.NOTES
    Inline mode lets unelevated processes share console input with the elevated
    process. Enable it only on a trusted interactive workstation.
#>
    [CmdletBinding()]
    param()

    $sudoPath = Join-Path $env:SystemRoot 'System32\sudo.exe'
    $windowsVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $build = 0
    if ($windowsVersion -and -not [int]::TryParse([string]$windowsVersion.CurrentBuildNumber, [ref]$build)) {
        $build = 0
    }

    if ($build -lt 26100 -or -not (Test-Path -LiteralPath $sudoPath -PathType Leaf)) {
        Write-Error 'Windows Sudo requires Windows 11 version 24H2 (build 26100) or later.'
        return $false
    }

    $sudoConfigPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo'
    $sudoConfig = Get-ItemProperty -LiteralPath $sudoConfigPath -ErrorAction SilentlyContinue
    if ($sudoConfig -and $sudoConfig.Enabled -eq 3) {
        Write-Host 'Windows Sudo is already enabled in inline mode.' -ForegroundColor Green
        return $true
    }

    try {
        $process = Start-Process -FilePath $sudoPath -ArgumentList @('config', '--enable', 'normal') `
            -Verb RunAs -Wait -PassThru -ErrorAction Stop
    } catch {
        Write-Error "Windows Sudo setup was cancelled or failed: $($_.Exception.Message)"
        return $false
    }

    $sudoConfig = Get-ItemProperty -LiteralPath $sudoConfigPath -ErrorAction SilentlyContinue
    if ($process.ExitCode -ne 0 -or -not $sudoConfig -or $sudoConfig.Enabled -ne 3) {
        Write-Error "Windows Sudo did not enable inline mode (exit code $($process.ExitCode))."
        return $false
    }

    Write-Host 'Windows Sudo is enabled in inline mode.' -ForegroundColor Green
    return $true
}

function Enable-LongPathSupport {
    <#
.SYNOPSIS
    Ensures Win32 long path support (LongPathsEnabled=1) is enabled.
.DESCRIPTION
    Checks HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled.
    When it is not 1, sets it directly in an elevated session or launches
    reg.exe through a UAC prompt otherwise, then reads the value back and
    reports the result. Only applications that declare longPathAware in their
    manifest benefit, and processes already running keep the old value.
.PARAMETER NoElevate
    Report the current state only; never write or prompt for elevation.
.EXAMPLE
    PS C:\> Enable-LongPathSupport
.OUTPUTS
    System.Boolean. True when LongPathsEnabled is 1 after the call.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-11
#>
    [CmdletBinding()]
    [OutputType([bool])]
    param([switch]$NoElevate)

    $keyPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'
    $readValue = { (Get-ItemProperty -LiteralPath $keyPath -Name LongPathsEnabled -ErrorAction SilentlyContinue).LongPathsEnabled }

    if ((& $readValue) -eq 1) {
        Write-Host 'Win32 long paths: already enabled.' -ForegroundColor Green
        return $true
    }
    if ($NoElevate) {
        Write-Warning 'Win32 long paths are disabled. Run Enable-LongPathSupport from a normal (non -UserScope) session to enable them.'
        return $false
    }

    $process = $null
    try {
        if (Test-IsAdministrator) {
            New-ItemProperty -LiteralPath $keyPath -Name LongPathsEnabled -PropertyType DWord -Value 1 -Force -ErrorAction Stop | Out-Null
        }
        else {
            # reg.exe avoids quoting/profile loading of an elevated PowerShell child.
            # The window is left visible on purpose so the elevated action is not hidden.
            $regPath = Join-Path $env:SystemRoot 'System32\reg.exe'
            $regArgs = @('add', 'HKLM\SYSTEM\CurrentControlSet\Control\FileSystem', '/v', 'LongPathsEnabled', '/t', 'REG_DWORD', '/d', '1', '/f')
            Write-Host 'Win32 long paths are disabled. Requesting administrator rights (UAC) to run:' -ForegroundColor Yellow
            Write-Host "  $regPath $($regArgs -join ' ')" -ForegroundColor Yellow
            $process = Start-Process -FilePath $regPath -ArgumentList $regArgs -Verb RunAs -Wait -PassThru -ErrorAction Stop
        }
    }
    catch {
        Write-Warning "Enabling Win32 long paths was cancelled or failed: $($_.Exception.Message)"
        return $false
    }

    # Read back instead of trusting the exit code; HKLM is readable unelevated.
    if ((& $readValue) -ne 1) {
        $exitInfo = if ($process) { " (reg.exe exit code $($process.ExitCode))" } else { '' }
        Write-Warning "LongPathsEnabled is still not 1$exitInfo."
        return $false
    }

    Write-Host 'Win32 long paths enabled. Already-running processes keep the old value: restart terminals (a reboot may be required). Only longPathAware apps benefit.' -ForegroundColor Green
    return $true
}

function Disable-Copilot {
    <#
.SYNOPSIS
    Removes the Copilot app and disables Copilot via policy locks.
.DESCRIPTION
    Removes installed and provisioned Copilot Appx packages for all users,
    then writes policy registry values disabling Windows Copilot and the Edge
    Copilot sidebar, and refreshes Group Policy. Notepad AI is intentionally
    left untouched. Recall and Click to Do are unaffected: they are governed
    by separate policies (DisableAIDataAnalysis/AllowRecallEnablement and
    DisableClickToDo), none of which is set here.
.EXAMPLE
    PS C:\> Disable-Copilot
.OUTPUTS
    System.Boolean. True when no Copilot package remains and every policy
    value is set after the call.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-11
    Requires elevation. When UAC elevates as a different administrator, the
    HKCU values land in that account's hive instead of the interactive user's.
#>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([bool])]
    param()

    if (-not (Test-IsAdministrator)) {
        throw 'Disable-Copilot requires an elevated PowerShell session. Re-run as Administrator.'
    }

    $ErrorActionPreference = 'Stop'
    $policies = $_CopilotInternal.PolicyValues

    # Idempotency probe, so repeat runs report "already disabled" instead of
    # churning through removals and a Group Policy refresh.
    $installed = @(Get-AppxPackage -AllUsers -Name '*Copilot*' -ErrorAction SilentlyContinue)
    $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*Copilot*' })
    $missingPolicies = @($policies | Where-Object {
        $entry = Get-ItemProperty -LiteralPath $_.Path -ErrorAction SilentlyContinue
        $entry.($_.Name) -ne $_.Value
    })

    if ($installed.Count -eq 0 -and $provisioned.Count -eq 0 -and $missingPolicies.Count -eq 0) {
        Write-Host 'Copilot is already disabled: no Copilot packages and all policy locks are set.' -ForegroundColor Green
        return $true
    }

    if (-not $PSCmdlet.ShouldProcess('Copilot app and policy locks', 'Disable Copilot for all users')) {
        return $false
    }

    Write-Host '1. Removing installed Copilot Appx packages for all users...' -ForegroundColor Cyan
    foreach ($package in $installed) {
        Write-Host "   Removing package: $($package.Name)"
        Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction SilentlyContinue
    }

    Write-Host '2. Removing provisioned Copilot packages for new profiles...' -ForegroundColor Cyan
    foreach ($package in $provisioned) {
        Write-Host "   Removing provisioned package: $($package.DisplayName)"
        Remove-AppxProvisionedPackage -Online -PackageName $package.PackageName -ErrorAction SilentlyContinue | Out-Null
    }

    Write-Host '3. Applying policy registry locks (Windows and Edge)...' -ForegroundColor Cyan
    foreach ($policy in $policies) {
        if (-not (Test-Path -LiteralPath $policy.Path)) {
            New-Item -Path $policy.Path -Force | Out-Null
        }
        Set-ItemProperty -LiteralPath $policy.Path -Name $policy.Name -Value $policy.Value -Type DWord
    }

    Write-Host '4. Refreshing Group Policy...' -ForegroundColor Cyan
    gpupdate /force | Out-Null

    # Read back instead of trusting the removals; a package that refuses to
    # uninstall must not report success.
    $remaining = @(Get-AppxPackage -AllUsers -Name '*Copilot*' -ErrorAction SilentlyContinue)
    $remainingProvisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like '*Copilot*' })
    $stillMissing = @($policies | Where-Object {
        $entry = Get-ItemProperty -LiteralPath $_.Path -ErrorAction SilentlyContinue
        $entry.($_.Name) -ne $_.Value
    })

    if ($remaining.Count -gt 0 -or $remainingProvisioned.Count -gt 0 -or $stillMissing.Count -gt 0) {
        Write-Warning ('Copilot is not fully disabled: {0} installed, {1} provisioned, {2} policy values unset.' -f $remaining.Count, $remainingProvisioned.Count, $stillMissing.Count)
        return $false
    }

    Write-Host 'Done! Restart Edge (or sign out and back in) for all changes to take effect.' -ForegroundColor Green
    return $true
}

function Invoke-Elevated {
    <#
.SYNOPSIS
    Runs a native command or PowerShell script block with administrator rights.
.DESCRIPTION
    Uses the inbox Windows Sudo command and the normal UAC consent flow. Native
    executables receive arguments directly. PowerShell cmdlets, functions,
    pipelines, and expressions must be supplied as one script block.
.PARAMETER NoProfile
    Prevents the elevated PowerShell child from loading PowerShell profiles.
.PARAMETER Command
    A native executable plus arguments, or one PowerShell script block.
.EXAMPLE
    PS C:\> Invoke-Elevated winget upgrade --all
.EXAMPLE
    PS C:\> Invoke-Elevated { Get-Service -Name wuauserv | Restart-Service }
.EXAMPLE
    PS C:\> Invoke-Elevated -NoProfile { whoami /groups }
.NOTES
    A script block runs in a new process and does not inherit live variables or
    objects from the calling session.
#>
    [CmdletBinding()]
    param(
        [switch]$NoProfile,

        [Parameter(Mandatory = $true, Position = 0, ValueFromRemainingArguments = $true)]
        [object[]]$Command
    )

    $sudoPath = Join-Path $env:SystemRoot 'System32\sudo.exe'
    $windowsVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $build = 0
    if ($windowsVersion -and -not [int]::TryParse([string]$windowsVersion.CurrentBuildNumber, [ref]$build)) {
        $build = 0
    }

    if ($build -lt 26100 -or -not (Test-Path -LiteralPath $sudoPath -PathType Leaf)) {
        Write-Error 'Invoke-Elevated requires Windows 11 version 24H2 (build 26100) or later.'
        return
    }

    $sudoConfig = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo' -ErrorAction SilentlyContinue
    if (-not $sudoConfig -or $sudoConfig.Enabled -ne 3) {
        Write-Error 'Windows Sudo is not enabled in inline mode. Run Enable-WindowsSudo first.'
        return
    }

    if ($Command.Count -eq 1 -and $Command[0] -is [scriptblock]) {
        $powerShellPath = (Get-Process -Id $PID -ErrorAction Stop).MainModule.FileName
        $location = $ExecutionContext.SessionState.Path.CurrentLocation.Path.Replace("'", "''")
        $scriptText = $Command[0].ToString()
        $wrappedCommand = @"
`$ProgressPreference = 'SilentlyContinue'
Set-Location -LiteralPath '$location'
`$global:LASTEXITCODE = `$null
& {
$scriptText
}
`$commandSucceeded = `$?
`$nativeExitCode = `$global:LASTEXITCODE
if (`$null -ne `$nativeExitCode) { exit `$nativeExitCode }
if (-not `$commandSucceeded) { exit 1 }
"@
        $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrappedCommand))
        $powerShellArguments = @('-NoLogo', '-OutputFormat', 'Text')
        if ($NoProfile) { $powerShellArguments += '-NoProfile' }
        $powerShellArguments += @('-EncodedCommand', $encodedCommand)

        & $sudoPath $powerShellPath @powerShellArguments
        return
    }

    if ($Command[0] -isnot [string]) {
        Write-Error 'The command must be a native executable name or a single PowerShell script block.'
        return
    }

    $nativeCommand = Get-Command -Name ([string]$Command[0]) -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $nativeCommand) {
        Write-Error "'$($Command[0])' is not a native executable. Wrap PowerShell commands in braces: Invoke-Elevated { <command> }."
        return
    }

    $nativeArguments = if ($Command.Count -gt 1) { $Command[1..($Command.Count - 1)] } else { @() }
    & $sudoPath $nativeCommand.Source @nativeArguments
}

function Read-AppLockerPolicy {
    <#
.SYNOPSIS
    Reads the local or effective AppLocker policy.

.DESCRIPTION
    Returns the policy XML text together with the parsed document. The raw text
    is kept so a backup can be written before the document is modified.

.PARAMETER Effective
    Read the merged effective policy instead of the local one.

.OUTPUTS
    PSCustomObject with Raw (the policy XML) and Document (parsed XML).

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
#>
    [CmdletBinding()]
    param(
        [switch]$Effective
    )

    $raw = if ($Effective) { Get-AppLockerPolicy -Effective -Xml } else { Get-AppLockerPolicy -Local -Xml }

    $document = New-Object System.Xml.XmlDocument
    $document.PreserveWhitespace = $true
    if ($raw -is [System.Xml.XmlDocument]) {
        # Accept an already parsed document as well as the XML text the cmdlet
        # returns, so the policy can be fed in from either shape.
        $document = $raw
        $raw = $document.OuterXml
    }
    else {
        if ([string]::IsNullOrWhiteSpace($raw)) { $raw = '<AppLockerPolicy Version="1" />' }
        $document.LoadXml($raw)
    }

    return [pscustomobject]@{ Raw = $raw; Document = $document }
}

function Resolve-AppLockerTargetFile {
    <#
.SYNOPSIS
    Finds the executable a file name refers to.

.DESCRIPTION
    Hash and publisher rules are built from the real file, so it has to be
    located first. When -FilePath is given, that file is used. Otherwise the
    name is looked up in PATH and in the usual install locations.

    Returns $null when the name does not resolve to exactly one file, so the
    caller can ask for an explicit path instead of guessing.

.PARAMETER FileName
    The file name to look for, for example 'example.exe'.

.PARAMETER FilePath
    Full path of the file to use instead of searching.

.OUTPUTS
    System.String with the resolved path, or $null.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
#>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$FileName,

        [string]$FilePath
    )

    if ($FilePath) {
        $resolved = Resolve-Path -LiteralPath $FilePath -ErrorAction SilentlyContinue
        if (-not $resolved) { return $null }
        if (-not (Test-Path -LiteralPath $resolved.Path -PathType Leaf)) { return $null }
        return $resolved.Path
    }

    $candidates = @()
    foreach ($directory in ($env:PATH -split ';')) {
        if (-not $directory) { continue }
        $probe = Join-Path $directory $FileName
        if (Test-Path -LiteralPath $probe -PathType Leaf) { $candidates += (Get-Item -LiteralPath $probe).FullName }
    }

    $roots = @(
        $env:ProgramFiles,
        ${env:ProgramFiles(x86)},
        $env:LOCALAPPDATA,
        $env:ProgramData
    )
    foreach ($root in $roots) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        $found = @(Get-ChildItem -LiteralPath $root -Filter $FileName -Recurse -Depth 4 -ErrorAction SilentlyContinue |
            Where-Object { -not $_.PSIsContainer } |
            Select-Object -ExpandProperty FullName)
        $candidates += $found
    }

    $candidates = @($candidates | Sort-Object -Unique)
    if ($candidates.Count -ne 1) { return $null }
    return $candidates[0]
}

function Test-AppLockerLiveEnforcement {
    <#
.SYNOPSIS
    Probes a filename block and verifies launch failures against AppLocker events.
.DESCRIPTION
    Uses a temporary copy of cmd.exe in the rule's directory. Only an AppLocker
    8004 event matching this path, user, and launch interval confirms a block.
    Missing evidence or an unusable probe returns Enforced = $null.
#>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [string]$Directory
    )

    if ($FileName -match '[\\/:*?"<>|]' -or $FileName -in '.', '..') {
        throw "FileName must be a bare file name: $FileName"
    }
    if ($Directory -and -not (Test-Path -LiteralPath $Directory -PathType Container)) {
        return [pscustomobject]@{ Enforced = $null; Detail = "Probe directory does not exist: $Directory" }
    }
    $probeDirectory = if ($Directory) { $Directory } else { [System.IO.Path]::GetTempPath() }
    $probeFile = [System.IO.Path]::GetFullPath((Join-Path $probeDirectory $FileName))
    if (Test-Path -LiteralPath $probeFile) {
        return [pscustomobject]@{ Enforced = $null; Detail = "Probe file already exists: $probeFile" }
    }
    if (-not $PSCmdlet.ShouldProcess($probeFile, 'Create, launch, and remove AppLocker probe')) {
        return [pscustomobject]@{ Enforced = $null; Detail = 'Probe skipped' }
    }

    $created = $false
    try {
        Copy-Item -LiteralPath "$env:SystemRoot\System32\cmd.exe" -Destination $probeFile -ErrorAction Stop
        $created = $true
        $started = Get-Date
        $userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        try {
            # /d suppresses cmd AutoRun hooks so probing cannot execute user startup commands.
            Start-Process -FilePath $probeFile -ArgumentList '/d', '/c', 'exit' -WindowStyle Hidden -Wait -ErrorAction Stop
            return [pscustomobject]@{ Enforced = $false; Detail = 'Probe launch succeeded' }
        }
        catch {
            $launchError = $_.Exception.Message
            $finished = Get-Date
            # Delivery can lag process creation. Bound the wait and require exact
            # path/user/time correlation instead of interpreting any launch error as a block.
            foreach ($attempt in 1..3) {
                $events = @(Get-WinEvent -FilterHashtable @{
                    LogName = 'Microsoft-Windows-AppLocker/EXE and DLL'
                    Id = 8004
                    StartTime = $started
                    EndTime = $finished
                } -ErrorAction SilentlyContinue)
                foreach ($eventRecord in $events) {
                    # Check the evidence itself as well as the event-log query.
                    if ($eventRecord.Id -ne 8004 -or $null -eq $eventRecord.TimeCreated -or
                        $eventRecord.TimeCreated -lt $started -or $eventRecord.TimeCreated -gt $finished) { continue }
                    $xml = [xml]$eventRecord.ToXml()
                    $pathNode = $xml.SelectSingleNode("//*[local-name()='FilePath'] | //*[@Name='FilePath']")
                    $userNode = $xml.SelectSingleNode("//*[local-name()='TargetUser'] | //*[@Name='TargetUser']")
                    if ($pathNode -and $userNode -and
                        [string]::Equals($pathNode.InnerText, $probeFile, [System.StringComparison]::OrdinalIgnoreCase) -and
                        $userNode.InnerText -eq $userSid) {
                        return [pscustomobject]@{ Enforced = $true; Detail = 'Matching AppLocker block event 8004' }
                    }
                }
                if ($attempt -lt 3) { Start-Sleep -Milliseconds 200 }
            }
            return [pscustomobject]@{ Enforced = $null; Detail = "Launch failed without matching AppLocker evidence: $launchError" }
        }
    }
    catch {
        return [pscustomobject]@{ Enforced = $null; Detail = $_.Exception.Message }
    }
    finally {
        if ($created) { Remove-Item -LiteralPath $probeFile -Force -ErrorAction SilentlyContinue }
    }
}

function Repair-AppLockerEnforcement {
    <#
.SYNOPSIS
    Verifies filename blocks and attempts bounded policy/service recovery once per batch.
.DESCRIPTION
    Audit-only policies and declined operations are left unverified. Per-file
    results are retained; a failed or skipped probe cannot verify the whole batch.
#>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string[]]$FileName,
        [string]$Directory,
        [switch]$NoGroupPolicyRefresh,
        [string]$EnforcementMode = 'Enabled'
    )

    $names = @($FileName | Sort-Object -Unique)
    $recovery = @()
    $probes = @($names | ForEach-Object {
        [pscustomobject]@{ FileName = $_; Enforced = $null; Detail = 'Probe skipped' }
    })
    if ($EnforcementMode -eq 'AuditOnly' -or
        -not $PSCmdlet.ShouldProcess(($names -join ', '), 'Verify AppLocker and attempt policy/service recovery')) {
        return [pscustomobject]@{ Enforcement = 'Unverified'; Recovery = @(); NeedsReboot = $false; Probes = $probes }
    }

    # Refresh every result after each shared recovery step. This also catches a
    # previously verified target becoming unenforced after a policy refresh.
    $runProbes = {
        foreach ($name in $names) {
            $result = Test-AppLockerLiveEnforcement -FileName $name -Directory $Directory -Confirm:$false
            [pscustomobject]@{ FileName = $name; Enforced = $result.Enforced; Detail = $result.Detail }
        }
    }
    $probes = @(& $runProbes)
    if (@($probes | Where-Object { $_.Enforced -eq $false }).Count -gt 0 -and -not $NoGroupPolicyRefresh) {
        & gpupdate.exe /force | Out-Null
        if ($LASTEXITCODE -eq 0) { $recovery += 'Group Policy refresh' }
        Start-Sleep -Seconds 4
        $probes = @(& $runProbes)
    }
    if (@($probes | Where-Object { $_.Enforced -eq $false }).Count -gt 0) {
        try {
            Restart-Service -Name 'AppIDSvc' -Force -ErrorAction Stop -Confirm:$false
            $recovery += 'AppIDSvc restart'
        }
        catch {
            Write-Warning ("Could not restart the Application Identity service: {0}" -f $_.Exception.Message)
        }
        foreach ($attempt in 1..3) {
            Start-Sleep -Seconds 3
            $probes = @(& $runProbes)
            if (@($probes | Where-Object { $_.Enforced -eq $false }).Count -eq 0) { break }
        }
    }
    $enforcementStatus = if (@($probes | Where-Object { $_.Enforced -eq $false }).Count -gt 0) {
        'NotEnforced'
    }
    elseif ($probes.Count -eq 0 -or @($probes | Where-Object { $null -eq $_.Enforced }).Count -gt 0) {
        'Unverified'
    }
    elseif ($recovery.Count -gt 0) { 'Recovered' }
    else { 'Verified' }
    return [pscustomobject]@{
        Enforcement = $enforcementStatus
        Recovery = $recovery
        NeedsReboot = $false
        Probes = $probes
    }
}

function Write-AppLockerEnforcementStatus {
    <#
.SYNOPSIS
    Prints the observed enforcement verdict without diagnosing an unproven cause.
#>
    param(
        [Parameter(Mandatory = $true)][string]$Enforcement,
        [object[]]$Recovery = @()
    )
    if ($Enforcement -eq 'Verified') {
        Write-Host 'Enforcement: verified with a live launch probe' -ForegroundColor Green
    }
    elseif ($Enforcement -eq 'Recovered') {
        Write-Host ("Enforcement: recovered after {0}" -f ($Recovery -join ' + ')) -ForegroundColor Yellow
    }
    elseif ($Enforcement -eq 'NotEnforced') {
        Write-Host 'Enforcement: a probe launch succeeded. Review effective policy and AppLocker events.' -ForegroundColor Red
    }
    else {
        Write-Host 'Enforcement: unverified (probe skipped or evidence unavailable)' -ForegroundColor Yellow
    }
}

function Enable-AppLockerServiceStartup {
    <#
.SYNOPSIS
    Configures and verifies Automatic startup and starts Application Identity.
#>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param()

    if (-not (Test-IsAdministrator)) { throw 'AppIDSvc configuration requires an elevated PowerShell session.' }
    $service = Get-Service -Name AppIDSvc -ErrorAction Stop
    if ($service.StartType -ne 'Automatic' -or $service.Status -ne 'Running') {
        if (-not $PSCmdlet.ShouldProcess('AppIDSvc', 'Configure Automatic startup and start service')) { return }
        if ($service.StartType -ne 'Automatic') {
            # Application Identity is protected; use the documented service-control command.
            $output = @(& sc.exe config AppIDSvc start= auto 2>&1)
            if ($LASTEXITCODE -ne 0) { throw "AppIDSvc startup configuration failed (exit $LASTEXITCODE): $($output -join ' ')" }
            $service = Get-Service -Name AppIDSvc -ErrorAction Stop
            if ($service.StartType -ne 'Automatic') { throw 'AppIDSvc startup configuration did not become Automatic.' }
        }
        if ($service.Status -ne 'Running') { Start-Service -Name AppIDSvc -ErrorAction Stop }
    }
    $service = Get-Service -Name AppIDSvc -ErrorAction Stop
    if ($service.StartType -ne 'Automatic' -or $service.Status -ne 'Running') {
        throw 'AppIDSvc did not reach Automatic startup and Running status.'
    }
    return [pscustomobject]@{ Action = 'ServiceConfigured'; StartType = $service.StartType; Status = $service.Status; Enforcement = 'Unverified' }
}

function Write-AppLockerServiceStatus {
    <#
.SYNOPSIS
    Reports Application Identity service readiness without claiming enforcement.
#>
    param()

    try {
        $service = Get-Service -Name 'AppIDSvc' -ErrorAction Stop
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') {
            Write-Host 'AppIDSvc: not found; service prerequisite unavailable.' -ForegroundColor Red
        }
        else {
            Write-Host ("AppIDSvc: state unknown; service query failed: {0}" -f $_.Exception.Message) -ForegroundColor Yellow
        }
        return
    }
    $state = '{0} (startup {1})' -f $service.Status, $service.StartType
    if ($service.Status -ne 'Running') {
        Write-Host ("AppIDSvc: {0}; service prerequisite is not running." -f $state) -ForegroundColor Red
    }
    else {
        Write-Host ("AppIDSvc: {0}; service is running; enforcement requires live probe evidence." -f $state) -ForegroundColor DarkGray
    }
    if ($service.StartType -eq 'Disabled') {
        Write-Host 'AppIDSvc startup is disabled.' -ForegroundColor Red
    }
    elseif ($service.StartType -ne 'Automatic') {
        Write-Host 'AppIDSvc is not configured for automatic startup. Add-AppLockerBlock -PersistServiceStartup can configure it.' -ForegroundColor Yellow
    }
}

function Stop-AppLockerProcesses {
    <#
.SYNOPSIS
    Stops running processes for every requested filename, returning successful PIDs.
#>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][string[]]$FileName
    )

    $processNames = @($FileName | ForEach-Object { [System.IO.Path]::GetFileNameWithoutExtension($_) } | Sort-Object -Unique)
    foreach ($processName in $processNames) {
        foreach ($process in @(Get-Process -Name $processName -ErrorAction SilentlyContinue)) {
            if ($PSCmdlet.ShouldProcess("$processName ($($process.Id))", 'Stop blocked process')) {
                try {
                    Stop-Process -Id $process.Id -Force -ErrorAction Stop -Confirm:$false
                    $process.Id
                }
                catch { Write-Warning ("Could not stop process {0}: {1}" -f $process.Id, $_.Exception.Message) }
            }
        }
    }
}

function Add-AppLockerBlock {
    <#
.SYNOPSIS
    Adds, lists, or reverts AppLocker executable filename blocks on this machine.

.DESCRIPTION
    Writes a Deny rule into the EXE rule collection of the local AppLocker
    policy so a given executable can no longer run, and keeps the rest of the
    machine working. AppLocker allows a file only when it matches an allow
    rule, so a Deny rule on its own blocks every other executable too. The
    helper therefore maintains two supporting rules:

      - an allow-all rule for Everyone, added only when the effective policy
        has no allow rule for EXE files (adding one next to an existing
        allowlist would widen that allowlist),
      - an allow-all-signed rule for packaged apps, added only when the policy
        has neither executable nor packaged-app rules, because enforcing EXE
        rules blocks every packaged app otherwise (Start menu, Settings, ...).

    Both supporting rules and the Deny rule carry a marker in their
    Description, so -List can separate them from hand-written policy and
    -Revert can remove exactly what this profile created.

    -List probes the machine and reports the filename blocks that currently
    exist. -Revert removes a block by file name, by rule name, or by rule id
    and drops the supporting rules again once no Deny rule is left.

.PARAMETER Name
    Executable file name(s) to block, for example 'example.exe'. With -Path,
    a name relative to that directory.

.PARAMETER Mode
    How the executable is identified:

      - Path (default): the rule matches the file name in any directory. A
        renamed copy of the file is not blocked.
      - Hash: the rule matches this exact binary by content. A renamed copy is
        still blocked, but the rule stops matching after the program updates.
      - Publisher: the rule matches by code-signing identity, so it survives
        both renames and program updates. It can also match other files from
        the same publisher, so the affected files are reported before the rule
        is written.

.PARAMETER FilePath
    Path of the executable to fingerprint for the Hash and Publisher modes. When
    omitted, the file is looked up by name in PATH and the usual install
    locations; the rule is only added when exactly one file matches.

.PARAMETER Path
    Optional directory that scopes the rule to a single location. Without it
    the rule matches the file name in any directory. Path mode only.

.PARAMETER Enforcement
    Enforcement mode for the EXE rule collection: 'Enabled' blocks the file,
    'AuditOnly' only logs it. When omitted, an existing collection keeps its
    current mode and a newly created collection is set to 'Enabled'.

.PARAMETER BackupDirectory
    Directory that receives a copy of the local policy before it is changed.
    Defaults to the user temp directory.

.PARAMETER PersistServiceStartup
    Also set the Application Identity service to start automatically. Without
    it the service is only started for the current session. May be used alone
    without -Name to configure and start the service without changing policy.
    Service readiness does not verify rule enforcement.

.PARAMETER NoGroupPolicyRefresh
    Skip the gpupdate refresh that makes the new policy effective.

.PARAMETER VerifyPath
    Path of an existing executable to evaluate after the policy is applied.

.PARAMETER Force
    With -Revert, also remove matching rules that this profile did not
    create. With the Publisher mode, accept a rule that also matches other
    files from the same publisher.

.PARAMETER Format
    With -List, print the blocks as a table instead of returning objects.

.PARAMETER List
    Report the filename blocks that currently exist instead of changing them.

.PARAMETER Revert
    Remove an existing block instead of adding one.

.EXAMPLE
    PS C:\> Add-AppLockerBlock -Name example.exe
    Blocks example.exe in any directory and keeps other executables running.

.EXAMPLE
    PS C:\> Add-AppLockerBlock -Name app.exe -Path 'C:\Tools'
    Blocks C:\Tools\app.exe only.

.EXAMPLE
    PS C:\> Add-AppLockerBlock -Name example.exe -Mode Hash
    Blocks that exact binary, so a renamed copy is blocked too.

.EXAMPLE
    PS C:\> Add-AppLockerBlock -Name example.exe -Mode Publisher
    Blocks every copy of that program from the same publisher, so renames and
    program updates do not get around it.

.EXAMPLE
    PS C:\> Add-AppLockerBlock -List
    Lists the filename blocks that currently exist.

.EXAMPLE
    PS C:\> Add-AppLockerBlock -Revert -Name example.exe
    Removes the block for example.exe again.

.EXAMPLE
    PS C:\> Add-AppLockerBlock -Name example.exe -StopRunning
    Blocks example.exe, verifies enforcement with a live launch probe, and
    stops processes of that name that are already running.

.PARAMETER NoLiveVerify
    Skips the live launch probe that verifies the block is actually enforced.

.PARAMETER StopRunning
    Also stops processes of the blocked file name that are already running.
    An AppLocker Deny rule never terminates existing processes.

.OUTPUTS
    For -List, one object per filename block. Otherwise a summary object.
    ProbeResults contains per-file launch evidence. NeedsReboot is false because
    these probes cannot diagnose whether a reboot is required.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10

    Adding and reverting a block requires an elevated PowerShell session;
    AppLocker rules are enforced by the Application Identity service. -List
    only reads the policy and works without elevation.
#>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Add')]
    param(
        [Parameter(ParameterSetName = 'Add', Position = 0)]
        [Parameter(ParameterSetName = 'Revert', Mandatory = $true, Position = 0)]
        [string[]]$Name,

        [Parameter(ParameterSetName = 'Add')]
        [ValidateSet('Path', 'Hash', 'Publisher')]
        [string]$Mode = 'Path',

        [Parameter(ParameterSetName = 'Add')]
        [string]$FilePath,

        [Parameter(ParameterSetName = 'Add')]
        [string]$Path,

        [Parameter(ParameterSetName = 'Add')]
        [ValidateSet('Enabled', 'AuditOnly')]
        [string]$Enforcement,

        [Parameter(ParameterSetName = 'Add')]
        [Parameter(ParameterSetName = 'Revert')]
        [string]$BackupDirectory = $env:TEMP,

        [Parameter(ParameterSetName = 'Add')]
        [switch]$PersistServiceStartup,

        [Parameter(ParameterSetName = 'Add')]
        [Parameter(ParameterSetName = 'Revert')]
        [switch]$NoGroupPolicyRefresh,

        [Parameter(ParameterSetName = 'Add')]
        [string]$VerifyPath,

        [Parameter(ParameterSetName = 'Add')]
        [switch]$NoLiveVerify,

        [Parameter(ParameterSetName = 'Add')]
        [switch]$StopRunning,

        [Parameter(ParameterSetName = 'Add')]
        [Parameter(ParameterSetName = 'Revert')]
        [switch]$Force,

        [Parameter(ParameterSetName = 'List')]
        [switch]$Format,

        [Parameter(ParameterSetName = 'List', Mandatory = $true)]
        [switch]$List,

        [Parameter(ParameterSetName = 'Revert', Mandatory = $true)]
        [switch]$Revert
    )

    $ErrorActionPreference = 'Stop'

    if ($PSCmdlet.ParameterSetName -eq 'Add' -and $Name.Count -eq 0) {
        if (-not $PersistServiceStartup) { throw 'Specify -Name or use -PersistServiceStartup for service-only setup.' }
        $ruleOptions = @('Mode', 'FilePath', 'Path', 'Enforcement', 'BackupDirectory', 'NoGroupPolicyRefresh', 'VerifyPath', 'NoLiveVerify', 'StopRunning', 'Force')
        foreach ($option in $ruleOptions) {
            if ($PSBoundParameters.ContainsKey($option)) { throw "-$option requires -Name; service-only setup accepts -PersistServiceStartup and common parameters." }
        }
        $result = Enable-AppLockerServiceStartup -WhatIf:$WhatIfPreference
        Write-AppLockerServiceStatus
        Write-AppLockerEnforcementStatus -Enforcement Unverified
        return $result
    }

    Import-Module AppLocker -ErrorAction Stop

    $managedMarker = $_AppLockerInternal.ManagedMarker
    $everyoneSid = $_AppLockerInternal.EveryoneSid

    # Listing only reads the policy, so it works without elevation.
    if ($PSCmdlet.ParameterSetName -eq 'List') {
        $local = Read-AppLockerPolicy
        $effective = Read-AppLockerPolicy -Effective

        $localExe = $_ProfileHelpers.GetAppLockerRuleCollection($local.Document, 'Exe')
        $localAppx = $_ProfileHelpers.GetAppLockerRuleCollection($local.Document, 'Appx')
        $effectiveExe = $_ProfileHelpers.GetAppLockerRuleCollection($effective.Document, 'Exe')
        $effectiveAppx = $_ProfileHelpers.GetAppLockerRuleCollection($effective.Document, 'Appx')

        $localExeRules = if ($localExe) { @($_ProfileHelpers.GetAppLockerRules($localExe)) } else { @() }
        $localAppxRules = if ($localAppx) { @($_ProfileHelpers.GetAppLockerRules($localAppx)) } else { @() }
        $effectiveExeRules = if ($effectiveExe) { @($_ProfileHelpers.GetAppLockerRules($effectiveExe)) } else { @() }
        $effectiveAppxRules = if ($effectiveAppx) { @($_ProfileHelpers.GetAppLockerRules($effectiveAppx)) } else { @() }

        $localExeIds = @($localExeRules | ForEach-Object { $_.GetAttribute('Id') })
        $localAppxIds = @($localAppxRules | ForEach-Object { $_.GetAttribute('Id') })

        # The effective policy is a snapshot that only catches up with the
        # local policy after a Group Policy refresh, so the local rules are
        # read live and the effective policy only adds the rules that a Group
        # Policy contributes. Listing the snapshot alone would hide a rule
        # that was just added and keep showing a rule that was just removed.
        $domainExeRules = $_ProfileHelpers.GetAppLockerDomainRules($effectiveExeRules, $localExeIds, $managedMarker)
        $domainAppxRules = $_ProfileHelpers.GetAppLockerDomainRules($effectiveAppxRules, $localAppxIds, $managedMarker)
        $mergedExeRules = @($localExeRules) + @($domainExeRules)
        $mergedAppxRules = @($localAppxRules) + @($domainAppxRules)

        $report = @($_ProfileHelpers.GetAppLockerBlockReport($mergedExeRules, $managedMarker, $localExeIds))

        Write-Host ''
        Write-Host '== AppLocker executable filename blocks ==' -ForegroundColor Cyan
        $exeMode = if ($localExe) { $localExe.GetAttribute('EnforcementMode') }
                   elseif ($effectiveExe) { $effectiveExe.GetAttribute('EnforcementMode') }
                   else { 'NotConfigured' }
        $allowCount = @($mergedExeRules | Where-Object { $_.GetAttribute('Action') -eq 'Allow' }).Count
        $appxCount = $mergedAppxRules.Count
        Write-Host ("   EXE enforcement mode : {0}" -f $exeMode) -ForegroundColor DarkGray
        Write-Host ("   EXE allow rules      : {0}" -f $allowCount) -ForegroundColor DarkGray
        Write-Host ("   Packaged app rules   : {0}" -f $appxCount) -ForegroundColor DarkGray
        Write-Host ("   Filename blocks      : {0}" -f $report.Count) -ForegroundColor DarkGray
        Write-AppLockerServiceStatus

        if ($Format) {
            if ($report.Count -gt 0) {
                Write-Host ''
                $report | Format-Table FileName, Mode, Action, Scope, Managed, Target -AutoSize | Out-Host
            }
            else {
                Write-Host '   (none)' -ForegroundColor DarkGray
            }
            return
        }

        # Without -Format the objects are returned so they can be piped or
        # filtered; printing them here as well would duplicate the output.
        return $report
    }

    if ($PSCmdlet.ParameterSetName -eq 'Revert') {
        # The revert path reuses Remove-AppLockerBlock; -WhatIf and -Confirm
        # propagate because both functions support ShouldProcess.
        Remove-AppLockerBlock -Name $Name -Force:$Force -BackupDirectory $BackupDirectory `
            -NoGroupPolicyRefresh:$NoGroupPolicyRefresh
        return
    }

    # Changing the policy needs administrator rights.
    if (-not (Test-IsAdministrator)) {
        throw 'Add-AppLockerBlock requires an elevated PowerShell session. Re-run as Administrator.'
    }

    # --- resolve the rule target for every requested file name ---------------
    $targets = @()
    foreach ($item in $Name) {
        if ([string]::IsNullOrWhiteSpace($item)) { throw 'File name must not be empty.' }
        if ($item -match '[\\/]') {
            throw "'$item' must be a file name without a directory. Use -Path to scope the rule to a directory."
        }
        if ($item.Contains('*') -or $item.Contains('?')) {
            throw "'$item' must not contain wildcard characters."
        }
        $targets += [pscustomobject]@{ FileName = $item }
    }

    if ($Mode -eq 'Path' -and $Path -and $FilePath) {
        throw '-Path and -FilePath cannot be combined; -Path scopes a path rule to a directory, -FilePath points at the file to fingerprint.'
    }

    $local = Read-AppLockerPolicy
    $effective = Read-AppLockerPolicy -Effective
    $localDoc = $local.Document
    $effectiveDoc = $effective.Document

    $localExe = $_ProfileHelpers.GetAppLockerRuleCollection($localDoc, 'Exe')
    $localAppx = $_ProfileHelpers.GetAppLockerRuleCollection($localDoc, 'Appx')
    $effectiveExe = $_ProfileHelpers.GetAppLockerRuleCollection($effectiveDoc, 'Exe')
    $effectiveAppx = $_ProfileHelpers.GetAppLockerRuleCollection($effectiveDoc, 'Appx')

    $localExeRules = if ($localExe) { @($_ProfileHelpers.GetAppLockerRules($localExe)) } else { @() }
    $localAppxRules = if ($localAppx) { @($_ProfileHelpers.GetAppLockerRules($localAppx)) } else { @() }
    $effectiveExeRules = if ($effectiveExe) { @($_ProfileHelpers.GetAppLockerRules($effectiveExe)) } else { @() }
    $effectiveAppxRules = if ($effectiveAppx) { @($_ProfileHelpers.GetAppLockerRules($effectiveAppx)) } else { @() }

    # Rules that come from a Group Policy rather than from the local policy.
    # Merging is additive, so the effective set is local rules plus the
    # domain-only rules from the effective policy. Working from that merged
    # view keeps the decision stable even before a Group Policy refresh.
    $localExeIds = @($localExeRules | ForEach-Object { $_.GetAttribute('Id') })
    $localAppxIds = @($localAppxRules | ForEach-Object { $_.GetAttribute('Id') })
    $domainExeRules = $_ProfileHelpers.GetAppLockerDomainRules($effectiveExeRules, $localExeIds, $managedMarker)
    $domainAppxRules = $_ProfileHelpers.GetAppLockerDomainRules($effectiveAppxRules, $localAppxIds, $managedMarker)

    $mergedExeRules = @($localExeRules) + @($domainExeRules)
    $mergedAppxRules = @($localAppxRules) + @($domainAppxRules)
    $mergedAllowCount = @($mergedExeRules | Where-Object { $_.GetAttribute('Action') -eq 'Allow' }).Count

    # Skip names that are already blocked by a rule of the same kind.
    $existingTargets = @()
    foreach ($rule in $localExeRules) {
        if ($rule.GetAttribute('Action') -ne 'Deny') { continue }
        $info = $_ProfileHelpers.GetAppLockerRuleInfo($rule)
        if ($info.Mode -eq 'Path') { $existingTargets += $info.Path }
        elseif ($info.Mode -eq 'Hash') { $existingTargets += $info.Hash }
        elseif ($info.Mode -eq 'Publisher') { $existingTargets += $info.Publisher }
    }

    $blocked = @()
    $alreadyBlocked = @()
    foreach ($target in $targets) {
        $rulePath = $null
        $ruleHash = $null
        $rulePublisher = $null
        $fileInfo = $null
        $resolvedPath = $null
        $isBlocked = $false

        if ($Mode -eq 'Path') {
            # Concatenation rather than interpolation: PowerShell only expands
            # a member in a double-quoted string when the member exists on the
            # object's .NET type, which a PSCustomObject property does not.
            $rulePath = if ($Path) { [System.IO.Path]::Combine($Path, $target.FileName) } else { '*\' + $target.FileName }
            $isBlocked = @($existingTargets | Where-Object {
                [string]::Equals($_, $rulePath, [System.StringComparison]::OrdinalIgnoreCase)
            }).Count -gt 0
        }
        else {
            # Hash and Publisher rules are built from the real file, so it has
            # to be found first.
            $resolved = Resolve-AppLockerTargetFile -FileName $target.FileName -FilePath $FilePath
            if (-not $resolved) {
                throw ("Could not resolve '{0}' to exactly one file. Pass -FilePath with the full path to the executable." -f $target.FileName)
            }
            $fileInfo = Get-AppLockerFileInformation -Path $resolved -ErrorAction Stop
            $resolvedPath = $resolved

            if ($Mode -eq 'Hash') {
                # The Authenticode PE image hash AppLocker uses, not the flat
                # file hash: the flat hash never matches.
                $ruleHash = $_ProfileHelpers.ConvertToAppLockerHashValue($fileInfo.Hash)
                $isBlocked = @($existingTargets | Where-Object {
                    [string]::Equals($_, $ruleHash, [System.StringComparison]::OrdinalIgnoreCase)
                }).Count -gt 0
            }
            else {
                $rulePublisher = $fileInfo.Publisher.PublisherName
                $isBlocked = @($existingTargets | Where-Object {
                    [string]::Equals($_, $rulePublisher, [System.StringComparison]::OrdinalIgnoreCase)
                }).Count -gt 0
            }
        }

        if ($isBlocked) {
            $alreadyBlocked += $target.FileName
            continue
        }

        $blocked += [pscustomobject]@{
            FileName  = $target.FileName
            RulePath  = $rulePath
            RuleHash  = $ruleHash
            Publisher = $rulePublisher
            FileInfo  = $fileInfo
            FilePath  = $resolvedPath
        }
    }

    if ($blocked.Count -eq 0) {
        if ($PersistServiceStartup) { $null = Enable-AppLockerServiceStartup -WhatIf:$WhatIfPreference }
        Write-Host "Already blocked: $($alreadyBlocked -join ', ')" -ForegroundColor Yellow
        $enforcementStatus = 'Unverified'
        $recovery = @()
        $needsReboot = $false
        $stopped = @()
        $probeResults = @()
        if ($Mode -eq 'Path' -and -not $NoLiveVerify) {
            # The rule exists on paper; make sure it is also actually enforced,
            # and recover the pipeline if it is not (this is how a block that
            # was added before an installer ran can still fail to stop it).
            $status = Repair-AppLockerEnforcement -FileName $alreadyBlocked -Directory $Path -NoGroupPolicyRefresh:$NoGroupPolicyRefresh -EnforcementMode $(if ($effectiveExe -and $effectiveExe.GetAttribute('EnforcementMode') -eq 'AuditOnly') { 'AuditOnly' } else { $localExe.GetAttribute('EnforcementMode') }) -WhatIf:$WhatIfPreference
            $enforcementStatus = $status.Enforcement
            $recovery = @($status.Recovery)
            $needsReboot = $status.NeedsReboot
            $probeResults = @($status.Probes)
            Write-AppLockerEnforcementStatus -Enforcement $enforcementStatus -Recovery $recovery
        }
        if ($StopRunning) {
            $stopped = @(Stop-AppLockerProcesses -FileName $alreadyBlocked -WhatIf:$WhatIfPreference)
            if ($stopped.Count -gt 0) {
                Write-Host ("Stopped running processes: {0}" -f ($stopped -join ', ')) -ForegroundColor DarkGray
            }
        }
        Write-AppLockerServiceStatus
        return [pscustomobject]@{
            Action           = 'AlreadyBlocked'
            BlockedFiles     = @($alreadyBlocked)
            Mode             = $Mode
            BackupPath       = $null
            EnforcementMode  = $(if ($effectiveExe) { $effectiveExe.GetAttribute('EnforcementMode') } else { 'NotConfigured' })
            Enforcement      = $enforcementStatus
            NeedsReboot      = $needsReboot
            ProbeResults     = $probeResults
            StoppedPids      = $stopped
            Verification     = $null
        }
    }

    # A publisher rule matches by signing identity, which can also cover other
    # files from the same publisher. The affected files are reported, and a rule
    # that reaches beyond the requested file needs -Force to be written.
    $collateral = @()
    if ($Mode -eq 'Publisher') {
        $publisher = $blocked[0].FileInfo.Publisher
        # The product and binary names narrow the rule; an empty product name
        # still matches every file of that publisher that has no product name.
        $productName = if ($publisher.HasProductName) { $publisher.ProductName } else { '' }
        $binaryName = if ($publisher.HasBinaryName) { $publisher.BinaryName } else { '*' }

        $probe = New-Object System.Xml.XmlDocument
        $probe.LoadXml('<AppLockerPolicy Version="1" />')
        $probeExe = $_ProfileHelpers.NewAppLockerRuleCollection($probe, 'Exe', 'Enabled')
        [void]$probe.DocumentElement.AppendChild($probeExe)
        $probeRule = $_ProfileHelpers.NewAppLockerFilePublisherRule($probe, 'probe', 'probe', 'Deny', $everyoneSid, $publisher.PublisherName, $productName, $binaryName)
        [void]$probeExe.AppendChild($probeRule)
        $probeFile = Join-Path ([System.IO.Path]::GetTempPath()) ('applocker-probe-{0}.xml' -f [guid]::NewGuid().ToString('N'))
        [System.IO.File]::WriteAllText($probeFile, $probe.OuterXml, [System.Text.UTF8Encoding]::new($false))
        try {
            $searchRoots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA, $env:ProgramData)
            $candidates = @()
            foreach ($searchRoot in $searchRoots) {
                if (-not $searchRoot -or -not (Test-Path -LiteralPath $searchRoot)) { continue }
                $candidates += @(Get-ChildItem -LiteralPath $searchRoot -Filter '*.exe' -Recurse -Depth 4 -ErrorAction SilentlyContinue |
                    Where-Object { -not $_.PSIsContainer } |
                    Select-Object -ExpandProperty FullName)
            }
            foreach ($candidate in $candidates) {
                $decision = Test-AppLockerPolicy -XmlPolicy $probeFile -Path $candidate -User 'Everyone' -ErrorAction SilentlyContinue
                if (-not $decision) { continue }
                if ($decision.PolicyDecision -eq 'Denied' -and $decision.FilePath -ne $blocked[0].FilePath) {
                    $collateral += $decision.FilePath
                }
            }
        }
        finally {
            Remove-Item -LiteralPath $probeFile -Force -ErrorAction SilentlyContinue
        }

        if ($collateral.Count -gt 0 -and -not $Force) {
            Write-Host ("A publisher rule for this file also matches {0} other executable(s):" -f $collateral.Count) -ForegroundColor Yellow
            $collateral | Sort-Object -Unique | Select-Object -First 20 | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
            if ($collateral.Count -gt 20) { Write-Host '  ...' -ForegroundColor Yellow }
            throw 'Re-run with -Force to add a rule that also blocks those files.'
        }
        if ($collateral.Count -gt 0) {
            Write-Host ("Publisher rule also matches {0} other executable(s)." -f $collateral.Count) -ForegroundColor Yellow
        }
    }

    # An allow-all rule is required so that the new Deny rule does not turn the
    # EXE collection into an allowlist that blocks everything else. It is only
    # safe to add it when the merged policy has no allow rule at all.
    $needAllowBaseline = ($mergedAllowCount -eq 0)
    # Packaged apps are blocked as soon as EXE rules are enforced and the
    # packaged-app collection has no rules, so the same rule applies there.
    $needAppxBaseline = ($mergedExeRules.Count -eq 0 -and $mergedAppxRules.Count -eq 0)

    if (-not $PSCmdlet.ShouldProcess(
            "AppLocker EXE policy ($($blocked.FileName -join ', '))",
            'Block executable by filename')) {
        return
    }

    if (-not $localExe) {
        $newEnforcementMode = if ($Enforcement) { $Enforcement } else { 'Enabled' }
        $localExe = $_ProfileHelpers.NewAppLockerRuleCollection($localDoc, 'Exe', $newEnforcementMode)
        [void]$localDoc.DocumentElement.AppendChild($localExe)
    }
    elseif ($Enforcement) {
        $localExe.SetAttribute('EnforcementMode', $Enforcement)
    }

    if ($needAllowBaseline) {
        $hasAllowAll = @($localExeRules | Where-Object {
            $_.GetAttribute('Action') -eq 'Allow' -and
            [string]::Equals($_ProfileHelpers.GetAppLockerRulePath($_), '*', [System.StringComparison]::OrdinalIgnoreCase)
        }).Count -gt 0
        if (-not $hasAllowAll) {
            $baseline = $_ProfileHelpers.NewAppLockerFilePathRule($localDoc, 'Allow all executables', $managedMarker, 'Allow', $everyoneSid, '*')
            [void]$localExe.AppendChild($baseline)
        }
    }

    if ($needAppxBaseline) {
        if (-not $localAppx) {
            $localAppx = $_ProfileHelpers.NewAppLockerRuleCollection($localDoc, 'Appx', 'Enabled')
            [void]$localDoc.DocumentElement.AppendChild($localAppx)
        }
        $appxRule = $_ProfileHelpers.NewAppLockerFilePublisherRule($localDoc, 'Allow all signed packaged apps', $managedMarker, 'Allow', $everyoneSid)
        [void]$localAppx.AppendChild($appxRule)
    }

    foreach ($target in $blocked) {
        $description = '{0} (mode={1})' -f $managedMarker, $Mode.ToLowerInvariant()
        if ($Mode -eq 'Path') {
            $rule = $_ProfileHelpers.NewAppLockerFilePathRule($localDoc, "Block $($target.FileName)", $description, 'Deny', $everyoneSid, $target.RulePath)
            [void]$localExe.AppendChild($rule)
        }
        elseif ($Mode -eq 'Hash') {
            # The length is informational only; AppLocker matches on the hash.
            $fileLength = 0
            $fileItem = Get-Item -LiteralPath $target.FilePath -ErrorAction SilentlyContinue
            if ($fileItem) { $fileLength = $fileItem.Length }
            $rule = $_ProfileHelpers.NewAppLockerFileHashRule($localDoc, "Block $($target.FileName)", $description, $everyoneSid, $target.RuleHash, $target.FileName, $fileLength)
            [void]$localExe.AppendChild($rule)
        }
        else {
            $publisher = $target.FileInfo.Publisher
            # The product and binary names narrow the rule to the requested
            # program; without them it would cover every file of that publisher.
            $productName = if ($publisher.HasProductName) { $publisher.ProductName } else { '' }
            $binaryName = if ($publisher.HasBinaryName) { $publisher.BinaryName } else { '*' }
            $rule = $_ProfileHelpers.NewAppLockerFilePublisherRule($localDoc, "Block $($target.FileName)", $description, 'Deny', $everyoneSid, $publisher.PublisherName, $productName, $binaryName)
            [void]$localExe.AppendChild($rule)
        }
    }

    # Back up the policy exactly as it was before the change.
    if (-not (Test-Path -LiteralPath $BackupDirectory)) {
        $null = New-Item -ItemType Directory -Path $BackupDirectory -Force
    }
    $backupPath = Join-Path $BackupDirectory ("AppLocker-backup-{0}.xml" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    [System.IO.File]::WriteAllText($backupPath, $local.Raw, [System.Text.UTF8Encoding]::new($false))

    $policyFile = Join-Path ([System.IO.Path]::GetTempPath()) ("AppLocker-{0}.xml" -f [guid]::NewGuid().ToString('N'))
    [System.IO.File]::WriteAllText($policyFile, $localDoc.OuterXml, [System.Text.UTF8Encoding]::new($false))
    try {
        Set-AppLockerPolicy -XmlPolicy $policyFile -ErrorAction Stop
    }
    finally {
        Remove-Item -LiteralPath $policyFile -Force -ErrorAction SilentlyContinue
    }

    # AppLocker enforcement depends on the Application Identity service.
    if ($PersistServiceStartup) { $null = Enable-AppLockerServiceStartup -WhatIf:$WhatIfPreference }
    $service = Get-Service -Name 'AppIDSvc' -ErrorAction SilentlyContinue
    if (-not $service) {
        Write-Warning 'The Application Identity service (AppIDSvc) was not found; AppLocker rules may not be enforced.'
    }
    else {
        if ($service.StartType -eq 'Disabled') {
            Write-Warning 'The Application Identity service is disabled; AppLocker rules will not be enforced.'
        }
        if ($service.Status -ne 'Running') {
            try {
                Start-Service -Name 'AppIDSvc' -ErrorAction Stop
            }
            catch {
                Write-Warning "Could not start the Application Identity service: $($_.Exception.Message)"
            }
        }
    }

    if (-not $NoGroupPolicyRefresh) {
        & gpupdate.exe /force | Out-Null
    }

    $effectiveAfter = Read-AppLockerPolicy -Effective
    $effectiveExeAfter = $_ProfileHelpers.GetAppLockerRuleCollection($effectiveAfter.Document, 'Exe')
    $modeAfter = if ($effectiveExeAfter) { $effectiveExeAfter.GetAttribute('EnforcementMode') } else { 'NotConfigured' }

    $decision = $null
    if ($VerifyPath) {
        if (-not (Test-Path -LiteralPath $VerifyPath)) {
            throw "VerifyPath does not exist: $VerifyPath"
        }
        $decision = Get-AppLockerPolicy -Effective |
            Test-AppLockerPolicy -Path $VerifyPath -User "$env:USERDOMAIN\$env:USERNAME"
    }

    $enforcementStatus = 'Unverified'
    $recovery = @()
    $needsReboot = $false
    $probeResults = @()
    if ($Mode -eq 'Path' -and -not $NoLiveVerify) {
        # Policy checks only evaluate XML; AppLocker can be fully configured
        # (service running, policy-applied events logged) while the kernel-side
        # AppID pipeline evaluates nothing. Probe a real launch and recover.
        $status = Repair-AppLockerEnforcement -FileName @($targets.FileName) -Directory $Path -NoGroupPolicyRefresh:$NoGroupPolicyRefresh -EnforcementMode $(if ($effectiveExeAfter -and $effectiveExeAfter.GetAttribute('EnforcementMode') -eq 'AuditOnly') { 'AuditOnly' } else { $localExe.GetAttribute('EnforcementMode') }) -WhatIf:$WhatIfPreference
        $enforcementStatus = $status.Enforcement
        $recovery = @($status.Recovery)
        $needsReboot = $status.NeedsReboot
        $probeResults = @($status.Probes)
    }

    # A Deny rule never terminates processes that are already running, so a
    # block only takes full effect once those are stopped by hand.
    $stopped = @()
    if ($StopRunning) {
        $stopped = @(Stop-AppLockerProcesses -FileName @($targets.FileName) -WhatIf:$WhatIfPreference)
    }

    Write-Host ''
    Write-Host ("Blocked: {0}" -f ($blocked.FileName -join ', ')) -ForegroundColor Green
    if ($alreadyBlocked.Count -gt 0) {
        Write-Host ("Already blocked: {0}" -f ($alreadyBlocked -join ', ')) -ForegroundColor DarkGray
    }
    Write-Host ("Mode: {0}" -f $Mode) -ForegroundColor DarkGray
    if ($Mode -eq 'Hash') {
        Write-Host ("Hash: {0}" -f ($blocked.RuleHash -join ', ')) -ForegroundColor DarkGray
        Write-Host 'A hash rule stops matching after the program updates.' -ForegroundColor Yellow
    }
    if ($Mode -eq 'Publisher') {
        Write-Host ("Publisher: {0}" -f ($blocked.Publisher -join ', ')) -ForegroundColor DarkGray
    }
    Write-Host ("EXE enforcement mode: {0}" -f $modeAfter) -ForegroundColor DarkGray
    Write-Host ("Policy backup: {0}" -f $backupPath) -ForegroundColor DarkGray
    if ($decision) {
        Write-Host ("Verify {0}: {1}" -f $VerifyPath, $decision.PolicyDecision) -ForegroundColor DarkGray
    }
    Write-AppLockerEnforcementStatus -Enforcement $enforcementStatus -Recovery $recovery
    Write-AppLockerServiceStatus
    if ($stopped.Count -gt 0) {
        Write-Host ("Stopped running processes: {0}" -f ($stopped -join ', ')) -ForegroundColor DarkGray
    }

    return [pscustomobject]@{
        Action           = 'Blocked'
        BlockedFiles     = @($blocked.FileName)
        BlockedPaths     = @($blocked.RulePath)
        BlockedHashes    = @($blocked.RuleHash)
        BlockedPublishers = @($blocked.Publisher)
        Mode             = $Mode
        AlreadyBlocked   = @($alreadyBlocked)
        BackupPath       = $backupPath
        EnforcementMode  = $modeAfter
        Enforcement      = $enforcementStatus
        NeedsReboot      = $needsReboot
        ProbeResults     = $probeResults
        StoppedPids      = @($stopped)
        Verification     = $(if ($decision) { $decision.PolicyDecision } else { $null })
    }
}

function Remove-AppLockerBlock {
    <#
.SYNOPSIS
    Removes AppLocker executable filename blocks from the local policy.

.DESCRIPTION
    Deletes the EXE Deny rules that match the given file names, rule names, or
    rule ids, and drops the allow-all and packaged-app rules that this profile
    added once no Deny rule is left. Rules that were not created by
    Add-AppLockerBlock are kept unless -Force is given, so hand-written policy
    is never removed by accident.

.PARAMETER Name
    File name(s), rule name(s), or rule id(s) of the blocks to remove.

.PARAMETER Force
    Also remove matching rules that Add-AppLockerBlock did not create.

.PARAMETER BackupDirectory
    Directory that receives a copy of the local policy before it is changed.
    Defaults to the user temp directory.

.PARAMETER NoGroupPolicyRefresh
    Skip the gpupdate refresh that makes the change effective.

.EXAMPLE
    PS C:\> Remove-AppLockerBlock -Name example.exe
    Removes the filename block for example.exe.

.EXAMPLE
    PS C:\> Remove-AppLockerBlock -Name example.exe -Force
    Removes the block even when it was created outside this profile.

.OUTPUTS
    A summary object describing what was removed.

.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10

    Requires an elevated PowerShell session.
#>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [string[]]$Name,

        [switch]$Force,

        [string]$BackupDirectory = $env:TEMP,

        [switch]$NoGroupPolicyRefresh
    )

    $ErrorActionPreference = 'Stop'

    if (-not (Test-IsAdministrator)) {
        throw 'Remove-AppLockerBlock requires an elevated PowerShell session. Re-run as Administrator.'
    }

    Import-Module AppLocker -ErrorAction Stop

    $managedMarker = $_AppLockerInternal.ManagedMarker

    $local = Read-AppLockerPolicy
    $effective = Read-AppLockerPolicy -Effective
    $localDoc = $local.Document

    $localExe = $_ProfileHelpers.GetAppLockerRuleCollection($localDoc, 'Exe')
    $localAppx = $_ProfileHelpers.GetAppLockerRuleCollection($localDoc, 'Appx')
    $effectiveExe = $_ProfileHelpers.GetAppLockerRuleCollection($effective.Document, 'Exe')

    $removed = @()
    $removedDetails = @()
    $kept = @()

    if ($localExe) {
        foreach ($rule in @($_ProfileHelpers.GetAppLockerRules($localExe))) {
            if ($rule.GetAttribute('Action') -ne 'Deny') { continue }
            $info = $_ProfileHelpers.GetAppLockerRuleInfo($rule)
            $leaf = if ($info.Path) { ($info.Path -split '[\\/]')[-1] } else { '' }
            $isManaged = ($info.Description -like "*$managedMarker*")

            $isMatch = @($Name | Where-Object {
                $candidate = $_
                [string]::Equals($info.RuleId, $candidate, [System.StringComparison]::OrdinalIgnoreCase) -or
                [string]::Equals($info.Name, $candidate, [System.StringComparison]::OrdinalIgnoreCase) -or
                [string]::Equals($leaf, $candidate, [System.StringComparison]::OrdinalIgnoreCase) -or
                [string]::Equals($info.Target, $candidate, [System.StringComparison]::OrdinalIgnoreCase)
            }).Count -gt 0
            if (-not $isMatch) { continue }

            if (-not $isManaged -and -not $Force) {
                $kept += "$($info.Name) ($($info.Mode): $($info.Target))"
                continue
            }
            [void]$localExe.RemoveChild($rule)
            $removed += $info.Target
            $removedDetails += "$($info.Mode): $($info.Target)"
        }
    }

    if ($removed.Count -eq 0) {
        if ($kept.Count -gt 0) {
            Write-Host 'Matching rules were not created by Add-AppLockerBlock and were left in place:' -ForegroundColor Yellow
            $kept | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
            Write-Host 'Re-run with -Force to remove them anyway.' -ForegroundColor Yellow
        }
        else {
            # Nothing local matched; the block may come from a Group Policy.
            # Only rules that a Group Policy contributes are considered: the
            # effective policy is a snapshot and can still hold a rule this
            # profile created and that has since been removed.
            $localExeIds = $_ProfileHelpers.GetAppLockerRuleIdList($localExe)
            $effectiveExeRules = if ($effectiveExe) { @($_ProfileHelpers.GetAppLockerRules($effectiveExe)) } else { @() }
            $domainExeRules = $_ProfileHelpers.GetAppLockerDomainRules($effectiveExeRules, $localExeIds, $managedMarker)
            $report = @($_ProfileHelpers.GetAppLockerBlockReport($domainExeRules, $managedMarker, @()))
            $foreign = @($report | Where-Object {
                $_.Scope -eq 'GroupPolicy' -and
                ($_.FileName -in $Name -or $_.Target -in $Name)
            })
            if ($foreign.Count -gt 0) {
                Write-Host 'The matching block comes from a Group Policy and cannot be removed from this machine:' -ForegroundColor Yellow
                $foreign | ForEach-Object { Write-Host "  $($_.Mode): $($_.Target)" -ForegroundColor Yellow }
            }
            else {
                Write-Host 'No matching filename block was found.' -ForegroundColor Yellow
            }
        }

        Write-AppLockerServiceStatus
        return [pscustomobject]@{
            Action      = 'NotFound'
            Removed     = @()
            RemovedDetails = @()
            Kept        = @($kept)
            BackupPath  = $null
        }
    }

    if (-not $PSCmdlet.ShouldProcess(
            "AppLocker EXE policy ($($removed -join ', '))",
            'Remove executable filename block')) {
        return
    }

    # The allow-all rule exists only to keep other executables running while a
    # Deny rule is present, so it goes once no Deny rule is left.
    $remaining = if ($localExe) { @($_ProfileHelpers.GetAppLockerRules($localExe)) } else { @() }
    $remainingDeny = @($remaining | Where-Object { $_.GetAttribute('Action') -eq 'Deny' })
    if ($remainingDeny.Count -eq 0) {
        foreach ($rule in @($remaining | Where-Object {
            $_.GetAttribute('Description') -like "*$managedMarker*" -and
            [string]::Equals($_ProfileHelpers.GetAppLockerRulePath($_), '*', [System.StringComparison]::OrdinalIgnoreCase)
        })) {
            [void]$localExe.RemoveChild($rule)
        }
        $remaining = @($_ProfileHelpers.GetAppLockerRules($localExe))
    }
    if ($remaining.Count -eq 0) {
        [void]$localDoc.DocumentElement.RemoveChild($localExe)
        $localExe = $null
    }

    # The packaged-app rule only matters while EXE rules are enforced locally.
    if ($null -eq $localExe -and $localAppx) {
        foreach ($rule in @($_ProfileHelpers.GetAppLockerRules($localAppx) |
                Where-Object { $_.GetAttribute('Description') -like "*$managedMarker*" })) {
            [void]$localAppx.RemoveChild($rule)
        }
        if (@($_ProfileHelpers.GetAppLockerRules($localAppx)).Count -eq 0) {
            [void]$localDoc.DocumentElement.RemoveChild($localAppx)
        }
    }

    if (-not (Test-Path -LiteralPath $BackupDirectory)) {
        $null = New-Item -ItemType Directory -Path $BackupDirectory -Force
    }
    $backupPath = Join-Path $BackupDirectory ("AppLocker-backup-{0}.xml" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    [System.IO.File]::WriteAllText($backupPath, $local.Raw, [System.Text.UTF8Encoding]::new($false))

    $policyFile = Join-Path ([System.IO.Path]::GetTempPath()) ("AppLocker-{0}.xml" -f [guid]::NewGuid().ToString('N'))
    [System.IO.File]::WriteAllText($policyFile, $localDoc.OuterXml, [System.Text.UTF8Encoding]::new($false))
    try {
        Set-AppLockerPolicy -XmlPolicy $policyFile -ErrorAction Stop
    }
    finally {
        Remove-Item -LiteralPath $policyFile -Force -ErrorAction SilentlyContinue
    }

    if (-not $NoGroupPolicyRefresh) {
        & gpupdate.exe /force | Out-Null
    }

    Write-Host ''
    Write-Host ("Removed: {0}" -f ($removedDetails -join ', ')) -ForegroundColor Green
    if ($kept.Count -gt 0) {
        Write-Host ("Kept (not created here): {0}" -f ($kept -join ', ')) -ForegroundColor Yellow
    }
    Write-Host ("Policy backup: {0}" -f $backupPath) -ForegroundColor DarkGray

    Write-AppLockerServiceStatus
    return [pscustomobject]@{
        Action         = 'Removed'
        Removed        = @($removed)
        RemovedDetails = @($removedDetails)
        Kept           = @($kept)
        BackupPath     = $backupPath
    }
}

function Invoke-SystemUpdate {
    <#
.SYNOPSIS
    Upgrades WinGet packages, then scans or installs Windows Updates (alias isu).
.DESCRIPTION
    Requests elevation before updates start and runs both stages in one elevated
    worker. If inline Windows Sudo is not enabled, asks permission to run
    Enable-WindowsSudo first. Setup and worker elevation may each request UAC.
    WinGet accepts agreements and requests silent, noninteractive operation.
    Installer behavior can vary. Reports stage timestamps and total wall time,
    including consent and elevation. Completion means both stages were attempted;
    consult their diagnostics for individual update failures. Never reboots.
.PARAMETER InstallWindowsUpdates
    Downloads and installs Windows Updates instead of only scanning.
.PARAMETER UserScope
    Restricts WinGet to user-scope packages and suppresses installer elevation.
    Requires a non-elevated session; cannot combine with InstallWindowsUpdates.
.EXAMPLE
    isu
.EXAMPLE
    isu -InstallWindowsUpdates
.EXAMPLE
    isu -UserScope
#>
    [CmdletBinding()]
    param(
        [switch]$InstallWindowsUpdates,
        [switch]$UserScope
    )

    if ($UserScope -and $InstallWindowsUpdates) {
        throw 'Cannot combine -UserScope and -InstallWindowsUpdates.'
    }
    $isAdmin = Test-IsAdministrator
    if ($UserScope -and $isAdmin) {
        throw 'Cannot use -UserScope in an elevated PowerShell session. Run from a standard, non-elevated session.'
    }

    $originalTitle = $null
    try { $originalTitle = $Host.UI.RawUI.WindowTitle } catch {}
    $runClock = [Diagnostics.Stopwatch]::StartNew()
    $startedUtc = [datetime]::UtcNow
    $runCompleted = $false

    # Match aiu's cumulative hours, including runs longer than 24 hours.
    function Format-SystemUpdateElapsed {
        param([timespan]$Elapsed)
        return ('{0:00}:{1:mm\:ss}' -f [math]::Floor($Elapsed.TotalHours), $Elapsed)
    }

    Write-Host "Invoke-SystemUpdate started at $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')." -ForegroundColor Cyan
    try {
        # This block is self-contained: the elevated child only needs the existing
        # Windows Update helpers, not an installed copy of Invoke-SystemUpdate.
        $worker = {
            $updateCommand = if ($installUpdates) { 'Invoke-WindowsUpdate' } else { 'Invoke-WindowsUpdateScan' }
            if (-not (Get-Command $updateCommand -CommandType Function -ErrorAction SilentlyContinue)) {
                throw "Missing $updateCommand. Load the updated Windows PowerShell profile and rerun isu."
            }

            # The UTC start time crosses the process boundary and includes UAC wait.
            function Write-SystemUpdateStage {
                param([string]$Title)
                $elapsed = [datetime]::UtcNow - $updateStartedUtc
                $formatted = '{0:00}:{1:mm\:ss}' -f [math]::Floor($elapsed.TotalHours), $elapsed
                Write-Host ('[{0} | +{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $formatted, $Title) -ForegroundColor DarkCyan
            }

            Write-SystemUpdateStage 'WinGet upgrades'
            $wingetCommand = Get-Command winget -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if (-not $wingetCommand) {
                Write-Warning 'WinGet is not available; continuing to Windows Update.'
            }
            # The worker may run in an elevated child; use the probe only when that profile defines it.
            elseif ((Get-Command Test-WingetRunnable -CommandType Function -ErrorAction SilentlyContinue) -and
                -not (Test-WingetRunnable -WingetPath $wingetCommand.Source)) {
                Write-Warning 'WinGet is installed but failed to start; continuing to Windows Update.'
            }
            else {
                $arguments = @('upgrade', '--all', '--silent', '--disable-interactivity',
                    '--accept-package-agreements', '--accept-source-agreements', '--authentication-mode', 'silent')
                if ($userOnly) { $arguments += @('--scope', 'user') }
                $previousCompat = $env:__COMPAT_LAYER
                try {
                    if ($userOnly) { $env:__COMPAT_LAYER = 'RunAsInvoker' }
                    $process = Start-Process -FilePath $wingetCommand.Source -ArgumentList $arguments -NoNewWindow -Wait -PassThru -ErrorAction Stop
                    # WinGet uses this HRESULT when there are no applicable upgrades.
                    if ($process.ExitCode -notin 0, -1978335189) {
                        Write-Warning "WinGet upgrade returned exit code $($process.ExitCode); continuing to Windows Update."
                    }
                }
                catch {
                    Write-Warning "WinGet upgrade failed: $($_.Exception.Message); continuing to Windows Update."
                }
                finally {
                    if ($null -eq $previousCompat) {
                        Remove-Item Env:\__COMPAT_LAYER -ErrorAction SilentlyContinue
                    }
                    else { $env:__COMPAT_LAYER = $previousCompat }
                }
            }

            Write-SystemUpdateStage $(if ($installUpdates) { 'Windows Update installation' } else { 'Windows Update scan' })
            & $updateCommand
        }

        # Embed only typed values; live caller variables are not inherited by sudo.
        $workerText = '$installUpdates = ${0}; $userOnly = ${1}; $updateStartedUtc = [datetime]::new({2}, [DateTimeKind]::Utc)' -f
            $InstallWindowsUpdates.IsPresent, $UserScope.IsPresent, $startedUtc.Ticks
        $worker = [scriptblock]::Create($workerText + [Environment]::NewLine + $worker.ToString())

        if (-not $UserScope -and -not $isAdmin) {
            $sudoPath = Join-Path $env:SystemRoot 'System32\sudo.exe'
            $windowsVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
            if ([int]$windowsVersion.CurrentBuildNumber -lt 26100 -or -not (Test-Path -LiteralPath $sudoPath -PathType Leaf)) {
                throw 'Windows Sudo requires Windows 11 24H2 or later. Use isu -UserScope or run isu from an elevated session.'
            }
            $configPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo'
            $sudoConfig = Get-ItemProperty -LiteralPath $configPath -ErrorAction SilentlyContinue
            if (-not $sudoConfig -or $sudoConfig.Enabled -ne 3) {
                $answer = Read-Host 'Enable inline Windows Sudo with Enable-WindowsSudo? This changes the sudo configuration. [y/N]'
                if ($answer -notmatch '^(?i:y|yes)$') {
                    Write-Warning 'Run Enable-WindowsSudo and rerun this command, or use isu -UserScope.'
                    return
                }
                $enabled = Enable-WindowsSudo -ErrorAction Stop
                $sudoConfig = Get-ItemProperty -LiteralPath $configPath -ErrorAction SilentlyContinue
                if (-not $enabled -or -not $sudoConfig -or $sudoConfig.Enabled -ne 3) {
                    throw 'Windows Sudo setup did not complete. Run Enable-WindowsSudo and rerun this command, or use isu -UserScope.'
                }
            }
            # One early UAC approval covers both stages, including Windows Update installation.
            $global:LASTEXITCODE = 0
            Invoke-Elevated $worker -ErrorAction Stop
            if ($LASTEXITCODE -ne 0) { throw "Elevated update worker exited with code $LASTEXITCODE. Rerun this command after resolving the error." }
        }
        else {
            & $worker
        }
        $runCompleted = $true
    }
    finally {
        $runClock.Stop()
        try {
            if ($originalTitle) { $Host.UI.RawUI.WindowTitle = $originalTitle }
        } catch {}
        $outcome = if ($runCompleted) { 'completed' } else { 'stopped early' }
        Write-Host ('Invoke-SystemUpdate {0} at {1}; wall time {2}.' -f $outcome, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), (Format-SystemUpdateElapsed $runClock.Elapsed)) -ForegroundColor Cyan
    }
}

Set-Alias -Name isu -Value Invoke-SystemUpdate

function Invoke-WindowsUpdateScan {
    <#
.SYNOPSIS
    Scans for pending Windows Updates without making any system changes.
.DESCRIPTION
    Queries the Microsoft.Update.Session COM API for applicable updates and prints
    a summary table (KB, SizeMB, Severity, Reboot requirement, Title).
    Can be run in non-elevated user sessions.
.EXAMPLE
    PS C:\> Invoke-WindowsUpdateScan
.OUTPUTS
    Microsoft.Update.SearchResult or $null
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    [CmdletBinding()]
    param()

    try {
        $session  = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $searcher.ServerSelection = 2
    } catch {
        Write-Host "Failed to create Microsoft.Update.Session COM object: $($_.Exception.Message)" -ForegroundColor Red
        return $null
    }

    Write-Host "Scanning for Windows Updates..." -ForegroundColor Cyan
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $result = $searcher.Search("IsInstalled=0 AND IsHidden=0")
    } catch {
        Write-Host "Scan threw: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host ($_ProfileHelpers.ResolveWUHResult($_.Exception.HResult)) -ForegroundColor Red
        return $null
    }
    $sw.Stop()

    $color = switch ($result.ResultCode) { 2 {'Green'} 3 {'Yellow'} default {'Red'} }
    Write-Host ("Scan finished in {0:N1}s - {1}" -f `
        $sw.Elapsed.TotalSeconds, ($_ProfileHelpers.ResolveWUResultCode($result.ResultCode))) -ForegroundColor $color

    foreach ($w in $result.Warnings) {
        Write-Host ("  WARN {0} {1}" -f ($_ProfileHelpers.ResolveWUHResult($w.HResult)), $w.Message) -ForegroundColor Yellow
    }

    if ($result.ResultCode -notin 2,3) { Write-Host "Result not trustworthy." -ForegroundColor Red; return $result }

    if ($result.Updates.Count -eq 0) {
        if ($result.ResultCode -eq 3) {
            Write-Host "No updates returned, but scan reported errors - inconclusive." -ForegroundColor Yellow
        } else {
            Write-Host "No applicable updates available - system is up to date." -ForegroundColor Green
        }
        if ((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) {
            Write-Host "Note: reboot pending - more updates may appear after restart." -ForegroundColor Yellow
        }
        return $result
    }

    Write-Host "$($result.Updates.Count) update(s) available:" -ForegroundColor Yellow
    $result.Updates | ForEach-Object {
        [pscustomobject]@{
            KB        = ($_.KBArticleIDs -join ',')
            SizeMB    = [math]::Round($_.MaxDownloadSize / 1MB, 1)
            Severity  = $_.MsrcSeverity
            Reboot    = $_.InstallationBehavior.RebootBehavior -ne 0
            Dl        = $_.IsDownloaded
            Title     = if ($_.Title.Length -gt 60) { $_.Title.Substring(0,57) + '...' } else { $_.Title }
        }
    } | Format-Table -AutoSize | Out-Host

    return $result
}

function Invoke-WindowsUpdate {
    <#
.SYNOPSIS
    Downloads and installs pending Windows Updates. Requires Administrator rights.
.DESCRIPTION
    Scans, downloads, and installs pending updates using the Windows Update Agent API.
    Fails immediately if running in an un-elevated PowerShell session.
.PARAMETER ScanOnly
    Delegates to Invoke-WindowsUpdateScan without attempting download or installation.
.EXAMPLE
    PS C:\> Invoke-WindowsUpdate
.EXAMPLE
    PS C:\> Invoke-WindowsUpdate -ScanOnly
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-07
#>
    [CmdletBinding()]
    param(
        [switch]$ScanOnly
    )

    if ($ScanOnly) {
        Invoke-WindowsUpdateScan
        return
    }

    $isAdmin = ([Security.Principal.WindowsPrincipal]`
                [Security.Principal.WindowsIdentity]::GetCurrent()
               ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

    if (-not $isAdmin) {
        Write-Host "Error: Administrator rights are required to download and install Windows Updates." -ForegroundColor Red
        Write-Host "Please re-run PowerShell as Administrator (e.g. right-click -> 'Run as Administrator' or 'sudo powershell')." -ForegroundColor Yellow
        return
    }

    $scanResult = Invoke-WindowsUpdateScan
    if ($null -eq $scanResult -or $scanResult.Updates.Count -eq 0) {
        return
    }

    try {
        $session = New-Object -ComObject Microsoft.Update.Session
    } catch {
        Write-Host "Failed to create Microsoft.Update.Session COM object: $($_.Exception.Message)" -ForegroundColor Red
        return
    }

    # --- Download ---
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $scanResult.Updates) {
        if ($u.InstallationBehavior.CanRequestUserInput) {
            Write-Host "Skipping (needs user input): $($u.Title)" -ForegroundColor Yellow
            continue
        }
        if (-not $u.EulaAccepted) { $u.AcceptEula() }
        $null = $coll.Add($u)
    }
    if ($coll.Count -eq 0) { Write-Host "Nothing eligible to install." -ForegroundColor Yellow; return }

    Write-Host "Downloading $($coll.Count) update(s)..." -ForegroundColor Cyan
    $dl = $session.CreateUpdateDownloader()
    $dl.Updates = $coll
    try { $dlResult = $dl.Download() }
    catch {
        Write-Host "Download threw: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host ($_ProfileHelpers.ResolveWUHResult($_.Exception.HResult)) -ForegroundColor Red
        return
    }
    Write-Host ("Download: {0}" -f ($_ProfileHelpers.ResolveWUResultCode($dlResult.ResultCode)))

    for ($i = 0; $i -lt $coll.Count; $i++) {
        $ur = $dlResult.GetUpdateResult($i)
        if ($ur.ResultCode -ne 2) {
            Write-Host ("  FAILED {0}`n         {1}" -f `
                $coll.Item($i).Title, ($_ProfileHelpers.ResolveWUHResult($ur.HResult))) -ForegroundColor Red
        }
    }

    # --- Install (only what actually downloaded) ---
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $coll) { if ($u.IsDownloaded) { $null = $ready.Add($u) } }

    if ($ready.Count -eq 0) {
        Write-Host "No updates downloaded successfully - nothing to install." -ForegroundColor Red
        return
    }

    Write-Host "Installing $($ready.Count) update(s)..." -ForegroundColor Cyan
    $inst = $session.CreateUpdateInstaller()
    $inst.Updates = $ready
    try { $r = $inst.Install() }
    catch {
        Write-Host "Install threw: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host ($_ProfileHelpers.ResolveWUHResult($_.Exception.HResult)) -ForegroundColor Red
        return
    }

    Write-Host ("Install: {0}  RebootRequired={1}" -f `
        ($_ProfileHelpers.ResolveWUResultCode($r.ResultCode)), $r.RebootRequired)

    $(for ($i = 0; $i -lt $ready.Count; $i++) {
        $ur = $r.GetUpdateResult($i)
        [pscustomobject]@{
            Result  = $_ProfileHelpers.ResolveWUResultCode($ur.ResultCode)
            HResult = '0x{0:X8}' -f $ur.HResult
            Title   = $ready.Item($i).Title
        }
    }) | Format-Table -AutoSize -Wrap | Out-Host
}

function Use-GhCredential {
    <#
.SYNOPSIS
    Uses GitHub CLI for the current repository's GitHub HTTPS credentials.
.DESCRIPTION
    Replaces the repository-local GitHub credential helpers with an empty
    reset entry followed by gh. Repeated calls do not add duplicate entries.
    Uses the active gh account; select it separately with gh auth switch.
    Prints the active account when available; lookup failures are ignored.
    SSH remotes are unaffected.
.EXAMPLE
    PS C:\repo> Use-GhCredential
    Configures this repository to use gh for github.com HTTPS authentication.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-10
#>
    [CmdletBinding()]
    param()

    foreach ($command in 'git', 'gh') {
        if (-not (Get-Command $command -CommandType Application -ErrorAction SilentlyContinue)) {
            throw "$command must be installed and available on PATH."
        }
    }

    git rev-parse --git-dir *> $null
    if ($LASTEXITCODE -ne 0) { throw 'Run Use-GhCredential inside a Git repository.' }

    # Preserve the empty native argument in Windows PowerShell 5.1.
    # The empty helper resets helpers inherited from other configuration scopes.
    git --% config --local --replace-all credential.https://github.com.helper ""
    if ($LASTEXITCODE -ne 0) { throw 'Failed to reset the repository GitHub credential helpers.' }

    git config --local --add credential.https://github.com.helper '!gh auth git-credential'
    if ($LASTEXITCODE -ne 0) { throw 'Failed to configure the gh credential helper.' }

    Write-Host 'This repository now uses gh for GitHub HTTPS credentials.' -ForegroundColor Green
    # Account lookup is informational and must not fail credential setup.
    try {
        $statusJson = gh auth status --active --hostname github.com --json hosts --no-refresh 2>$null
        if ($LASTEXITCODE -eq 0 -and $statusJson) {
            $status = $statusJson | ConvertFrom-Json -ErrorAction Stop
            $account = $status.hosts.'github.com' | Where-Object { $_.active -and $_.login } | Select-Object -First 1
            if ($account) {
                Write-Host ("Current gh account: {0} (github.com)" -f $account.login) -ForegroundColor DarkGray
            }
        }
    } catch {
        # Keep the original output when gh cannot report an account.
    }
    Write-Host 'Authenticate with gh auth login or select an account with gh auth switch.' -ForegroundColor DarkGray
}

# Auto-load vault credentials at profile load time so every session starts with
# keys available. Uses -Quiet to avoid printing key counts in transient shells.
Load-AiApiKeysFromCS -Quiet
