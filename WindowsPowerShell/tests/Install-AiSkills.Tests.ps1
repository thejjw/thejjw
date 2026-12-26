Describe 'Install-AiSkills' {
    BeforeAll {
        # Load only the installer and its configuration; dot-sourcing the full
        # interactive profile would alter aliases, modules, and host settings.
        $runTokens = $null
        $runErrors = $null
        $runAst = [System.Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'),
            [ref]$runTokens,
            [ref]$runErrors
        )
        if ($runErrors) { throw "Profile contains parse errors: $($runErrors -join '; ')" }
        $runConfigAst = $runAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_AiSkillsInternal'
        }, $true)
        $runInstallerAst = $runAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Install-AiSkills'
        }, $true)
        # Set-OpenCodeSkillPermissions delegates JSONC normalization to
        # $_ProfileHelpers, so the helper module has to be loaded too.
        $runHelpersAst = $runAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_ProfileHelpers'
        }, $true)
        if (-not $runConfigAst -or -not $runInstallerAst -or -not $runHelpersAst) {
            throw 'Could not load Install-AiSkills and its configuration from the profile.'
        }
        . ([scriptblock]::Create($runConfigAst.Extent.Text))
        . ([scriptblock]::Create($runInstallerAst.Extent.Text))
        . ([scriptblock]::Create($runHelpersAst.Extent.Text))
        $script:productionExternalSources = $_AiSkillsInternal.ExternalSources
        $_AiSkillsInternal.ExternalSources = @()
        $script:copyItemCommand = Get-Command Copy-Item -CommandType Cmdlet
        $script:renameItemCommand = Get-Command Rename-Item -CommandType Cmdlet
        $script:fixtureRepo = Join-Path $TestDrive 'fixture-repo'
        $fixtureSkills = Join-Path $script:fixtureRepo 'ai-skills'
        $null = New-Item -ItemType Directory -Path $fixtureSkills -Force

        $allSkills = @(
            $_AiSkillsInternal.SharedAndClaudeSkills
            $_AiSkillsInternal.AntigravitySharedSkills
            $_AiSkillsInternal.AntigravityCliOnlySkills
            $_AiSkillsInternal.CodexSkills
        ) | Select-Object -Unique

        foreach ($skill in $allSkills) {
            $skillDir = Join-Path $fixtureSkills $skill
            $null = New-Item -ItemType Directory -Path $skillDir -Force
            Set-Content -LiteralPath (Join-Path $skillDir 'SKILL.md') -Value "# $skill" -Encoding UTF8
            Set-Content -LiteralPath (Join-Path $skillDir 'payload.txt') -Value "payload-$skill" -Encoding UTF8
        }

        $polishSkill = Join-Path $fixtureSkills 'polish-document'
        $polishReferences = Join-Path $polishSkill 'references'
        $polishScripts = Join-Path $polishSkill 'scripts'
        $polishAgents = Join-Path $polishSkill 'agents'
        $null = New-Item -ItemType Directory -Path $polishReferences, $polishScripts, $polishAgents -Force
        Set-Content -LiteralPath (Join-Path $polishReferences 'source-reconciliation.md') -Value 'nested-reference' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $polishScripts 'find-related-files.ps1') -Value 'nested-script' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $polishAgents 'openai.yaml') -Value 'nested-agent-metadata' -Encoding UTF8

        $externalSkill = Join-Path $script:fixtureRepo 'external-skills\external-test-skill'
        $null = New-Item -ItemType Directory -Path $externalSkill -Force
        Set-Content -LiteralPath (Join-Path $externalSkill 'SKILL.md') -Value '# external-test-skill' -Encoding UTF8
        Set-Content -LiteralPath (Join-Path $externalSkill 'payload.txt') -Value 'external-payload' -Encoding UTF8
        $externalSecond = Join-Path $script:fixtureRepo 'external-skills\external-second-skill'
        $null = New-Item -ItemType Directory -Path $externalSecond -Force
        Set-Content -LiteralPath (Join-Path $externalSecond 'SKILL.md') -Value '# external-second-skill' -Encoding UTF8
        $script:removeItemCommand = Get-Command Remove-Item -CommandType Cmdlet

        # Clear repository-local Git variables (restored in AfterAll) so an
        # inherited GIT_DIR or GIT_WORK_TREE cannot redirect fixture git calls
        # to a real checkout. The static list is cleared first so the query
        # itself runs clean, and also covers a failing query.
        $gitEnvNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($n in @(
                'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_OBJECT_DIRECTORY',
                'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_COMMON_DIR', 'GIT_NAMESPACE',
                'GIT_PREFIX', 'GIT_SUPER_PREFIX'
            )) { $null = $gitEnvNames.Add($n) }
        $script:savedGitEnv = @{}
        foreach ($n in $gitEnvNames) {
            $script:savedGitEnv[$n] = [Environment]::GetEnvironmentVariable($n, 'Process')
            [Environment]::SetEnvironmentVariable($n, $null, 'Process')
        }
        $localEnvVars = @()
        try { $localEnvVars = @(& git rev-parse --local-env-vars 2>$null) } catch { }
        foreach ($n in $localEnvVars) {
            if ("$n" -match '^GIT_[A-Z_]+$' -and $gitEnvNames.Add("$n")) {
                $script:savedGitEnv["$n"] = [Environment]::GetEnvironmentVariable("$n", 'Process')
                [Environment]::SetEnvironmentVariable("$n", $null, 'Process')
            }
        }

        & git -C $script:fixtureRepo init --initial-branch=main
        if ($LASTEXITCODE -ne 0) { throw 'Could not initialize the test Git repository.' }
        & git -C $script:fixtureRepo config user.email 'tests@example.invalid'
        & git -C $script:fixtureRepo config user.name 'Install-AiSkills Tests'
        # Ignore any machine-wide Git exclude rules when building the fixture.
        & git -C $script:fixtureRepo add --force ai-skills external-skills
        $commitOutput = & git -C $script:fixtureRepo -c commit.gpgsign=false commit -m 'test fixture' 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Could not commit the test Git fixture: $($commitOutput -join ' ')" }

        # Root-layout source (no SparsePath), like go-skills.
        $script:rootRepo = Join-Path $TestDrive 'root-layout-repo'
        $rootSkill = Join-Path $script:rootRepo 'root-skill'
        $null = New-Item -ItemType Directory -Path $rootSkill -Force
        Set-Content -LiteralPath (Join-Path $rootSkill 'SKILL.md') -Value '# root-skill' -Encoding UTF8
        $null = & git -C $script:rootRepo init --initial-branch=main 2>&1
        & git -C $script:rootRepo config user.email 'tests@example.invalid'
        & git -C $script:rootRepo config user.name 'Install-AiSkills Tests'
        & git -C $script:rootRepo add --force root-skill
        $null = & git -C $script:rootRepo -c commit.gpgsign=false commit -m 'root fixture' 2>&1
        if ($LASTEXITCODE -ne 0) { throw 'Could not commit the root-layout fixture.' }

        # Copies the fixture so a test can commit to or move its own remote.
        function New-FixtureCopy {
            $copy = Join-Path $TestDrive ('repo-' + [guid]::NewGuid().ToString('N'))
            & $script:copyItemCommand -LiteralPath $script:fixtureRepo -Destination $copy -Recurse -Force
            return $copy
        }

        # Commits new content for one file in a fixture repository.
        function Set-FixtureFile {
            param([string]$Repo, [string]$RelativePath, [string]$Value)
            Set-Content -LiteralPath (Join-Path $Repo $RelativePath) -Value $Value -Encoding UTF8
            & git -C $Repo add --force -- ($RelativePath -replace '\\', '/')
            $null = & git -C $Repo -c commit.gpgsign=false commit -m "update $RelativePath" 2>&1
            if ($LASTEXITCODE -ne 0) { throw "Could not commit $RelativePath" }
        }

        # Default cache root for the isolated USERPROFILE used by each test.
        function Get-TestCacheRoot {
            return (Join-Path $env:USERPROFILE 'AppData\Local\Temp\Install-AiSkills\cache-v2')
        }

        # Independent OpenCode evaluator: flattens top-level permission keys in
        # order, matches 'skill' and the skill name as case-insensitive
        # wildcards (a trailing ' *' being optional), and lets the last
        # matching rule win.
        function Get-EffectiveSkillAction {
            param([object]$Permission, [string]$Name)
            if ($Permission -is [string]) { return $Permission }
            $toRegex = {
                param($p)
                $body = [regex]::Escape($p) -replace '\\\*', '.*' -replace '\\\?', '.'
                if ($body.EndsWith('\ .*')) { $body = $body.Substring(0, $body.Length - 4) + '( .*)?' }
                '(?s)^' + $body + '$'
            }
            # JSON.parse key order: canonical array indices ascending, then
            # the other keys in file order.
            $jsOrder = {
                param($o)
                $indices = @(); $others = @()
                foreach ($p in $o.PSObject.Properties) {
                    if ($p.Name -match '^(0|[1-9][0-9]{0,9})\z' -and [uint64]$p.Name -lt 4294967295) { $indices += $p } else { $others += $p }
                }
                @($indices | Sort-Object { [uint64]$_.Name }) + $others
            }
            $action = 'ask'
            foreach ($prop in (& $jsOrder $Permission)) {
                if ('skill' -notmatch (& $toRegex $prop.Name)) { continue }
                if ($prop.Value -is [string]) { $action = $prop.Value; continue }
                foreach ($rule in (& $jsOrder $prop.Value)) {
                    if ($Name -match (& $toRegex $rule.Name)) { $action = $rule.Value }
                }
            }
            return $action
        }

        # Independent evaluator for a config that may carry OpenCode's native
        # permissions array: the legacy permission object first, then each
        # {action, resource, effect} rule in array order; the last match wins.
        function Get-EffectiveV2SkillAction {
            param([object]$Config, [string]$Name)
            $action = 'ask'
            if ($null -ne $Config.permission) { $action = Get-EffectiveSkillAction -Permission $Config.permission -Name $Name }
            $toRegex = { param($p) '(?s)^' + ([regex]::Escape($p) -replace '\\\*', '.*' -replace '\\\?', '.') + '$' }
            foreach ($rule in @($Config.permissions)) {
                if ('skill' -match (& $toRegex $rule.action) -and $Name -match (& $toRegex $rule.resource)) { $action = $rule.effect }
            }
            return $action
        }

        # Returns the OpenCode skill names (taste-skill also as its alias).
        function Get-OpenCodeCandidateNames {
            foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
                $skill
                if ($skill -eq 'taste-skill') { 'design-taste-frontend' }
            }
        }
    }

    BeforeEach {
        $_AiSkillsInternal.ExternalSources = @()
        $script:originalUserProfile = $env:USERPROFILE
        $script:originalCodexHome = $env:CODEX_HOME
        $env:USERPROFILE = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $env:CODEX_HOME = Join-Path $env:USERPROFILE '.codex'
        $null = New-Item -ItemType Directory -Path $env:USERPROFILE -Force
    }

    AfterEach {
        $env:USERPROFILE = $script:originalUserProfile
        $env:CODEX_HOME = $script:originalCodexHome
    }

    AfterAll {
        $_AiSkillsInternal.ExternalSources = $script:productionExternalSources
        # Restore the Git variables cleared in BeforeAll.
        foreach ($n in $script:savedGitEnv.Keys) {
            [Environment]::SetEnvironmentVariable($n, $script:savedGitEnv[$n], 'Process')
        }
    }

    It 'installs and replaces complete skill directories without leftovers' {
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $skillPath = Join-Path $env:USERPROFILE '.agents\skills\deep-research'
        Test-Path -LiteralPath (Join-Path $skillPath 'SKILL.md') | Should -BeTrue
        Set-Content -LiteralPath (Join-Path $skillPath 'stale.txt') -Value 'stale'

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -Force

        Test-Path -LiteralPath (Join-Path $skillPath 'stale.txt') | Should -BeFalse
        Test-Path -LiteralPath "$skillPath.tmp-install" | Should -BeFalse
        Test-Path -LiteralPath "$skillPath.backup-install" | Should -BeFalse
    }

    It 'installs the complete polish-document skill for Codex' {
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $skillPath = Join-Path $env:CODEX_HOME 'skills\polish-document'
        Test-Path -LiteralPath (Join-Path $skillPath 'SKILL.md') | Should -BeTrue
        Get-Content -LiteralPath (Join-Path $skillPath 'references\source-reconciliation.md') | Should -Be 'nested-reference'
        Get-Content -LiteralPath (Join-Path $skillPath 'scripts\find-related-files.ps1') | Should -Be 'nested-script'
        Get-Content -LiteralPath (Join-Path $skillPath 'agents\openai.yaml') | Should -Be 'nested-agent-metadata'
    }

    It 'routes shared and CLI-only skills to the current Antigravity roots' {
        $appRoot = Join-Path $env:USERPROFILE '.gemini\config\skills'
        $cliRoot = Join-Path $env:USERPROFILE '.gemini\antigravity-cli\skills'
        $null = New-Item -ItemType Directory -Path (Join-Path $appRoot 'unrelated-skill') -Force
        Set-Content -LiteralPath (Join-Path $appRoot 'unrelated-skill\keep.txt') -Value 'keep'

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        foreach ($root in @($appRoot, $cliRoot)) {
            $skillPath = Join-Path $root 'polish-document'
            Test-Path -LiteralPath (Join-Path $skillPath 'SKILL.md') | Should -BeTrue
            Get-Content -LiteralPath (Join-Path $skillPath 'references\source-reconciliation.md') | Should -Be 'nested-reference'
            Get-Content -LiteralPath (Join-Path $skillPath 'scripts\find-related-files.ps1') | Should -Be 'nested-script'
            Get-Content -LiteralPath (Join-Path $skillPath 'agents\openai.yaml') | Should -Be 'nested-agent-metadata'
        }
        Test-Path -LiteralPath (Join-Path $appRoot 'agy-usage-query') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $appRoot 'session-exporter') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $cliRoot 'agy-usage-query\SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $cliRoot 'session-exporter\SKILL.md') | Should -BeTrue
        Get-Content -LiteralPath (Join-Path $appRoot 'unrelated-skill\keep.txt') | Should -Be 'keep'

        foreach ($root in @($appRoot, $cliRoot)) {
            Set-Content -LiteralPath (Join-Path $root 'polish-document\stale.txt') -Value 'stale'
        }
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -Force
        foreach ($root in @($appRoot, $cliRoot)) {
            Test-Path -LiteralPath (Join-Path $root 'polish-document\stale.txt') | Should -BeFalse
        }
        Get-Content -LiteralPath (Join-Path $appRoot 'unrelated-skill\keep.txt') | Should -Be 'keep'
    }

    It 'installs external skills into both current Antigravity roots' {
        $_AiSkillsInternal.ExternalSources = @(
            @{
                Name       = 'fixture-external'
                RepoUrl    = $script:fixtureRepo
                Branch     = 'main'
                SparsePath = 'external-skills'
                Skills     = @('external-test-skill')
            }
        )

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        foreach ($relativeRoot in @('.gemini\config\skills', '.gemini\antigravity-cli\skills')) {
            $payload = Join-Path $env:USERPROFILE "$relativeRoot\external-test-skill\payload.txt"
            Get-Content -LiteralPath $payload | Should -Be 'external-payload'
        }
    }

    It 'preserves the previous installation when staging copy fails' {
        $skillPath = Join-Path $env:USERPROFILE '.agents\skills\codebase-docs'
        $null = New-Item -ItemType Directory -Path $skillPath -Force
        Set-Content -LiteralPath (Join-Path $skillPath 'old.txt') -Value 'old'
        Mock Copy-Item { throw 'copy failed' }

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*copy failed*'

        Get-Content -LiteralPath (Join-Path $skillPath 'old.txt') | Should -Be 'old'
        Test-Path -LiteralPath "$skillPath.tmp-install" | Should -BeFalse
        Test-Path -LiteralPath "$skillPath.backup-install" | Should -BeFalse
    }

    It 'restores the previous installation when staged promotion fails' {
        $skillPath = Join-Path $env:USERPROFILE '.agents\skills\codebase-docs'
        $null = New-Item -ItemType Directory -Path $skillPath -Force
        Set-Content -LiteralPath (Join-Path $skillPath 'old.txt') -Value 'old'
        $script:renameCalls = 0
        Mock Rename-Item {
            param($LiteralPath, $NewName)
            $script:renameCalls++
            if ($script:renameCalls -eq 2) { throw 'promotion failed' }
            & $script:renameItemCommand -LiteralPath $LiteralPath -NewName $NewName -ErrorAction Stop
        }

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*promotion failed*'

        Get-Content -LiteralPath (Join-Path $skillPath 'old.txt') | Should -Be 'old'
        Test-Path -LiteralPath "$skillPath.tmp-install" | Should -BeFalse
        Test-Path -LiteralPath "$skillPath.backup-install" | Should -BeFalse
    }

    It 'restores the previous App and IDE installation when its copy fails' {
        $skillPath = Join-Path $env:USERPROFILE '.gemini\config\skills\codebase-docs'
        $null = New-Item -ItemType Directory -Path $skillPath -Force
        Set-Content -LiteralPath (Join-Path $skillPath 'old.txt') -Value 'old'
        Mock Copy-Item {
            param($Path, $Destination, $Recurse, $Force)
            if ($Destination -like '*\.gemini\config\skills\*') { throw 'App copy failed' }
            & $script:copyItemCommand -Path $Path -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
        }

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*App copy failed*'

        Get-Content -LiteralPath (Join-Path $skillPath 'old.txt') | Should -Be 'old'
        Test-Path -LiteralPath "$skillPath.tmp-install" | Should -BeFalse
        Test-Path -LiteralPath "$skillPath.backup-install" | Should -BeFalse
    }

    It 'configures OpenCode and continues installing other tools on a Claude failure' {
        Mock Copy-Item {
            param($Path, $Destination, $Recurse, $Force)
            if ($Destination -like '*\.claude\*') { throw 'Claude copy failed' }
            & $script:copyItemCommand -Path $Path -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
        }

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*Claude copy failed*'

        $configPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.jsonc'
        $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
            $config.permission.skill.$skill | Should -Be 'allow'
        }
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.gemini\config\skills\herdr-orchestrate\SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.gemini\antigravity-cli\skills\herdr-orchestrate\SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $env:CODEX_HOME 'skills\herdr-orchestrate\SKILL.md') | Should -BeTrue
    }

    It 'does not change OpenCode permissions when its installation fails' {
        $configPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $configPath) -Force
        $originalConfig = '{"permission":{"skill":{"*":"deny"}},"model":"test/model"}'
        [IO.File]::WriteAllText($configPath, $originalConfig, [Text.UTF8Encoding]::new($false))
        Mock Copy-Item { throw 'OpenCode copy failed' }

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*OpenCode copy failed*'

        Get-Content -LiteralPath $configPath -Raw | Should -BeExactly $originalConfig
    }

    It 'preserves a scalar permission as the wildcard default' {
        $configPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $configPath) -Force
        [IO.File]::WriteAllText($configPath, '{"permission":"ask","model":"test/model"}', [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        $config.permission.'*' | Should -Be 'ask'
        $config.model | Should -Be 'test/model'
        $config.permission.skill.'deep-research' | Should -Be 'allow'
    }

    It 'preserves a scalar skill permission as the wildcard default' {
        $configPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.json'
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $configPath) -Force
        [IO.File]::WriteAllText($configPath, '{"permission":{"skill":"deny"},"model":"test/model"}', [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        $config.permission.skill.'*' | Should -Be 'deny'
        $config.model | Should -Be 'test/model'
        $config.permission.skill.'deep-research' | Should -Be 'allow'
    }

    It 'creates opencode.jsonc when no OpenCode config exists' {
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $jsoncPath = Join-Path $configDir 'opencode.jsonc'
        $jsonPath = Join-Path $configDir 'opencode.json'
        Test-Path -LiteralPath $jsoncPath | Should -BeTrue
        Test-Path -LiteralPath $jsonPath | Should -BeFalse

        $config = Get-Content -LiteralPath $jsoncPath -Raw | ConvertFrom-Json
        $config.permission.skill.'deep-research' | Should -Be 'allow'
    }

    It 'prefers an existing opencode.jsonc over opencode.json' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $jsonPath = Join-Path $configDir 'opencode.json'
        $jsoncPath = Join-Path $configDir 'opencode.jsonc'
        $jsonText = '{"model":"from-json"}'
        [IO.File]::WriteAllText($jsonPath, $jsonText, [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($jsoncPath, '{"model":"from-jsonc"}', [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $configJsonc = Get-Content -LiteralPath $jsoncPath -Raw | ConvertFrom-Json
        $configJsonc.model | Should -Be 'from-jsonc'
        $configJsonc.permission.skill.'deep-research' | Should -Be 'allow'
        Get-Content -LiteralPath $jsonPath -Raw | Should -BeExactly $jsonText
    }

    It 'normalizes JSONC comments and trailing commas, and keeps the backup' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.jsonc'
        $jsonc = @'
{
  // commenting like a human
  "model": "test/model", /* trailing block comment */
  "permission": { "skill": { "existing": "allow", } },
}
'@
        [IO.File]::WriteAllText($configPath, $jsonc, [Text.UTF8Encoding]::new($false))

        $warnings = @()
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -WarningVariable warnings

        $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        $config.model | Should -Be 'test/model'
        $config.permission.skill.existing | Should -Be 'allow'
        $config.permission.skill.'deep-research' | Should -Be 'allow'
        @($warnings).Count | Should -BeGreaterThan 0
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.jsonc.backup-*').Count | Should -Be 1
    }

    It 'discards the backup when the config has no comments' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        [IO.File]::WriteAllText($configPath, '{"model":"test/model","permission":{"skill":{"existing":"allow"},},}', [Text.UTF8Encoding]::new($false))

        $warnings = @()
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -WarningVariable warnings

        $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        $config.permission.skill.existing | Should -Be 'allow'
        $config.permission.skill.'deep-research' | Should -Be 'allow'
        @($warnings).Count | Should -Be 0
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'leaves an already-configured file untouched' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.jsonc'
        $skillPermissions = @{}
        foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
            $skillPermissions[$skill] = 'allow'
            if ($skill -eq 'taste-skill') { $skillPermissions['design-taste-frontend'] = 'allow' }
        }
        $existing = [pscustomobject]@{ permission = [pscustomobject]@{ skill = [pscustomobject]$skillPermissions } }
        $existingText = $existing | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($configPath, $existingText, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        Get-Content -LiteralPath $configPath -Raw | Should -BeExactly $existingText
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.jsonc.backup-*').Count | Should -Be 0
    }

    It 'round-trips a <Levels>-level nested OpenCode config without truncation' -TestCases @(
        @{ Levels = 25 }
        @{ Levels = 101 }
    ) {
        param($Levels)
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        # Root object (1) + leaf object (1) + wrappers = $Levels containers.
        $wrappers = $Levels - 2
        $inner = '{"leaf":"deepest-value"}'
        for ($i = 1; $i -le $wrappers; $i++) { $inner = '{"l' + $i + '":' + $inner + '}' }
        $text = '{"model":"test/model","deep":' + $inner + '}'
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $config = [IO.File]::ReadAllText($configPath) | ConvertFrom-Json
        $node = $config.deep
        for ($i = $wrappers; $i -ge 1; $i--) { $node = $node.("l$i") }
        $node.leaf | Should -BeExactly 'deepest-value'
        $config.permission.skill.'deep-research' | Should -Be 'allow'

        $bytes = [IO.File]::ReadAllBytes($configPath)
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'refuses an OpenCode config nested deeper than ConvertTo-Json can write and leaves it untouched (<Format>)' -TestCases @(
        @{ Format = 'V1' }
        @{ Format = 'V2' }
    ) {
        param($Format)
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $text = '{"deep-marker":true}'
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))
        # Windows PowerShell 5.1 cannot parse more than 101 levels from a file,
        # so hand the installer an over-deep object for this config only.
        $deep = [pscustomobject]@{ leaf = 'deepest-value' }
        for ($i = 0; $i -lt 105; $i++) { $deep = [pscustomobject]@{ n = $deep } }
        $script:deepConfig = [pscustomobject]@{ deep = $deep }
        if ($Format -eq 'V2') { $script:deepConfig | Add-Member -NotePropertyName permissions -NotePropertyValue @() }
        $script:convertFromJsonCommand = Get-Command ConvertFrom-Json -CommandType Cmdlet
        Mock ConvertFrom-Json {
            param($InputObject)
            if ("$InputObject" -like '*deep-marker*') { return $script:deepConfig }
            $InputObject | & $script:convertFromJsonCommand
        }

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*more than the 101 levels*'

        [IO.File]::ReadAllText($configPath) | Should -BeExactly $text
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'preserves BOMless UTF-8 non-ASCII values in opencode.jsonc' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.jsonc'
        $label = [string]([char]0xD55C) + [char]0xAE00 + '-' + [char]0x00E9
        $jsonc = @{ note = $label } | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($configPath, $jsonc, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $bytes = [IO.File]::ReadAllBytes($configPath)
        @($bytes | Select-Object -First 3) | Should -Not -Be @(0xEF, 0xBB, 0xBF)
        $config = [IO.File]::ReadAllText($configPath) | ConvertFrom-Json
        ($config.note -ceq $label) | Should -BeTrue
        $config.permission.skill.'deep-research' | Should -Be 'allow'
    }

    It 'skips unchanged skills without -Force and updates only changed skills on new commit' {
        $repoCopy = Join-Path $TestDrive ('repo-' + [guid]::NewGuid().ToString('N'))
        Copy-Item -LiteralPath $script:fixtureRepo -Destination $repoCopy -Recurse -Force

        Install-AiSkills -RepoUrl $repoCopy -Branch main

        $unchangedPath = Join-Path $env:USERPROFILE '.agents\skills\deep-research'
        $changedPath = Join-Path $env:USERPROFILE '.agents\skills\herdr-orchestrate'
        Set-Content -LiteralPath (Join-Path $unchangedPath 'keep-marker.txt') -Value 'keep'
        Set-Content -LiteralPath (Join-Path $changedPath 'stale.txt') -Value 'stale'

        # Unchanged repeat run skips re-copying completely.
        $script:copyCalls = 0
        Mock Copy-Item {
            param($Path, $Destination, $Recurse, $Force)
            $script:copyCalls++
            & $script:copyItemCommand -Path $Path -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
        }
        Install-AiSkills -RepoUrl $repoCopy -Branch main
        $script:copyCalls | Should -Be 0
        Test-Path -LiteralPath (Join-Path $unchangedPath 'keep-marker.txt') | Should -BeTrue

        # Commit a change to herdr-orchestrate only; only it should be replaced.
        Set-Content -LiteralPath (Join-Path $repoCopy 'ai-skills\herdr-orchestrate\SKILL.md') -Value '# herdr-orchestrate v2' -Encoding UTF8
        & git -C $repoCopy add ai-skills/herdr-orchestrate/SKILL.md
        $null = & git -C $repoCopy -c commit.gpgsign=false commit -m 'update herdr-orchestrate'
        $LASTEXITCODE | Should -Be 0

        Install-AiSkills -RepoUrl $repoCopy -Branch main
        Get-Content -LiteralPath (Join-Path $changedPath 'SKILL.md') | Should -Be '# herdr-orchestrate v2'
        Test-Path -LiteralPath (Join-Path $changedPath 'stale.txt') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $unchangedPath 'keep-marker.txt') | Should -BeTrue
    }

    It 'continues past a single locked Claude skill and throws an aggregated error at the end' {
        $lockedSkill = Join-Path $env:USERPROFILE '.claude\skills\codebase-docs'
        $null = New-Item -ItemType Directory -Path $lockedSkill -Force
        Set-Content -LiteralPath (Join-Path $lockedSkill 'old.txt') -Value 'old'

        Mock Rename-Item {
            param($LiteralPath, $NewName)
            if ($LiteralPath -eq $lockedSkill) {
                throw [System.IO.IOException]::new("Access to the path '$lockedSkill' is denied.")
            }
            & $script:renameItemCommand -LiteralPath $LiteralPath -NewName $NewName -ErrorAction Stop
        }

        $warnings = @()
        $caught = $null
        try {
            Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -WarningVariable warnings
        }
        catch {
            $caught = $_.Exception.Message
        }

        $caught | Should -Match '1 failure\(s\)'
        $caught | Should -Match 'Claude Code/codebase-docs'
        Get-Content -LiteralPath (Join-Path $lockedSkill 'old.txt') | Should -Be 'old'
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\herdr-orchestrate\SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.gemini\config\skills\codebase-docs\SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.gemini\antigravity-cli\skills\codebase-docs\SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $env:CODEX_HOME 'skills\herdr-orchestrate\SKILL.md') | Should -BeTrue
    }

    It 'retries transient IOException on Rename-Item and succeeds' {
        $skillPath = Join-Path $env:USERPROFILE '.claude\skills\codebase-docs'
        $null = New-Item -ItemType Directory -Path $skillPath -Force
        Set-Content -LiteralPath (Join-Path $skillPath 'old.txt') -Value 'old'

        $script:transientThrows = 0
        Mock Rename-Item {
            param($LiteralPath, $NewName)
            if ($LiteralPath -eq $skillPath -and $script:transientThrows -eq 0) {
                $script:transientThrows++
                throw [System.IO.IOException]::new('Access to the path is denied.')
            }
            & $script:renameItemCommand -LiteralPath $LiteralPath -NewName $NewName -ErrorAction Stop
        }

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $script:transientThrows | Should -Be 1
        Test-Path -LiteralPath (Join-Path $skillPath 'SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $skillPath 'old.txt') | Should -BeFalse
    }

    It 'caches shallow clones under temp and narrows sparse-checkout to requested skills' {
        $unusedDir = Join-Path $script:fixtureRepo 'external-skills\unused-sibling'
        $null = New-Item -ItemType Directory -Path $unusedDir -Force
        Set-Content -LiteralPath (Join-Path $unusedDir 'SKILL.md') -Value '# unused-sibling' -Encoding UTF8
        & git -C $script:fixtureRepo add external-skills/unused-sibling
        $null = & git -C $script:fixtureRepo -c commit.gpgsign=false commit -m 'add unused sibling'
        $LASTEXITCODE | Should -Be 0

        $_AiSkillsInternal.ExternalSources = @(
            @{
                Name       = 'fixture-external'
                RepoUrl    = $script:fixtureRepo
                Branch     = 'main'
                SparsePath = 'external-skills'
                Skills     = @('external-test-skill')
            }
        )

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $cacheRoot = Join-Path $env:USERPROFILE 'AppData\Local\Temp\Install-AiSkills\cache-v2'
        $extClone = Join-Path $cacheRoot 'fixture-external'
        Test-Path -LiteralPath (Join-Path $extClone 'external-skills\external-test-skill\SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $extClone 'external-skills\unused-sibling') | Should -BeFalse
        $sparseList = @(& git -C $extClone sparse-checkout list)
        $sparseList | Should -Contain 'external-skills/external-test-skill'
        $sparseList | Should -Not -Contain 'external-skills/unused-sibling'
        Test-Path -LiteralPath (Join-Path $extClone '.git\aiskills-cache-owner') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\external-test-skill\.aiskills-receipt.json') | Should -BeTrue
    }

    It 'installs, skips and refreshes a repository-root skill without Git metadata' {
        $repo = New-FixtureCopy
        Set-FixtureFile $repo 'SKILL.md' '# demo'
        $_AiSkillsInternal.ExternalSources = @(
            @{ Name = 'demo-repo'; RepoUrl = $repo; Branch = 'main'; RootSkill = $true; Skills = @('demo') }
        )
        $dst = Join-Path $env:USERPROFILE '.claude\skills\demo'
        $payload = 'ai-skills\deep-research\payload.txt'
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        Get-Content (Join-Path $dst 'SKILL.md') | Should -Be '# demo'
        Test-Path (Join-Path $dst '.git') | Should -BeFalse
        Test-Path (Join-Path $dst $payload) | Should -BeTrue
        $receipt = Get-Content (Join-Path $dst '.aiskills-receipt.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        $receipt.treeHash | Should -Be (& git -C $repo rev-parse 'HEAD^{tree}')

        $marker = Join-Path $dst 'local.txt'
        Set-Content $marker 'keep on skip'
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        Test-Path $marker | Should -BeTrue

        Set-FixtureFile $repo $payload 'updated'
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        Get-Content (Join-Path $dst $payload) | Should -Be 'updated'
        Test-Path $marker | Should -BeFalse
    }

    It 'installs the configured Visualize skill without running setup or caching' {
        $source = ($script:productionExternalSources | Where-Object Name -eq 'visualize').Clone()
        $source.RepoUrl | Should -Be 'https://github.com/Aaryan1524/Visualize.git'
        $source.RepoUrl = New-FixtureCopy
        Set-FixtureFile $source.RepoUrl 'SKILL.md' '# visualize'
        $_AiSkillsInternal.ExternalSources = @($source)
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -NoCache
        $dst = Join-Path $env:CODEX_HOME 'skills\visualize'
        Get-Content (Join-Path $dst 'SKILL.md') | Should -Be '# visualize'
        Test-Path (Join-Path $dst '.aiskills-receipt.json') | Should -BeFalse
    }

    It 'rejects a repository-root skill missing SKILL.md' {
        $_AiSkillsInternal.ExternalSources = @(
            @{ Name = 'demo-repo'; RepoUrl = $script:rootRepo; Branch = 'main'; RootSkill = $true; Skills = @('demo') }
        )
        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*Missing SKILL.md*'
        Test-Path (Join-Path $env:USERPROFILE '.claude\skills\demo') | Should -BeFalse
    }

    It 'makes a shallow clone from a file:// URL' {
        $repo = New-FixtureCopy
        Set-FixtureFile -Repo $repo -RelativePath 'ai-skills\deep-research\payload.txt' -Value 'second commit'
        $url = ([uri]$repo).AbsoluteUri
        $url | Should -BeLike 'file:///*'

        Install-AiSkills -RepoUrl $url -Branch main

        $clone = Join-Path (Get-TestCacheRoot) 'thejjw'
        (& git -C $clone rev-parse --is-shallow-repository) | Should -Be 'true'
        @(& git -C $clone rev-list --count HEAD) | Should -Be '1'
        Get-Content -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\payload.txt') | Should -Be 'second commit'
    }

    It 'installs from a file:/// URL whose path has @ in a directory segment' {
        $parent = Join-Path $TestDrive ('dir@home-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $parent -Force
        $repo = Join-Path $parent 'repo'
        & $script:copyItemCommand -LiteralPath $script:fixtureRepo -Destination $repo -Recurse -Force
        $url = 'file:///' + ($repo -replace '\\', '/')
        $url | Should -Match '^file:///[A-Za-z]:/.*@'

        Install-AiSkills -RepoUrl $url -Branch main

        Get-Content -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -Be '# deep-research'
    }

    It 'applies a changed sparse selection on a warm cache at the same commit' {
        $repo = New-FixtureCopy
        $source = @{
            Name       = 'fixture-external'
            RepoUrl    = $repo
            Branch     = 'main'
            SparsePath = 'external-skills'
            Skills     = @('external-test-skill')
        }
        $_AiSkillsInternal.ExternalSources = @($source)
        Install-AiSkills -RepoUrl $repo -Branch main
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\external-second-skill') | Should -BeFalse

        $source.Skills = @('external-test-skill', 'external-second-skill')
        Install-AiSkills -RepoUrl $repo -Branch main

        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\external-second-skill\SKILL.md') | Should -BeTrue
        $sparseList = @(& git -C (Join-Path (Get-TestCacheRoot) 'fixture-external') sparse-checkout list)
        $sparseList | Should -Contain 'external-skills/external-second-skill'
    }

    It 'restores deleted, modified, and untracked files in a cached clone before reuse' {
        $repo = New-FixtureCopy
        Install-AiSkills -RepoUrl $repo -Branch main

        $cachedSkills = Join-Path (Get-TestCacheRoot) 'thejjw\ai-skills'
        Remove-Item -LiteralPath (Join-Path $cachedSkills 'deep-research\payload.txt') -Force
        Set-Content -LiteralPath (Join-Path $cachedSkills 'polish-document\SKILL.md') -Value 'tampered'
        Set-Content -LiteralPath (Join-Path $cachedSkills 'deep-research\extra.txt') -Value 'extra'

        Install-AiSkills -RepoUrl $repo -Branch main -Force

        $claudeSkills = Join-Path $env:USERPROFILE '.claude\skills'
        Get-Content -LiteralPath (Join-Path $claudeSkills 'deep-research\payload.txt') | Should -Be 'payload-deep-research'
        Get-Content -LiteralPath (Join-Path $claudeSkills 'polish-document\SKILL.md') | Should -Be '# polish-document'
        Test-Path -LiteralPath (Join-Path $claudeSkills 'deep-research\extra.txt') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $cachedSkills 'deep-research\payload.txt') | Should -BeTrue
    }

    It 'does not skip after a -NoCache install of different content' {
        $repoA = New-FixtureCopy
        $repoB = New-FixtureCopy
        Set-FixtureFile -Repo $repoB -RelativePath 'ai-skills\deep-research\SKILL.md' -Value '# deep-research B'
        $skillFile = Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md'

        Install-AiSkills -RepoUrl $repoA -Branch main
        Install-AiSkills -RepoUrl $repoB -Branch main -NoCache
        Get-Content -LiteralPath $skillFile | Should -Be '# deep-research B'

        Install-AiSkills -RepoUrl $repoA -Branch main
        Get-Content -LiteralPath $skillFile | Should -Be '# deep-research'
    }

    It 'does not skip when alternating -CacheDir between different sources' {
        $repoA = New-FixtureCopy
        $repoB = New-FixtureCopy
        Set-FixtureFile -Repo $repoB -RelativePath 'ai-skills\deep-research\SKILL.md' -Value '# deep-research B'
        $cacheA = Join-Path $TestDrive ('cacheA-' + [guid]::NewGuid().ToString('N'))
        $cacheB = Join-Path $TestDrive ('cacheB-' + [guid]::NewGuid().ToString('N'))
        $skillFile = Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md'

        Install-AiSkills -RepoUrl $repoA -Branch main -CacheDir $cacheA
        Install-AiSkills -RepoUrl $repoB -Branch main -CacheDir $cacheB
        Get-Content -LiteralPath $skillFile | Should -Be '# deep-research B'

        Install-AiSkills -RepoUrl $repoA -Branch main -CacheDir $cacheA
        Get-Content -LiteralPath $skillFile | Should -Be '# deep-research'
    }

    It 'keeps the existing cache when the remote is unreachable' {
        $repo = New-FixtureCopy
        Install-AiSkills -RepoUrl $repo -Branch main
        Move-Item -LiteralPath $repo -Destination "$repo-offline"

        $warnings = @()
        Install-AiSkills -RepoUrl $repo -Branch main -Force -WarningVariable warnings

        ($warnings -join "`n") | Should -Match 'existing cached clone'
        $clone = Join-Path (Get-TestCacheRoot) 'thejjw'
        Test-Path -LiteralPath (Join-Path $clone 'ai-skills\deep-research\SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $clone '.git\aiskills-cache-owner') | Should -BeTrue
        @(Get-ChildItem -LiteralPath (Get-TestCacheRoot) | Where-Object { $_.Name -like 'thejjw.*' }).Count | Should -Be 0
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -BeTrue
    }

    It 'reuses a warm cache and falls back offline for a relative -RepoUrl' {
        $parent = Join-Path $TestDrive ('rel-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $parent
        $absolute = Join-Path $parent 'fixture-repo'
        & $script:copyItemCommand -LiteralPath $script:fixtureRepo -Destination $absolute -Recurse -Force
        $_AiSkillsInternal.ExternalSources = @(
            @{ Name = 'rel-external'; RepoUrl = '.\fixture-repo'; Branch = 'main'; SparsePath = 'external-skills'; Skills = @('external-test-skill') }
        )
        $clones = @('thejjw', 'rel-external' | ForEach-Object { Join-Path (Get-TestCacheRoot) $_ })
        $skillFile = Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md'
        $extSkillFile = Join-Path $env:USERPROFILE '.claude\skills\external-test-skill\SKILL.md'

        Push-Location -LiteralPath $parent
        try {
            Install-AiSkills -RepoUrl '.\fixture-repo' -Branch main
            foreach ($clone in $clones) {
                # Marker and origin both hold the absolute path, so they match.
                [IO.File]::ReadAllLines((Join-Path $clone '.git\aiskills-cache-owner'))[1] | Should -BeExactly "repoUrl=$absolute"
                @(& git -C $clone config --get remote.origin.url)[0] | Should -BeExactly $absolute
                Set-Content -LiteralPath (Join-Path $clone '.git\warm-update-sentinel') -Value 'keep'
            }

            # Warm repeat run: reused in place, and receipts skip every copy.
            $script:copyCalls = 0
            Mock Copy-Item {
                param($Path, $Destination, $Recurse, $Force)
                $script:copyCalls++
                & $script:copyItemCommand -Path $Path -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
            }
            $warmWarnings = @()
            $verbose = @(Install-AiSkills -RepoUrl './fixture-repo/' -Branch main -Verbose -WarningVariable warmWarnings 4>&1)
            (@($warmWarnings) + @($verbose) | ForEach-Object { "$_" }) -join "`n" | Should -Not -Match 're-clon|Cloning'
            $script:copyCalls | Should -Be 0
            foreach ($clone in $clones) {
                Test-Path -LiteralPath (Join-Path $clone '.git\warm-update-sentinel') | Should -BeTrue
            }

            # Offline: a trailing separator still names the same cached clone.
            Move-Item -LiteralPath $absolute -Destination "$absolute-offline"
            Remove-Item -LiteralPath $skillFile, $extSkillFile -Force
            $warnings = @()
            Install-AiSkills -RepoUrl '.\fixture-repo\' -Branch main -Force -WarningVariable warnings
            @($warnings | Where-Object { "$_" -match 'existing cached clone' }).Count | Should -Be 2
            ($warnings -join "`n") | Should -Not -Match 'unavailable'
            Get-Content -LiteralPath $skillFile | Should -Be '# deep-research'
            Test-Path -LiteralPath $extSkillFile | Should -BeTrue
            foreach ($clone in $clones) {
                Test-Path -LiteralPath (Join-Path $clone '.git\warm-update-sentinel') | Should -BeTrue
            }
        }
        finally {
            Pop-Location
        }
    }

    It 'fails on a missing branch instead of reusing another cached branch' {
        $repo = New-FixtureCopy
        Install-AiSkills -RepoUrl $repo -Branch main

        { Install-AiSkills -RepoUrl $repo -Branch nope } | Should -Throw "*'nope' was not found*"

        $clone = Join-Path (Get-TestCacheRoot) 'thejjw'
        Test-Path -LiteralPath (Join-Path $clone 'ai-skills\deep-research\SKILL.md') | Should -BeTrue
    }

    It 'updates a warm cache to the branch, not a same-named tag' {
        $repo = New-FixtureCopy
        Install-AiSkills -RepoUrl $repo -Branch main
        $clone = Join-Path (Get-TestCacheRoot) 'thejjw'
        $markerPath = Join-Path $clone '.git\aiskills-cache-owner'
        $skillFile = Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md'

        # Remote: refs/tags/main (annotated) at C, refs/heads/main moved A -> B.
        Set-FixtureFile -Repo $repo -RelativePath 'ai-skills\deep-research\SKILL.md' -Value '# deep-research C'
        $null = & git -C $repo -c tag.gpgsign=false tag -a main -m 'tag C' 2>&1
        $LASTEXITCODE | Should -Be 0
        $null = & git -C $repo reset --hard --quiet HEAD~1 2>&1
        Set-FixtureFile -Repo $repo -RelativePath 'ai-skills\deep-research\SKILL.md' -Value '# deep-research B'
        $commitB = @(& git -C $repo rev-parse refs/heads/main)[0]
        $commitC = @(& git -C $repo rev-parse 'refs/tags/main^{commit}')[0]
        $commitB | Should -Not -Be $commitC

        # Warm update A -> B in place: a staging re-clone would drop the sentinel.
        $sentinel = Join-Path $clone '.git\warm-update-sentinel'
        Set-Content -LiteralPath $sentinel -Value 'keep'
        $warmWarnings = @()
        Install-AiSkills -RepoUrl $repo -Branch main -WarningVariable warmWarnings
        ($warmWarnings -join "`n") | Should -Not -Match 're-cloning'
        Test-Path -LiteralPath $sentinel | Should -BeTrue
        Get-Content -LiteralPath $skillFile | Should -Be '# deep-research B'
        @(& git -C $clone rev-parse HEAD)[0] | Should -Be $commitB
        [IO.File]::ReadAllLines($markerPath)[3] | Should -Be "commit=$commitB"

        # Offline reuse serves B.
        Move-Item -LiteralPath $repo -Destination "$repo-offline"
        Remove-Item -LiteralPath $skillFile -Force
        $warnings = @()
        Install-AiSkills -RepoUrl $repo -Branch main -Force -WarningVariable warnings
        ($warnings -join "`n") | Should -Match 'existing cached clone'
        Get-Content -LiteralPath $skillFile | Should -Be '# deep-research B'

        # A cold clone also resolves the branch.
        Move-Item -LiteralPath "$repo-offline" -Destination $repo
        $coldCache = Join-Path $TestDrive ('cold-' + [guid]::NewGuid().ToString('N'))
        Install-AiSkills -RepoUrl $repo -Branch main -CacheDir $coldCache -Force
        @(& git -C (Join-Path $coldCache 'thejjw') rev-parse HEAD)[0] | Should -Be $commitB
        Get-Content -LiteralPath $skillFile | Should -Be '# deep-research B'
    }

    It 'updates a warm cache in place to the peeled commit of a moved annotated tag' {
        $repo = New-FixtureCopy
        $null = & git -C $repo -c tag.gpgsign=false tag -a release -m 'release A' 2>&1
        $LASTEXITCODE | Should -Be 0
        Install-AiSkills -RepoUrl $repo -Branch release
        $clone = Join-Path (Get-TestCacheRoot) 'thejjw'
        $sentinel = Join-Path $clone '.git\warm-update-sentinel'
        Set-Content -LiteralPath $sentinel -Value 'keep'

        Set-FixtureFile -Repo $repo -RelativePath 'ai-skills\deep-research\SKILL.md' -Value '# release B'
        $null = & git -C $repo -c tag.gpgsign=false tag -f -a release -m 'release B' 2>&1
        $LASTEXITCODE | Should -Be 0
        $commit = @(& git -C $repo rev-parse 'refs/tags/release^{commit}')[0]
        $commit | Should -Not -Be @(& git -C $repo rev-parse refs/tags/release)[0]

        Install-AiSkills -RepoUrl $repo -Branch release

        Test-Path -LiteralPath $sentinel | Should -BeTrue
        @(& git -C $clone rev-parse HEAD)[0] | Should -Be $commit
        $markerPath = Join-Path $clone '.git\aiskills-cache-owner'
        [IO.File]::ReadAllLines($markerPath)[3] | Should -Be "commit=$commit"
        Get-Content -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -Be '# release B'
    }

    It 'keeps the owned cache intact when a replacement clone fails' {
        $repo = New-FixtureCopy
        Install-AiSkills -RepoUrl $repo -Branch main
        $cacheRoot = Get-TestCacheRoot
        $clone = Join-Path $cacheRoot 'thejjw'
        $headBefore = @(& git -C $clone rev-parse HEAD)[0]

        # A different origin forces a re-clone, which fails for a missing path.
        { Install-AiSkills -RepoUrl (Join-Path $TestDrive 'no-such-repo') -Branch main } | Should -Throw '*git clone failed*'

        @(& git -C $clone rev-parse HEAD)[0] | Should -Be $headBefore
        Test-Path -LiteralPath (Join-Path $clone '.git\aiskills-cache-owner') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $clone 'ai-skills\deep-research\SKILL.md') | Should -BeTrue
        @(Get-ChildItem -LiteralPath $cacheRoot | Where-Object { $_.Name -like 'thejjw.*' }).Count | Should -Be 0
    }

    It 'resolves a relative -CacheDir against the current location' {
        $repo = New-FixtureCopy
        $base = Join-Path $TestDrive ('rel-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $base -Force
        Push-Location -LiteralPath $base
        try {
            $env:CODEX_HOME = 'relative-codex'
            Install-AiSkills -RepoUrl $repo -Branch main -CacheDir 'rel[1]'
            Install-AiSkills -RepoUrl $repo -Branch main -CacheDir 'rel[1]'
        }
        finally {
            Pop-Location
        }

        Test-Path -LiteralPath (Join-Path $base 'rel[1]\thejjw\.git\aiskills-cache-owner') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $base 'relative-codex\skills\polish-document\.aiskills-receipt.json') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -BeTrue
    }

    It 'cleans staging if the old cache cannot be moved aside' {
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        $root = Get-TestCacheRoot
        $file = Join-Path $root 'thejjw\ai-skills\deep-research\SKILL.md'
        $lock = [IO.File]::OpenRead($file)
        try {
            { Install-AiSkills -RepoUrl (New-FixtureCopy) -Branch main } | Should -Throw
        }
        finally {
            $lock.Dispose()
        }
        Get-Content -LiteralPath $file | Should -Be '# deep-research'
        @(Get-ChildItem -LiteralPath $root -Force).Name | Should -Be 'thejjw'
    }

    It 'retries a locked rollback after exhausting cache promotion retries' {
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        $script:swapRoot = Get-TestCacheRoot
        $marker = Join-Path $script:swapRoot 'thejjw\.git\aiskills-cache-owner'
        $original = [IO.File]::ReadAllText($marker)
        $script:swapLocks = @([IO.File]::OpenRead($marker))
        $script:swapSleeps = 0
        Mock Start-Sleep {
            $script:swapSleeps++
            # Release the old cache so it can retire, but block promotion.
            if ($script:swapSleeps -eq 1) {
                $script:swapLocks[0].Dispose()
                $stage = Get-ChildItem -LiteralPath $script:swapRoot -Directory -Filter 'thejjw.staging-*'
                $script:swapLocks += [IO.File]::OpenRead((Join-Path $stage.FullName '.git\aiskills-cache-owner'))
            }
            # Keep the retired cache locked until the first rollback retry.
            if ($script:swapSleeps -eq 2) {
                $old = Get-ChildItem -LiteralPath $script:swapRoot -Directory -Filter 'thejjw.old-*'
                $script:swapLocks += [IO.File]::OpenRead((Join-Path $old.FullName '.git\aiskills-cache-owner'))
            }
            if ($script:swapSleeps -eq 5) {
                foreach ($lock in $script:swapLocks) { $lock.Dispose() }
            }
        }
        try {
            { Install-AiSkills -RepoUrl (New-FixtureCopy) -Branch main } | Should -Throw
        }
        finally {
            foreach ($lock in $script:swapLocks) { $lock.Dispose() }
        }

        $script:swapSleeps | Should -Be 5
        [IO.File]::ReadAllText($marker) | Should -BeExactly $original
        @(Get-ChildItem -LiteralPath $script:swapRoot -Force).Name | Should -Be 'thejjw'
    }

    It 'refuses a damaged cache when Git discovers the parent checkout' {
        $root = New-FixtureCopy
        $gitDir = Join-Path $root 'thejjw\.git'
        $null = New-Item -ItemType Directory -Path $gitDir -Force
        Set-Content -LiteralPath (Join-Path $gitDir 'aiskills-cache-owner') -Value @(
            'Install-AiSkills cache clone'
            "repoUrl=$script:fixtureRepo"
            'branch=main'
        )

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -CacheDir $root } | Should -Throw '*unexpected Git work tree*'
    }

    It 'installs only external skills when all internal selections are empty' {
        $_AiSkillsInternal = $_AiSkillsInternal.Clone()
        $_AiSkillsInternal.SharedAndClaudeSkills = @()
        $_AiSkillsInternal.AntigravitySharedSkills = @()
        $_AiSkillsInternal.AntigravityCliOnlySkills = @()
        $_AiSkillsInternal.CodexSkills = @()
        $_AiSkillsInternal.ExternalSources = @(
            @{ Name = 'empty'; RepoUrl = $script:rootRepo; Branch = 'main'; Skills = @() }
            @{ Name = 'external'; RepoUrl = $script:rootRepo; Branch = 'main'; Skills = @('root-skill') }
        )
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        Test-Path -LiteralPath (Join-Path (Get-TestCacheRoot) 'thejjw') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path (Get-TestCacheRoot) 'empty') | Should -BeFalse
        Get-Content -LiteralPath (Join-Path $env:CODEX_HOME 'skills\root-skill\SKILL.md') | Should -Be '# root-skill'
    }

    It 'warns but does not fail when an external source is unreachable' {
        $_AiSkillsInternal.ExternalSources = @(
            @{
                Name    = 'missing-remote'
                RepoUrl = (Join-Path $TestDrive 'no-such-repo')
                Branch  = 'main'
                Skills  = @('anything')
            }
        )

        $warnings = @()
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -WarningVariable warnings

        ($warnings -join "`n") | Should -Match "missing-remote' unavailable"
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -BeTrue
    }

    It 'skips an external source when path resolution itself throws' {
        # An absent drive resolves lexically. An embedded NUL fails in GetFullPath.
        $invalidPath = "C:\bad`0path\repo"
        $_AiSkillsInternal.ExternalSources = @(
            @{ Name = 'invalid-path'; RepoUrl = $invalidPath; Branch = 'main'; Skills = @('anything') }
        )

        $warnings = @()
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -WarningVariable warnings

        ($warnings -join "`n") | Should -Match "invalid-path' unavailable: .*GetFullPath"
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -BeTrue
    }

    It 'warns and skips an external source on an absent drive while internal skills install' {
        # Pick a drive letter that is neither mounted nor a PowerShell drive.
        $used = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() }) +
            @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name.ToUpperInvariant() })
        $letter = @('Z', 'Y', 'X', 'W', 'V', 'U', 'T', 'S', 'R', 'Q', 'P', 'O', 'N', 'M', 'L', 'K') |
            Where-Object { $used -notcontains $_ } | Select-Object -First 1
        if (-not $letter) { Set-ItResult -Skipped -Because 'no unused drive letter is available'; return }
        $_AiSkillsInternal.ExternalSources = @(
            @{ Name = 'absent-drive'; RepoUrl = "${letter}:\missing\repo"; Branch = 'main'; Skills = @('anything') }
        )

        $warnings = @()
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -WarningVariable warnings

        ($warnings -join "`n") | Should -Match "absent-drive' unavailable"
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -BeTrue
    }

    It 'reuses a valid cache offline for an internal -RepoUrl on an absent drive' {
        $used = @([IO.DriveInfo]::GetDrives() | ForEach-Object { $_.Name.Substring(0, 1).ToUpperInvariant() }) +
            @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Name.ToUpperInvariant() })
        $letter = @('Z', 'Y', 'X', 'W', 'V', 'U', 'T', 'S', 'R', 'Q', 'P', 'O', 'N', 'M', 'L', 'K') |
            Where-Object { $used -notcontains $_ } | Select-Object -First 1
        if (-not $letter) { Set-ItResult -Skipped -Because 'no unused drive letter is available'; return }
        $absent = "${letter}:\missing\repo"

        # Seed an owned cache from a real clone, then point it at the absent path.
        $repo = New-FixtureCopy
        Install-AiSkills -RepoUrl $repo -Branch main
        $clone = Join-Path (Get-TestCacheRoot) 'thejjw'
        $markerPath = Join-Path $clone '.git\aiskills-cache-owner'
        $text = [IO.File]::ReadAllText($markerPath)
        $text | Should -Match ([regex]::Escape("repoUrl=$repo`n"))
        [IO.File]::WriteAllText($markerPath, $text.Replace("repoUrl=$repo`n", "repoUrl=$absent`n"), [Text.UTF8Encoding]::new($false))
        & git -C $clone config remote.origin.url $absent
        if ($LASTEXITCODE -ne 0) { throw 'Could not repoint the seeded cache origin.' }
        Remove-Item -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research') -Recurse -Force

        # A lower-case, forward-slash, trailing-separator spelling of the same path.
        $warnings = @()
        Install-AiSkills -RepoUrl "$($letter.ToLowerInvariant()):/missing/repo/" -Branch main -Force -WarningVariable warnings

        ($warnings -join "`n") | Should -Match 'existing cached clone'
        [IO.File]::ReadAllLines($markerPath)[1] | Should -BeExactly "repoUrl=$absent"
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -BeTrue
        @(Get-ChildItem -LiteralPath (Get-TestCacheRoot) | Where-Object { $_.Name -like 'thejjw.*' }).Count | Should -Be 0
    }

    It 'rejects a credential-bearing <Label> RepoUrl before cloning and never leaks it' -TestCases @(
        @{ Label = 'internal user:pass'; External = $false; Url = 'https://user:dummysecret@example.invalid/repo.git'; Secret = 'dummysecret' }
        @{ Label = 'internal token'; External = $false; Url = 'https://dummytoken@example.invalid/repo.git'; Secret = 'dummytoken' }
        @{ Label = 'external user:pass'; External = $true; Url = 'https://user:dummysecret@example.invalid/repo.git'; Secret = 'dummysecret' }
        @{ Label = 'external token'; External = $true; Url = 'https://dummytoken@example.invalid/repo.git'; Secret = 'dummytoken' }
        @{ Label = 'external ssh password'; External = $true; Url = 'ssh://git:dummysecret@example.invalid/repo.git'; Secret = 'dummysecret' }
        @{ Label = 'external SCP-style password'; External = $true; Url = 'git:dummysecret@example.invalid:org/repo.git'; Secret = 'dummysecret' }
        @{ Label = 'external SCP path containing ://'; External = $true; Url = 'git:dummysecret@example.invalid:org/repo://test'; Secret = 'dummysecret' }
        @{ Label = 'internal explicit remote helper'; External = $false; Url = 'https::https://user:dummysecret@example.invalid/repo.git'; Secret = 'dummysecret' }
        @{ Label = 'internal encoded ssh separator'; External = $false; Url = 'ssh://git%3Adummysecret@example.invalid/repo.git'; Secret = 'dummysecret' }
        @{ Label = 'external git password'; External = $true; Url = 'git://git:dummysecret@example.invalid/repo.git'; Secret = 'dummysecret' }
        @{ Label = 'internal HTTP token'; External = $false; Url = 'http://dummytoken@example.invalid/repo.git'; Secret = 'dummytoken' }
        @{ Label = 'external FTP token'; External = $true; Url = 'ftp://dummytoken@example.invalid/repo.git'; Secret = 'dummytoken' }
        @{ Label = 'external FTPS token'; External = $true; Url = 'ftps://dummytoken@example.invalid/repo.git'; Secret = 'dummytoken' }
        @{ Label = 'internal query access_token'; External = $false; Url = 'https://example.invalid/org/repo.git?access_token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'external query access_token'; External = $true; Url = 'https://example.invalid/org/repo.git?access_token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'external query private_token'; External = $true; Url = 'https://example.invalid/org/repo.git?private_token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'internal helper without inner scheme'; External = $false; Url = 'https::dummytoken@example.invalid/org/repo.git'; Secret = 'dummytoken' }
        @{ Label = 'internal helper backslash in password'; External = $false; Url = 'https::u:dummysecret\secret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'external helper backslash in password'; External = $true; Url = 'https::u:dummysecret\secret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal helper domain token'; External = $false; Url = 'https::DOMAIN\dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'external helper domain token'; External = $true; Url = 'https::DOMAIN\dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal helper tab before URL'; External = $false; Url = 'https::' + [char]0x09 + 'https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal helper CR before URL'; External = $false; Url = 'https::' + [char]0x0D + 'https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal helper LF before URL'; External = $false; Url = 'https::' + [char]0x0A + 'https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'external helper LF before URL'; External = $true; Url = 'https::' + [char]0x0A + 'https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal helper space before URL'; External = $false; Url = 'https::' + [char]0x20 + 'https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal helper LF before bare host'; External = $false; Url = 'https::' + [char]0x0A + 'example.invalid/dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'internal file helper tab before drive'; External = $false; Url = 'file::' + [char]0x09 + 'C:/dummysecret/repo'; Secret = 'dummysecret' }
        @{ Label = 'external unknown scheme token'; External = $true; Url = 'persistent-https://dummytoken@example.invalid/org/repo.git'; Secret = 'dummytoken' }
        @{ Label = 'internal fragment'; External = $false; Url = 'https://example.invalid/repo.git#access_token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'external bare helper query'; External = $true; Url = 'https::host/repo.git?access_token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'internal helper fragment'; External = $false; Url = 'https::https://example.invalid/repo.git#dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'external SSH helper fragment'; External = $true; Url = 'ssh::git@example.invalid:org/repo.git#dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'internal SCP query'; External = $false; Url = 'example.invalid:org/repo.git?token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'external nested helper token'; External = $true; Url = 'https::custom::other://dummysecret@example.invalid/repo.git'; Secret = 'dummysecret' }
        @{ Label = 'internal file authority password'; External = $false; Url = 'file://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external file authority password'; External = $true; Url = 'file://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal helper-wrapped file password'; External = $false; Url = 'https::file://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external helper-wrapped file password'; External = $true; Url = 'https::file://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal helper scheme-less authority'; External = $false; Url = 'https:://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external helper scheme-less authority'; External = $true; Url = 'https:://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal nested helper scheme-less authority'; External = $false; Url = 'https::https:://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external nested helper scheme-less authority'; External = $true; Url = 'https::https:://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal digit-initial helper'; External = $false; Url = '3git::https://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal digit-initial scheme'; External = $false; Url = '3git://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal digit-initial helper scheme-less authority'; External = $false; Url = '3git:://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external digit-initial helper'; External = $true; Url = '3git::https://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external digit-initial scheme'; External = $true; Url = '3git://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external digit-initial helper scheme-less authority'; External = $true; Url = '3git:://user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal empty authority at end'; External = $false; Url = 'https://'; Secret = 'https://' }
        @{ Label = 'external empty helper authority at end'; External = $true; Url = '3git:://'; Secret = '3git:://' }
        @{ Label = 'internal encoded ssh line break'; External = $false; Url = 'ssh://git%3Adummysecret%0Ahidden%40example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external encoded bare helper'; External = $true; Url = 'https::user%3Adummysecret%40example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal triple-slash https'; External = $false; Url = 'https:///user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal triple-slash digit-initial helper'; External = $false; Url = '3git::https:///user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal percent-encoded ssh authority'; External = $false; Url = 'ssh://git%3Adummysecret%40example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal percent-encoded https authority'; External = $false; Url = 'https://user%3Adummysecret%40example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external triple-slash https'; External = $true; Url = 'https:///user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external triple-slash digit-initial helper'; External = $true; Url = '3git::https:///user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external percent-encoded ssh authority'; External = $true; Url = 'ssh://git%3Adummysecret%40example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external percent-encoded https authority'; External = $true; Url = 'https://user%3Adummysecret%40example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal single-slash https'; External = $false; Url = 'https:/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external single-slash https'; External = $true; Url = 'https:/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal helper single-slash https'; External = $false; Url = 'https::https:/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external helper single-slash https'; External = $true; Url = 'https::https:/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal helper leading-slash payload'; External = $false; Url = 'https::/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external helper leading-slash payload'; External = $true; Url = 'https::/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal helper slash-backslash payload'; External = $false; Url = 'https::/\user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external helper double-backslash payload'; External = $true; Url = 'https::\\user:dummysecret@example.invalid\repo'; Secret = 'dummysecret' }
        @{ Label = 'internal no-slash https'; External = $false; Url = 'https:user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external no-slash http'; External = $true; Url = 'http:user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal tab-slash https'; External = $false; Url = "https:`t/user:dummysecret@example.invalid/repo"; Secret = 'dummysecret' }
        @{ Label = 'external unlisted single-slash scheme'; External = $true; Url = 'httpx:/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal single-slash file'; External = $false; Url = 'file:/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal helper unlisted scheme payload'; External = $false; Url = 'https::foo:/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'external helper file scheme payload'; External = $true; Url = 'https::file:/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal helper one-letter scheme payload'; External = $false; Url = 'https::x:/user:dummysecret@example.invalid/repo'; Secret = 'dummysecret' }
        @{ Label = 'internal extra https prefix'; External = $false; Url = 'https:x:/u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal extra unknown prefix'; External = $false; Url = 'httpx:y:/u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal extra file prefix'; External = $false; Url = 'file:x:/u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal nested helper prefix'; External = $false; Url = 'https::foo:bar:/u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal embedded scheme delimiter'; External = $false; Url = 'https:a://u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal underscore before colon'; External = $false; Url = 'https_:u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal underscore in scheme'; External = $false; Url = 'h_x:/u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal space before colon'; External = $false; Url = 'https :u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal underscore in helper payload'; External = $false; Url = 'https::f_o:/u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal space in helper payload'; External = $false; Url = 'https::f o:/u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal zero-width space'; External = $false; Url = "https:$([char]0x200B)/u:dummysecret@example.invalid/r"; Secret = 'dummysecret' }
        @{ Label = 'internal leading at sign'; External = $false; Url = 'x@https:u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal encoded at sign'; External = $false; Url = 'httpx:/u:dummysecret%40example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal encoded helper at sign'; External = $false; Url = 'https::foo:/u:dummysecret%40example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal bare helper password in path'; External = $false; Url = 'https::h/u:dummysecret@y/r'; Secret = 'dummysecret' }
        @{ Label = 'internal leading zero-width space'; External = $false; Url = ([string][char]0x200B) + 'https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal leading BOM'; External = $false; Url = ([string][char]0xFEFF) + 'https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal leading double quote'; External = $false; Url = ([string][char]0x22) + 'https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal leading angle bracket'; External = $false; Url = '<https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal leading parenthesis'; External = $false; Url = '(https://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal second scheme delimiter in path'; External = $false; Url = 'https://proxy.example/https://u:dummysecret@github.com/o/r'; Secret = 'dummysecret' }
        @{ Label = 'external second scheme delimiter in path'; External = $true; Url = 'https://proxy.example/https://u:dummysecret@github.com/o/r'; Secret = 'dummysecret' }
        @{ Label = 'internal one-letter scheme token'; External = $false; Url = 'C://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'external one-letter scheme token'; External = $true; Url = 'C://dummytoken@example.invalid/r'; Secret = 'dummytoken' }
        @{ Label = 'internal one-letter scheme password'; External = $false; Url = 'C://u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'external one-letter scheme password'; External = $true; Url = 'C://u:dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal drive-like SCP password'; External = $false; Url = 'C:u:dummysecret@example.invalid:r'; Secret = 'dummysecret' }
        @{ Label = 'external drive-like SCP password'; External = $true; Url = 'C:u:dummysecret@example.invalid:r'; Secret = 'dummysecret' }
        @{ Label = 'internal drive-like SCP address'; External = $false; Url = 'C:x@h:r'; Secret = 'C:x@h:r' }
        @{ Label = 'external drive-like SCP address'; External = $true; Url = 'C:x@h:r'; Secret = 'C:x@h:r' }
        @{ Label = 'internal extra drive colon before password'; External = $false; Url = 'C:x:dummysecret@h:r'; Secret = 'dummysecret' }
        @{ Label = 'external extra drive colon before password'; External = $true; Url = 'C:x:dummysecret@h:r'; Secret = 'dummysecret' }
        @{ Label = 'internal drive path with query'; External = $false; Url = 'C:/repo?access_token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'external drive path with query'; External = $true; Url = 'C:/repo?access_token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'internal relative path with colons'; External = $false; Url = './x:u:dummysecret@h'; Secret = 'dummysecret' }
        @{ Label = 'external relative path with colons'; External = $true; Url = './x:u:dummysecret@h'; Secret = 'dummysecret' }
        @{ Label = 'internal backslash relative path with colons'; External = $false; Url = '.\x:u:dummysecret@h:r'; Secret = 'dummysecret' }
        @{ Label = 'external backslash relative path with colons'; External = $true; Url = '.\x:u:dummysecret@h:r'; Secret = 'dummysecret' }
        @{ Label = 'internal forward-slash UNC with colon'; External = $false; Url = '//u:dummysecret@host/r'; Secret = 'dummysecret' }
        @{ Label = 'external forward-slash UNC with colon'; External = $true; Url = '//u:dummysecret@host/r'; Secret = 'dummysecret' }
        @{ Label = 'internal provider-qualified query'; External = $false; Url = 'Microsoft.PowerShell.Core\FileSystem::C:\r?access_token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'external provider-qualified query'; External = $true; Url = 'Microsoft.PowerShell.Core\FileSystem::C:\r?access_token=dummysecret'; Secret = 'dummysecret' }
        @{ Label = 'internal nested SSH helper token'; External = $false; Url = 'https::ssh:://dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'external nested SSH helper token'; External = $true; Url = 'https::ssh:://dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal nested git helper token'; External = $false; Url = 'https::git::dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'external nested git helper token'; External = $true; Url = 'https::git::dummysecret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal nested file helper password'; External = $false; Url = 'https::file::user:dummysecret\secret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'external nested file helper password'; External = $true; Url = 'https::file::user:dummysecret\secret@example.invalid/r'; Secret = 'dummysecret' }
        @{ Label = 'internal HTTPS helper SCP-like token'; External = $false; Url = 'https::dummysecret@h:o/r'; Secret = 'dummysecret' }
        @{ Label = 'external HTTPS helper SCP-like token'; External = $true; Url = 'https::dummysecret@h:o/r'; Secret = 'dummysecret' }
        @{ Label = 'internal HTTPS helper with SCP git user'; External = $false; Url = 'https::git@h:o/r'; Secret = 'git@h:o/r' }
        @{ Label = 'external HTTPS helper with SCP git user'; External = $true; Url = 'https::git@h:o/r'; Secret = 'git@h:o/r' }
        @{ Label = 'internal SSH password with slash before IPv6 host'; External = $false; Url = 'ssh://u:dummysecret/part@[2001:db8::1]/r'; Secret = 'dummysecret' }
        @{ Label = 'external SSH password with slash before IPv6 host'; External = $true; Url = 'ssh://u:dummysecret/part@[2001:db8::1]/r'; Secret = 'dummysecret' }
        @{ Label = 'internal encoded bracketed SSH host'; External = $false; Url = 'ssh://u:dummysecret/part%40%5B2001:db8::1%5D/r'; Secret = 'dummysecret' }
        @{ Label = 'external encoded bracketed SSH host'; External = $true; Url = 'ssh://u:dummysecret/part%40%5B2001:db8::1%5D/r'; Secret = 'dummysecret' }
        @{ Label = 'internal SSH host after leading IPv6 literal'; External = $false; Url = 'ssh://[::1]/u:dummysecret@[2001:db8::1]/r'; Secret = 'dummysecret' }
        @{ Label = 'external SSH host after leading IPv6 literal'; External = $true; Url = 'ssh://[::1]/u:dummysecret@[2001:db8::1]/r'; Secret = 'dummysecret' }
        @{ Label = 'internal SCP password across slash'; External = $false; Url = 'user:dummysecret/x@[2001:db8::1]:r'; Secret = 'dummysecret' }
        @{ Label = 'external SCP password across slash'; External = $true; Url = 'user:dummysecret/x@[2001:db8::1]:r'; Secret = 'dummysecret' }
        @{ Label = 'internal SCP path before bracketed host'; External = $false; Url = 'git@h:dir/x@[2001:db8::1]:r'; Secret = 'dummysecret|git@h:dir/x' }
        @{ Label = 'external SCP path before bracketed host'; External = $true; Url = 'git@h:dir/x@[2001:db8::1]:r'; Secret = 'dummysecret|git@h:dir/x' }
        @{ Label = 'internal HTTPS helper with bracketed host'; External = $false; Url = 'https::u:dummysecret/x@[::1]/r'; Secret = 'dummysecret' }
        @{ Label = 'external HTTPS helper with bracketed host'; External = $true; Url = 'https::u:dummysecret/x@[::1]/r'; Secret = 'dummysecret' }
        @{ Label = 'internal SSH helper with bracketed host'; External = $false; Url = 'ssh:://u:dummysecret/x@[::1]/r'; Secret = 'dummysecret' }
        @{ Label = 'external SSH helper with bracketed host'; External = $true; Url = 'ssh:://u:dummysecret/x@[::1]/r'; Secret = 'dummysecret' }
        @{ Label = 'internal encoded bracketed SCP host'; External = $false; Url = 'user:dummysecret/x%40%5B2001:db8::1%5D:r'; Secret = 'dummysecret' }
        @{ Label = 'external encoded bracketed SCP host'; External = $true; Url = 'user:dummysecret/x%40%5B2001:db8::1%5D:r'; Secret = 'dummysecret' }
        @{ Label = 'internal password inside leading SCP brackets'; External = $false; Url = '[host:dummysecret/part@h]:r'; Secret = 'dummysecret' }
        @{ Label = 'external password inside leading SCP brackets'; External = $true; Url = '[host:dummysecret/part@h]:r'; Secret = 'dummysecret' }
        @{ Label = 'internal password inside SCP brackets with user'; External = $false; Url = 'git@[host:dummysecret/part@h]:r'; Secret = 'dummysecret' }
        @{ Label = 'external password inside SCP brackets with user'; External = $true; Url = 'git@[host:dummysecret/part@h]:r'; Secret = 'dummysecret' }
        @{ Label = 'internal encoded at sign inside SCP brackets'; External = $false; Url = 'git@[host:dummysecret/part%40h]:r'; Secret = 'dummysecret' }
        @{ Label = 'external encoded at sign inside SCP brackets'; External = $true; Url = 'git@[host:dummysecret/part%40h]:r'; Secret = 'dummysecret' }
        @{ Label = 'internal password inside bracketed helper authority'; External = $false; Url = 'https:://[host:dummysecret/part@h]:r'; Secret = 'dummysecret' }
        @{ Label = 'external password inside bracketed helper authority'; External = $true; Url = 'https:://[host:dummysecret/part@h]:r'; Secret = 'dummysecret' }
        @{ Label = 'internal encoded at sign inside bracketed helper authority'; External = $false; Url = 'https:://[host:dummysecret/part%40h]:r'; Secret = 'dummysecret' }
        @{ Label = 'external encoded at sign inside bracketed helper authority'; External = $true; Url = 'https:://[host:dummysecret/part%40h]:r'; Secret = 'dummysecret' }
    ) {
        param($Label, $External, $Url, $Secret)
        $internalUrl = $script:fixtureRepo
        if ($External) {
            $_AiSkillsInternal.ExternalSources = @(
                @{ Name = 'cred-source'; RepoUrl = $Url; Branch = 'main'; Skills = @('external-test-skill') }
            )
        }
        else {
            $internalUrl = $Url
        }

        # Capture every stream, including Write-Host and verbose logging.
        $state = @{ Error = $null }
        $output = & {
            try { Install-AiSkills -RepoUrl $internalUrl -Branch main -Verbose }
            catch { $state.Error = $_ }
        } *>&1

        $state.Error | Should -Not -BeNullOrEmpty
        $state.Error.Exception.Message | Should -Match 'credential helper'
        $text = (@($output | ForEach-Object { "$_" }) + @("$($state.Error)", $state.Error.Exception.Message)) -join "`n"
        $text | Should -Not -Match $Secret
        $text | Should -Not -Match 'example\.invalid'
        # Validation runs before any clone: no cache and no installed skills.
        Test-Path -LiteralPath (Get-TestCacheRoot) | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills') | Should -BeFalse
        foreach ($file in @(Get-ChildItem -LiteralPath $env:USERPROFILE -Recurse -File -Force -ErrorAction SilentlyContinue)) {
            $content = [IO.File]::ReadAllText($file.FullName)
            $content | Should -Not -Match $Secret
            $content | Should -Not -Match 'example\.invalid'
        }
    }

    It 'still accepts <Label> RepoUrl user names without a password' -TestCases @(
        @{ Label = 'ssh'; Url = 'ssh://git@example.invalid/org/repo.git' }
        @{ Label = 'SCP-style'; Url = 'git@example.invalid:org/repo.git' }
        @{ Label = 'ssh helper'; Url = 'ssh::git@example.invalid:org/repo.git' }
        @{ Label = 'file'; Url = 'file:///C:/repos/repo.git?x=1' }
        @{ Label = 'drive path'; Url = 'C:\repos\repo.git' }
        @{ Label = 'local hash'; Url = 'C:\repos\repo#1.git' }
        @{ Label = 'bare helper'; Url = 'https::host/repo.git' }
        @{ Label = 'HTTPS path with double colon'; Url = 'https://host/a::b' }
        @{ Label = 'HTTPS helper with URL'; Url = 'https::https://host/repo.git' }
        @{ Label = 'SCP with IPv6 host'; Url = 'git@[2001:db8::1]:org/repo' }
        @{ Label = 'SCP user with double colon in path'; Url = 'git@host:org/a::b' }
        @{ Label = 'SCP path with brackets between colons'; Url = 'git@host:[x]:r' }
        @{ Label = 'SCP host with double colon in path'; Url = 'host:org/a::b' }
        @{ Label = 'HTTPS path with bracketed text'; Url = 'https://host/dir@[x]/r' }
        @{ Label = 'SSH helper with IPv6 SCP host'; Url = 'ssh::git@[2001:db8::1]:org/repo' }
        @{ Label = 'HTTPS helper with IPv6 host'; Url = 'https::[::1]/r' }
        @{ Label = 'SSH with IPv6 host'; Url = 'ssh://[2001:db8::1]/r' }
        @{ Label = 'SSH with IPv6 host and port'; Url = 'ssh://[2001:db8::1]:22/r' }
        @{ Label = 'SSH with user and IPv6 host'; Url = 'ssh://git@[2001:db8::1]/r' }
        @{ Label = 'file with @ in a path segment'; Url = 'file:///C:/dir@home/repo' }
        @{ Label = 'file with encoded @ in a path segment'; Url = 'file:///C:/dir%40home/repo' }
        @{ Label = 'file localhost'; Url = 'file://localhost/C:/repos/repo.git' }
        @{ Label = 'UNC path'; Url = '\\server\share\repo.git' }
        @{ Label = 'forward-slash UNC path'; Url = '//server/share/repo.git' }
        @{ Label = 'forward-slash drive path with @'; Url = 'C:/dir@home/repo' }
        @{ Label = 'SCP path with @ after a slash'; Url = 'example.invalid:org/repo@v1' }
        @{ Label = 'SCP home path with @ after a slash'; Url = 'user@host:~/r@x' }
        @{ Label = 'git helper with SCP user'; Url = 'git::git@h:o/r' }
        @{ Label = 'backslash drive path with @'; Url = 'D:\a@b' }
        @{ Label = 'SCP without a user'; Url = 'github.com:org/repo' }
        @{ Label = 'file helper drive path'; Url = 'file::C:/repos/repo.git' }
        @{ Label = 'file helper drive path with space'; Url = 'file::C:/My Repos/repo' }
        @{ Label = 'drive path with space'; Url = 'C:\My Repos\repo' }
        @{ Label = 'UNC share with space'; Url = '\\server\Public Share\r' }
        @{ Label = 'explicit relative path with space'; Url = './my repo' }
        @{ Label = 'relative path with encoded colon before @'; Url = './a%3Ab@c' }
        @{ Label = 'Unicode drive path'; Url = 'C:\caf' + [char]0x00E9 + '\repo' }
        @{ Label = 'local name with space'; Url = 'my repo' }
        @{ Label = 'HTTPS with encoded space'; Url = 'https://host/a%20b' }
        @{ Label = 'drive-relative path with @'; Url = 'C:dir@x' }
        @{ Label = 'drive path with encoded colon before @'; Url = 'C:\repos\a%3Ab@c' }
    ) {
        param($Label, $Url)
        $assertAst = [System.Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'), [ref]$null, [ref]$null
        ).Find({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                    $node.Name -eq 'Assert-SafeRepoUrl'
            }, $true)
        . ([scriptblock]::Create($assertAst.Extent.Text))
        { Assert-SafeRepoUrl -Url $Url -Label 'Test' } | Should -Not -Throw
    }

    It 'keeps a healthy installation when stale backup cleanup fails' {
        $skillPath = Join-Path $env:USERPROFILE '.agents\skills\codebase-docs'
        $backupPath = "$skillPath.backup-install"
        $null = New-Item -ItemType Directory -Path $skillPath, $backupPath -Force
        Set-Content -LiteralPath (Join-Path $skillPath 'old.txt') -Value 'old'
        Set-Content -LiteralPath (Join-Path $backupPath 'a.txt') -Value 'a'
        Set-Content -LiteralPath (Join-Path $backupPath 'b.txt') -Value 'b'
        # Simulate a half-deleted backup: remove one file, then fail.
        # Pester 6 rejects calls no filter matches, so pass the rest through.
        Mock Remove-Item {
            param($LiteralPath, $Recurse, $Force)
            & $script:removeItemCommand -LiteralPath $LiteralPath -Recurse:$Recurse -Force:$Force -Confirm:$false -ErrorAction Stop
        }
        Mock Remove-Item -ParameterFilter { $LiteralPath -like '*codebase-docs.backup-install' } {
            & $script:removeItemCommand -LiteralPath (Join-Path $backupPath 'a.txt') -Force
            throw 'backup cleanup failed'
        }

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*Shared agent skills/codebase-docs*backup cleanup failed*'

        Get-Content -LiteralPath (Join-Path $skillPath 'old.txt') | Should -Be 'old'
        Test-Path -LiteralPath (Join-Path $skillPath 'b.txt') | Should -BeFalse
        Test-Path -LiteralPath "$skillPath.tmp-install" | Should -BeFalse
    }

    It 'keeps the promoted installation when backup removal fails afterwards' {
        $skillPath = Join-Path $env:USERPROFILE '.agents\skills\codebase-docs'
        $null = New-Item -ItemType Directory -Path $skillPath -Force
        Set-Content -LiteralPath (Join-Path $skillPath 'old.txt') -Value 'old'
        # Pester 6 rejects calls no filter matches, so pass the rest through.
        Mock Remove-Item {
            param($LiteralPath, $Recurse, $Force)
            & $script:removeItemCommand -LiteralPath $LiteralPath -Recurse:$Recurse -Force:$Force -Confirm:$false -ErrorAction Stop
        }
        Mock Remove-Item -ParameterFilter { $LiteralPath -like '*codebase-docs.backup-install' } {
            throw 'post cleanup failed'
        }

        $warnings = @()
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -WarningVariable warnings

        Test-Path -LiteralPath (Join-Path $skillPath 'SKILL.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $skillPath 'old.txt') | Should -BeFalse
        ($warnings -join "`n") | Should -Match 'could not remove backup'
        Test-Path -LiteralPath "$skillPath.tmp-install" | Should -BeFalse
    }

    It 'works under Set-StrictMode -Version 2.0 with a source omitting SparsePath' {
        $_AiSkillsInternal.ExternalSources = @(
            @{
                Name    = 'root-layout'
                RepoUrl = $script:rootRepo
                Branch  = 'main'
                Skills  = @('root-skill')
            }
        )

        & {
            Set-StrictMode -Version 2.0
            Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
            Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        }

        Get-Content -LiteralPath (Join-Path $env:CODEX_HOME 'skills\root-skill\SKILL.md') | Should -Be '# root-skill'
    }

    It 'aggregates a missing skill under ErrorActionPreference Stop' {
        $_AiSkillsInternal.ExternalSources = @(
            @{
                Name       = 'fixture-external'
                RepoUrl    = $script:fixtureRepo
                Branch     = 'main'
                SparsePath = 'external-skills'
                Skills     = @('external-test-skill', 'missing-skill')
            }
        )

        $caught = $null
        try {
            & {
                $ErrorActionPreference = 'Stop'
                Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
            }
        }
        catch {
            $caught = $_
        }

        $caught | Should -Not -BeNullOrEmpty
        $caught.FullyQualifiedErrorId | Should -Not -Match 'NativeCommandError'
        $caught.Exception.Message | Should -Match 'failure\(s\)'
        $caught.Exception.Message | Should -Match 'Claude Code/missing-skill'
        Get-Content -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\external-test-skill\payload.txt') | Should -Be 'external-payload'
    }

    It 'rejects external source name <Label>' -TestCases @(
        @{ Label = 'duplicates'; Names = @('dup', 'DUP') }
        @{ Label = 'thejjw'; Names = @('thejjw') }
        @{ Label = 'THEJJW'; Names = @('THEJJW') }
        @{ Label = '..'; Names = @('..') }
        @{ Label = 'a/b'; Names = @('a/b') }
        @{ Label = 'a\b'; Names = @('a\b') }
        @{ Label = 'empty'; Names = @('') }
        @{ Label = 'device'; Names = @('NUL.txt') }
        @{ Label = 'port'; Names = @('com1') }
        @{ Label = 'COM superscript 1'; Names = @("COM$([char]0x00B9)") }
        @{ Label = 'com superscript 2 with extension'; Names = @("com$([char]0x00B2).txt") }
        @{ Label = 'LPT superscript 3 with extension'; Names = @("LPT$([char]0x00B3).tar.gz") }
        @{ Label = 'CONIN$'; Names = @('CONIN$') }
        @{ Label = 'conout$ with extension'; Names = @('conout$.log') }
    ) {
        param($Label, $Names)
        $_AiSkillsInternal.ExternalSources = @(
            foreach ($name in $Names) {
                @{ Name = $name; RepoUrl = $script:fixtureRepo; Branch = 'main'; SparsePath = 'external-skills'; Skills = @('external-test-skill') }
            }
        )

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*source name*'

        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills') | Should -BeFalse
        Test-Path -LiteralPath (Get-TestCacheRoot) | Should -BeFalse
    }

    It 'refuses to modify an unowned checkout under -CacheDir' {
        $repo = New-FixtureCopy
        $cacheDir = Join-Path $TestDrive ('user-' + [guid]::NewGuid().ToString('N'))
        $checkout = Join-Path $cacheDir 'thejjw'
        $null = & git clone --quiet $repo $checkout 2>&1
        $LASTEXITCODE | Should -Be 0
        # Local work that fetch/reset --hard/clean -fdx would destroy.
        Set-Content -LiteralPath (Join-Path $checkout 'local-work.txt') -Value 'committed work'
        & git -C $checkout add local-work.txt
        $null = & git -C $checkout -c user.email=t@example.invalid -c user.name=t -c commit.gpgsign=false commit -m 'local work' 2>&1
        Set-Content -LiteralPath (Join-Path $checkout 'precious.txt') -Value 'untracked work'

        { Install-AiSkills -RepoUrl $repo -Branch main -CacheDir $cacheDir } | Should -Throw '*Refusing to modify*'

        Set-Content -LiteralPath (Join-Path $checkout '.git\aiskills-cache-owner') -Value 'unrelated file'
        { Install-AiSkills -RepoUrl $repo -Branch main -CacheDir $cacheDir } | Should -Throw '*Refusing to modify*'

        Get-Content -LiteralPath (Join-Path $checkout 'local-work.txt') | Should -Be 'committed work'
        Get-Content -LiteralPath (Join-Path $checkout 'precious.txt') | Should -Be 'untracked work'
    }

    It 'leaves an unmarked legacy default cache untouched and unblocking' {
        $repo = New-FixtureCopy
        # Unmarked clone as left in the pre-versioned default cache directory.
        $legacy = Join-Path $env:USERPROFILE 'AppData\Local\Temp\Install-AiSkills\cache\thejjw'
        $null = & git clone --quiet $repo $legacy 2>&1
        $LASTEXITCODE | Should -Be 0
        Set-Content -LiteralPath (Join-Path $legacy 'precious.txt') -Value 'legacy work'
        $legacyHead = @(& git -C $legacy rev-parse HEAD)[0]

        Install-AiSkills -RepoUrl $repo -Branch main

        Test-Path -LiteralPath (Join-Path (Get-TestCacheRoot) 'thejjw\.git\aiskills-cache-owner') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -BeTrue
        Get-Content -LiteralPath (Join-Path $legacy 'precious.txt') | Should -Be 'legacy work'
        Test-Path -LiteralPath (Join-Path $legacy '.git\aiskills-cache-owner') | Should -BeFalse
        @(& git -C $legacy rev-parse HEAD)[0] | Should -Be $legacyHead
    }

    It 'grants OpenCode permissions only to installed and up-to-date skills' {
        $repo = New-FixtureCopy
        Install-AiSkills -RepoUrl $repo -Branch main

        $configPath = Join-Path $env:USERPROFILE '.config\opencode\opencode.jsonc'
        Remove-Item -LiteralPath $configPath -Force
        Set-FixtureFile -Repo $repo -RelativePath 'ai-skills\herdr-orchestrate\SKILL.md' -Value '# herdr-orchestrate v2'
        Remove-Item -LiteralPath (Join-Path $env:USERPROFILE '.agents\skills\codebase-docs') -Recurse -Force
        Mock Copy-Item {
            param($Path, $Destination, $Recurse, $Force)
            if ($Destination -like '*\.agents\skills\codebase-docs.tmp-install') { throw 'OpenCode copy failed' }
            & $script:copyItemCommand -Path $Path -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
        }

        { Install-AiSkills -RepoUrl $repo -Branch main } | Should -Throw '*Shared agent skills/codebase-docs*'

        $config = Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json
        $config.permission.skill.'herdr-orchestrate' | Should -Be 'allow'
        $config.permission.skill.'deep-research' | Should -Be 'allow'
        $config.permission.skill.PSObject.Properties['codebase-docs'] | Should -BeNullOrEmpty
        Get-Content -LiteralPath (Join-Path $env:USERPROFILE '.agents\skills\herdr-orchestrate\SKILL.md') | Should -Be '# herdr-orchestrate v2'
    }

    It 'validates SHA-256 clone, receipt and offline cache IDs' {
        $repo = Join-Path $TestDrive 'sha256-repo'
        $null = & git init --object-format=sha256 --initial-branch=main $repo 2>&1
        $LASTEXITCODE | Should -Be 0
        & git -C $repo config user.email 'tests@example.invalid'
        & git -C $repo config user.name 'Install-AiSkills Tests'
        & $script:copyItemCommand -LiteralPath (Join-Path $script:fixtureRepo 'ai-skills') -Destination $repo -Recurse
        $null = & git -C $repo add --force ai-skills 2>&1
        $null = & git -C $repo -c commit.gpgsign=false commit -m 'SHA-256 fixture' 2>&1
        $LASTEXITCODE | Should -Be 0
        $head = @(& git -C $repo rev-parse HEAD)[0]
        $tree = @(& git -C $repo rev-parse HEAD:ai-skills/deep-research)[0]
        $head.Length | Should -Be 64

        Install-AiSkills -RepoUrl $repo -Branch main
        $marker = Join-Path (Get-TestCacheRoot) 'thejjw\.git\aiskills-cache-owner'
        [IO.File]::ReadAllLines($marker)[3] | Should -BeExactly "commit=$head"
        $receipt = Join-Path $env:USERPROFILE '.claude\skills\deep-research\.aiskills-receipt.json'
        ([IO.File]::ReadAllText($receipt) | ConvertFrom-Json).treeHash | Should -BeExactly $tree

        Install-AiSkills -RepoUrl $repo -Branch main
        Move-Item -LiteralPath $repo -Destination "$repo-offline"
        Install-AiSkills -RepoUrl $repo -Branch main -Force -WarningVariable offlineWarnings
        ($offlineWarnings -join "`n") | Should -Match 'existing cached clone'
    }

    It 'requires online validation before using a legacy marker offline' {
        $repo = New-FixtureCopy
        Install-AiSkills -RepoUrl $repo -Branch main
        $marker = Join-Path (Get-TestCacheRoot) 'thejjw\.git\aiskills-cache-owner'
        $validated = [IO.File]::ReadAllText($marker)
        $legacy = $validated -replace 'commit=[0-9a-f]+\n$', ''
        [IO.File]::WriteAllText($marker, $legacy, [Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $repo -Destination "$repo-offline"

        { Install-AiSkills -RepoUrl $repo -Branch main } | Should -Throw '*git clone failed*'
        [IO.File]::ReadAllText($marker) | Should -BeExactly $legacy
        Move-Item -LiteralPath "$repo-offline" -Destination $repo
        Install-AiSkills -RepoUrl $repo -Branch main
        [IO.File]::ReadAllText($marker) | Should -BeExactly $validated
    }

    It 'fails offline for a different branch and keeps the existing cache' {
        $repo = New-FixtureCopy
        $null = & git -C $repo branch other 2>&1
        Install-AiSkills -RepoUrl $repo -Branch main
        $clone = Join-Path (Get-TestCacheRoot) 'thejjw'
        $markerPath = Join-Path $clone '.git\aiskills-cache-owner'
        $headBefore = @(& git -C $clone rev-parse HEAD)[0]
        $markerBefore = [IO.File]::ReadAllText($markerPath)
        Move-Item -LiteralPath $repo -Destination "$repo-offline"

        { Install-AiSkills -RepoUrl $repo -Branch other } | Should -Throw '*git clone failed*'

        @(& git -C $clone rev-parse HEAD)[0] | Should -Be $headBefore
        [IO.File]::ReadAllText($markerPath) | Should -BeExactly $markerBefore
        $markerBefore | Should -Match "(?m)^branch=main$"
        Test-Path -LiteralPath (Join-Path $clone 'ai-skills\deep-research\SKILL.md') | Should -BeTrue
        @(Get-ChildItem -LiteralPath (Get-TestCacheRoot) | Where-Object { $_.Name -like 'thejjw.*' }).Count | Should -Be 0
    }

    It 'refuses a junction at the cache <Label>' -TestCases @(
        @{ Label = 'repository directory'; LinkRelPath = 'thejjw' }
        @{ Label = '.git directory'; LinkRelPath = 'thejjw\.git' }
    ) {
        param($Label, $LinkRelPath)
        $target = Join-Path $TestDrive ('junction-target-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $target -Force
        Set-Content -LiteralPath (Join-Path $target 'keep.txt') -Value 'keep'
        $cacheDir = Join-Path $TestDrive ('jcache-' + [guid]::NewGuid().ToString('N'))
        $link = Join-Path $cacheDir $LinkRelPath
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $link) -Force
        $null = New-Item -ItemType Junction -Path $link -Target $target
        try {
            { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main -CacheDir $cacheDir } | Should -Throw '*linked cache path*'
        }
        finally {
            # Deletes only the link, never the target's contents.
            [IO.Directory]::Delete($link)
        }

        @(Get-ChildItem -LiteralPath $target -Force).Name | Should -Be 'keep.txt'
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills') | Should -BeFalse
    }

    It 'tolerates real git stderr under ErrorActionPreference Stop' {
        $repo = New-FixtureCopy
        Install-AiSkills -RepoUrl $repo -Branch main
        Move-Item -LiteralPath $repo -Destination "$repo-offline"
        $_AiSkillsInternal.ExternalSources = @(
            @{
                Name    = 'missing-remote'
                RepoUrl = (Join-Path $TestDrive 'no-such-repo')
                Branch  = 'main'
                Skills  = @('anything')
            }
        )

        $script:stopWarnings = @()
        & {
            $ErrorActionPreference = 'Stop'
            Install-AiSkills -RepoUrl $repo -Branch main -Force -WarningVariable w
            $script:stopWarnings = @($w)
        }

        $text = $script:stopWarnings -join "`n"
        $text | Should -Match 'existing cached clone'
        $text | Should -Match "missing-remote' unavailable"
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\SKILL.md') | Should -BeTrue
    }

    It 'retries an IOException wrapped in MethodInvocationException' {
        $retryAst = $runInstallerAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Invoke-FileOpWithRetry'
        }, $true)
        . ([scriptblock]::Create($retryAst.Extent.Text))
        $src = Join-Path $TestDrive ('move-src-' + [guid]::NewGuid().ToString('N'))
        $dst = Join-Path $TestDrive ('move-dst-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $src, $dst -Force
        Set-Content -LiteralPath (Join-Path $src 'moved.txt') -Value 'moved'
        $script:moveBlocker = $dst
        $script:moveAttempts = 0
        # The existing destination fails the first Move; the retry delay clears it.
        Mock Start-Sleep { & $script:removeItemCommand -LiteralPath $script:moveBlocker -Recurse -Force }

        Invoke-FileOpWithRetry -Operation {
            $script:moveAttempts++
            [System.IO.Directory]::Move($src, $dst)
        }

        $script:moveAttempts | Should -Be 2
        Get-Content -LiteralPath (Join-Path $dst 'moved.txt') | Should -Be 'moved'
        Test-Path -LiteralPath $src | Should -BeFalse
    }

    It 'ignores an inherited GIT_DIR and GIT_WORK_TREE' {
        $repo = New-FixtureCopy
        $other = New-FixtureCopy
        $otherHead = @(& git -C $other rev-parse HEAD)[0]
        $otherConfig = [IO.File]::ReadAllText((Join-Path $other '.git\config'))
        $savedDir = $env:GIT_DIR
        $savedTree = $env:GIT_WORK_TREE
        $env:GIT_DIR = Join-Path $other '.git'
        $env:GIT_WORK_TREE = $other
        try {
            Install-AiSkills -RepoUrl $repo -Branch main
            # The fixture helper's own git calls must not see the variables.
            $env:GIT_DIR = $savedDir
            $env:GIT_WORK_TREE = $savedTree
            Set-FixtureFile -Repo $repo -RelativePath 'ai-skills\deep-research\payload.txt' -Value 'second'
            $env:GIT_DIR = Join-Path $other '.git'
            $env:GIT_WORK_TREE = $other
            Install-AiSkills -RepoUrl $repo -Branch main
            $env:GIT_DIR | Should -Be (Join-Path $other '.git')
            $env:GIT_WORK_TREE | Should -Be $other
        }
        finally {
            $env:GIT_DIR = $savedDir
            $env:GIT_WORK_TREE = $savedTree
        }

        @(& git -C $other rev-parse HEAD)[0] | Should -Be $otherHead
        [IO.File]::ReadAllText((Join-Path $other '.git\config')) | Should -BeExactly $otherConfig
        Test-Path -LiteralPath (Join-Path $other '.git\aiskills-cache-owner') | Should -BeFalse
        @(& git -C $other status --porcelain) | Should -BeNullOrEmpty
        Test-Path -LiteralPath (Join-Path (Get-TestCacheRoot) 'thejjw\.git\aiskills-cache-owner') | Should -BeTrue
        Get-Content -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research\payload.txt') | Should -Be 'second'
    }

    It 'refuses a junction above an otherwise ordinary skill directory' {
        $script:skillsParent = Join-Path (Get-TestCacheRoot) 'thejjw\ai-skills'
        $script:realSkills = Join-Path $env:USERPROFILE 'relocated-skills'
        Mock Write-Host { }
        Mock Write-Host -ParameterFilter { "$Object" -like "*Installing skill 'deep-research' to Shared agent skills*" } {
            [IO.Directory]::Move($script:skillsParent, $script:realSkills)
            $null = New-Item -ItemType Junction -Path $script:skillsParent -Target $script:realSkills
        }
        try {
            { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } |
                Should -Throw '*Shared agent skills/deep-research: Refusing to copy linked skill path*ai-skills*'
        }
        finally {
            if ([IO.Directory]::Exists($script:realSkills) -and [IO.Directory]::Exists($script:skillsParent)) {
                [IO.Directory]::Delete($script:skillsParent)
            }
        }
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.agents\skills\deep-research') | Should -BeFalse
    }

    It 'refuses a junction inside a skill source before copying it' {
        $outside = Join-Path $TestDrive ('outside-' + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $outside -Force
        Set-Content -LiteralPath (Join-Path $outside 'secret.txt') -Value 'secret'
        $script:junctionTarget = $outside
        $script:plantedLink = Join-Path (Get-TestCacheRoot) 'thejjw\ai-skills\deep-research\linked'
        $script:deepResearchCopies = 0
        # Plant the link after the cache is validated, right before the copy.
        Mock Write-Host { }
        Mock Write-Host -ParameterFilter { "$Object" -like "*Installing skill 'deep-research' to Shared agent skills*" } {
            if (-not (Test-Path -LiteralPath $script:plantedLink)) {
                $null = New-Item -ItemType Junction -Path $script:plantedLink -Target $script:junctionTarget
            }
        }
        Mock Copy-Item {
            param($Path, $Destination, $Recurse, $Force)
            if ($Destination -like '*deep-research.tmp-install') { $script:deepResearchCopies++ }
            & $script:copyItemCommand -Path $Path -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
        }

        try {
            { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*Shared agent skills/deep-research: Refusing to copy linked skill path*'
        }
        finally {
            if (Test-Path -LiteralPath $script:plantedLink) { [IO.Directory]::Delete($script:plantedLink) }
        }

        $script:deepResearchCopies | Should -Be 0
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.agents\skills\deep-research') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.agents\skills\deep-research.tmp-install') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.agents\skills\herdr-orchestrate\SKILL.md') | Should -BeTrue
        Get-Content -LiteralPath (Join-Path $outside 'secret.txt') | Should -Be 'secret'
    }

    It 'checks out committed symlinks as plain files' {
        $repo = New-FixtureCopy
        $blob = @('../../outside-secret' | & git -C $repo hash-object -w --stdin)[0]
        & git -C $repo update-index --add --cacheinfo "120000,$blob,ai-skills/deep-research/link"
        $null = & git -C $repo -c commit.gpgsign=false commit -m 'add symlink' 2>&1
        $LASTEXITCODE | Should -Be 0

        Install-AiSkills -RepoUrl $repo -Branch main

        $installed = Join-Path $env:USERPROFILE '.claude\skills\deep-research\link'
        Test-Path -LiteralPath $installed -PathType Leaf | Should -BeTrue
        ([IO.File]::GetAttributes($installed) -band [IO.FileAttributes]::ReparsePoint) | Should -Be 0
        # PowerShell piping appends a newline to the link target blob.
        [IO.File]::ReadAllText($installed).TrimEnd() | Should -BeExactly '../../outside-secret'
    }

    It 'refuses an offline cache whose HEAD no longer matches its marker' {
        $repo = New-FixtureCopy
        $null = & git -C $repo checkout -q -b feature 2>&1
        Set-FixtureFile -Repo $repo -RelativePath 'ai-skills\deep-research\SKILL.md' -Value '# deep-research feature'
        $null = & git -C $repo checkout -q main 2>&1
        Install-AiSkills -RepoUrl $repo -Branch main
        $clone = Join-Path (Get-TestCacheRoot) 'thejjw'
        (Get-Content -LiteralPath (Join-Path $clone '.git\aiskills-cache-owner')) -join "`n" |
            Should -Match ("(?m)^commit=" + @(& git -C $clone rev-parse HEAD)[0] + '$')

        # Simulate a branch switch interrupted after reset but before the marker write.
        # The local fixture does not advertise filtering. Avoid its stderr
        # warning becoming a terminating error under Windows PowerShell Stop.
        $null = & git -C $clone fetch -q --no-filter --depth 1 origin feature 2>&1
        $LASTEXITCODE | Should -Be 0
        $null = & git -C $clone reset -q --hard FETCH_HEAD 2>&1
        Get-Content -LiteralPath (Join-Path $clone 'ai-skills\deep-research\SKILL.md') | Should -Be '# deep-research feature'
        Move-Item -LiteralPath $repo -Destination "$repo-offline"
        Remove-Item -LiteralPath (Join-Path $env:USERPROFILE '.agents\skills\deep-research') -Recurse -Force
        Remove-Item -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research') -Recurse -Force

        $warnings = @()
        $caught = $null
        try { Install-AiSkills -RepoUrl $repo -Branch main -WarningVariable warnings } catch { $caught = $_ }
        $caught | Should -Match 'git clone failed'

        ($warnings -join "`n") | Should -Match 'does not match its validated commit'
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.agents\skills\deep-research') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $env:USERPROFILE '.claude\skills\deep-research') | Should -BeFalse
    }

    It 'leaves OpenCode allows untouched when the last matching wildcard allows' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $skillRules = [ordered]@{}
        foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
            $skillRules[$skill] = 'allow'
            if ($skill -eq 'taste-skill') { $skillRules['design-taste-frontend'] = 'allow' }
        }
        $skillRules['*'] = 'deny'
        $skillRules['?*'] = 'allow'
        $text = [ordered]@{ permission = [ordered]@{ skill = $skillRules } } | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        [IO.File]::ReadAllText($configPath) | Should -BeExactly $text
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'moves an OpenCode allow rule shadowed by a later wildcard to the end' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $skillRules = [ordered]@{}
        foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
            $skillRules[$skill] = 'allow'
            if ($skill -eq 'taste-skill') { $skillRules['design-taste-frontend'] = 'allow' }
        }
        $skillRules['deep-*'] = 'ask'
        $skillRules['*'] = 'deny'
        $skillRules['other-?'] = 'allow'
        $text = [ordered]@{ permission = [ordered]@{ skill = $skillRules } } | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $rules = @((Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).permission.skill.PSObject.Properties)
        $names = @($rules | ForEach-Object { $_.Name })
        $wildcardIndex = [array]::IndexOf($names, '*')
        ($rules | Where-Object { $_.Name -eq '*' }).Value | Should -Be 'deny'
        ($rules | Where-Object { $_.Name -eq 'deep-*' }).Value | Should -Be 'ask'
        foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
            [array]::IndexOf($names, $skill) | Should -BeGreaterThan $wildcardIndex
            ($rules | Where-Object { $_.Name -eq $skill }).Value | Should -Be 'allow'
        }

        # Now properly ordered: a second run must not rewrite the file.
        $bytes = [IO.File]::ReadAllBytes($configPath)
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'treats a later wildcard differing only in case as shadowing' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $skillRules = [ordered]@{}
        foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
            $skillRules[$skill] = 'allow'
            if ($skill -eq 'taste-skill') { $skillRules['design-taste-frontend'] = 'allow' }
        }
        $skillRules['Deep-*'] = 'deny'
        $text = [ordered]@{ permission = [ordered]@{ skill = $skillRules } } | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $rules = @((Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).permission.skill.PSObject.Properties)
        $names = @($rules | ForEach-Object { $_.Name })
        [array]::IndexOf($names, 'deep-research') | Should -BeGreaterThan ([array]::IndexOf($names, 'Deep-*'))
        ($rules | Where-Object { $_.Name -ceq 'deep-research' }).Value | Should -Be 'allow'
        ($rules | Where-Object { $_.Name -ceq 'Deep-*' }).Value | Should -Be 'deny'
    }

    It 'moves permission.skill after a later top-level wildcard that denies it' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $skillRules = [ordered]@{}
        foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
            $skillRules[$skill] = 'allow'
            if ($skill -eq 'taste-skill') { $skillRules['design-taste-frontend'] = 'allow' }
        }
        $text = [ordered]@{ permission = [ordered]@{ skill = $skillRules; bash = 'ask'; '*' = 'deny' } } | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $permission = (Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).permission
        @($permission.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('bash', '*', 'skill')
        $permission.'*' | Should -Be 'deny'
        foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
            $permission.skill.$skill | Should -Be 'allow'
        }
        # The replayed '*' deny still governs every unrelated skill.
        Get-EffectiveSkillAction -Permission $permission -Name 'unrelated-skill' | Should -Be 'deny'

        # Now properly ordered: a second run must not rewrite the file.
        $bytes = [IO.File]::ReadAllBytes($configPath)
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
    }

    It 'expands a scalar skill allow and replays later object rules so unrelated restrictions survive' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $text = [ordered]@{ permission = [ordered]@{
                skill = 'allow'
                'S*'  = [ordered]@{ 'Deep-*' = 'ask'; 'other' = 'allow'; 'private-*' = 'deny' }
            } } | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))
        $probes = @('deep-other', 'private-x', 'other', 'zzz')
        $before = (ConvertFrom-Json $text).permission
        $expected = @{}
        foreach ($probe in $probes) { $expected[$probe] = Get-EffectiveSkillAction -Permission $before -Name $probe }

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $permission = (Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).permission
        @($permission.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('S*', 'skill')
        @($permission.skill.PSObject.Properties)[0].Name | Should -Be '*'
        $permission.skill.'*' | Should -Be 'allow'
        foreach ($probe in $probes) {
            Get-EffectiveSkillAction -Permission $permission -Name $probe | Should -Be $expected[$probe]
        }
        $expected['private-x'] | Should -Be 'deny'
        $expected['deep-other'] | Should -Be 'ask'
        foreach ($name in Get-OpenCodeCandidateNames) {
            Get-EffectiveSkillAction -Permission $permission -Name $name | Should -Be 'allow'
        }

        $bytes = [IO.File]::ReadAllBytes($configPath)
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
    }

    It 'replays later object rules over a wildcard skill allow without lifting private denies' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $text = [ordered]@{ permission = [ordered]@{
                skill = [ordered]@{ 'PRIVATE-*' = 'allow'; '*' = 'allow' }
                'S*'  = [ordered]@{ 'deep-*' = 'ask'; 'private-*' = 'deny' }
                bash  = 'ask'
            } } | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))
        $probes = @('deep-other', 'private-x', 'PRIVATE-y', 'zzz')
        $before = (ConvertFrom-Json $text).permission
        $expected = @{}
        foreach ($probe in $probes) { $expected[$probe] = Get-EffectiveSkillAction -Permission $before -Name $probe }

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $permission = (Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).permission
        @($permission.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('S*', 'bash', 'skill')
        $permission.bash | Should -Be 'ask'
        # The later pattern must replace its mixed-case predecessor after '*'.
        @($permission.skill.PSObject.Properties | Where-Object { $_.Name -ieq 'private-*' }).Count | Should -Be 1
        foreach ($probe in $probes) {
            Get-EffectiveSkillAction -Permission $permission -Name $probe | Should -Be $expected[$probe]
        }
        $expected['private-x'] | Should -Be 'deny'
        $expected['PRIVATE-y'] | Should -Be 'deny'
        foreach ($name in Get-OpenCodeCandidateNames) {
            Get-EffectiveSkillAction -Permission $permission -Name $name | Should -Be 'allow'
        }

        $bytes = [IO.File]::ReadAllBytes($configPath)
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'keeps a later top-level deny for unrelated and failed skills when moving a scalar skill allow' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $text = [ordered]@{ permission = [ordered]@{ skill = 'allow'; '*' = 'deny' } } | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))
        # Only the OpenCode deep-research copy fails; other calls (including
        # the -LiteralPath config backup) reach the real cmdlet.
        Mock Copy-Item {
            param($Path, $LiteralPath, $Destination, $Recurse, $Force)
            if ("$Destination" -like '*\.agents\skills\*' -and "$Path" -like '*deep-research*') { throw 'OpenCode deep-research copy failed' }
            if ($LiteralPath) {
                & $script:copyItemCommand -LiteralPath $LiteralPath -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
            }
            else {
                & $script:copyItemCommand -Path $Path -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
            }
        }

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*deep-research copy failed*'

        $permission = (Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).permission
        @($permission.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('*', 'skill')
        Get-EffectiveSkillAction -Permission $permission -Name 'unrelated-skill' | Should -Be 'deny'
        Get-EffectiveSkillAction -Permission $permission -Name 'deep-research' | Should -Be 'deny'
        foreach ($name in Get-OpenCodeCandidateNames) {
            if ($name -eq 'deep-research') { continue }
            Get-EffectiveSkillAction -Permission $permission -Name $name | Should -Be 'allow'
        }
    }

    It 'preserves mixed-case exact allows when the last matching top-level rule overrides a denial' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $skillRules = [ordered]@{}
        foreach ($skill in $_AiSkillsInternal.SharedAndClaudeSkills) {
            $skillRules[$skill.ToUpperInvariant()] = 'allow'
            if ($skill -eq 'taste-skill') { $skillRules['design-taste-frontend'] = 'allow' }
        }
        $permission = [ordered]@{
            skill = $skillRules
            '*' = 'deny'
            'S?ill' = [ordered]@{ '*' = 'allow'; 'unrelated-*' = 'ask' }
            bash = 'deny'
        }
        $text = [ordered]@{ permission = $permission } | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        [IO.File]::ReadAllText($configPath) | Should -BeExactly $text
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'replays a later top-level "skill *" rule whose trailing space-asterisk is optional (<Label>)' -TestCases @(
        @{ Label = 'skill object'; Skill = '{ "*": "allow" }' }
        @{ Label = 'scalar skill'; Skill = '"allow"' }
    ) {
        param($Label, $Skill)
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $text = '{ "permission": { "skill": ' + $Skill + ', "skill *": { "deep-*": "ask", "private-*": "deny" } } }'
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))
        $before = (ConvertFrom-Json $text).permission
        Get-EffectiveSkillAction -Permission $before -Name 'deep-research' | Should -Be 'ask'

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $permission = (Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).permission
        @($permission.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('skill *', 'skill')
        Get-EffectiveSkillAction -Permission $permission -Name 'private-secret' | Should -Be 'deny'
        Get-EffectiveSkillAction -Permission $permission -Name 'deep-other' | Should -Be 'ask'
        Get-EffectiveSkillAction -Permission $permission -Name 'deep-research' | Should -Be 'allow'
        foreach ($name in Get-OpenCodeCandidateNames) {
            Get-EffectiveSkillAction -Permission $permission -Name $name | Should -Be 'allow'
        }

        $bytes = [IO.File]::ReadAllBytes($configPath)
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'refuses to replay a numeric rule that JavaScript key order would move before an allow wildcard (<Label>)' -TestCases @(
        @{ Label = 'scalar skill allow'; Text = '{"permission":{"skill":"allow","s*":{"deep-*":"ask","123":"deny"}}}' }
        @{ Label = 'wildcard skill allow'; Text = '{"permission":{"skill":{"*":"allow"},"s*":{"deep-*":"ask","123":"deny"}}}' }
    ) {
        param($Label, $Text)
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        [IO.File]::WriteAllText($configPath, $Text, [Text.UTF8Encoding]::new($false))
        $bytes = [IO.File]::ReadAllBytes($configPath)
        # OpenCode evaluates '123' before 'deep-*', so 123 is denied today.
        Get-EffectiveSkillAction -Permission (ConvertFrom-Json $Text).permission -Name '123' | Should -Be 'deny'

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw "*effective action for rule '123'*"

        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'preserves array-index boundaries when an optional inner wildcard forces replay' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        # Only the two canonical indices run before '*', despite file order.
        $text = '{"permission":{"skill":{"*":"allow","0":"deny","4294967294":"deny","01":"deny","4294967295":"deny"},"s*":{"deep-research *":"ask"}}}'
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))
        $before = (ConvertFrom-Json $text).permission
        Get-EffectiveSkillAction -Permission $before -Name 'deep-research' | Should -Be 'ask'
        $expected = @{ '0' = 'allow'; '4294967294' = 'allow'; '01' = 'deny'; '4294967295' = 'deny'; 'deep-research extra' = 'ask' }
        foreach ($name in $expected.Keys) {
            Get-EffectiveSkillAction -Permission $before -Name $name | Should -Be $expected[$name]
        }

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $after = (ConvertFrom-Json ([IO.File]::ReadAllText($configPath))).permission
        foreach ($name in $expected.Keys) {
            Get-EffectiveSkillAction -Permission $after -Name $name | Should -Be $expected[$name]
        }
        Get-EffectiveSkillAction -Permission $after -Name 'deep-research' | Should -Be 'allow'
        $bytes = [IO.File]::ReadAllBytes($configPath)
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'replays a numeric rule that keeps its action under JavaScript key order' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        $text = '{"permission":{"skill":{"*":"deny"},"s*":{"123":"deny","deep-*":"ask"}}}'
        [IO.File]::WriteAllText($configPath, $text, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $permission = (Get-Content -LiteralPath $configPath -Raw | ConvertFrom-Json).permission
        @($permission.PSObject.Properties | ForEach-Object { $_.Name }) | Should -Be @('s*', 'skill')
        Get-EffectiveSkillAction -Permission $permission -Name '123' | Should -Be 'deny'
        Get-EffectiveSkillAction -Permission $permission -Name 'deep-other' | Should -Be 'ask'
        Get-EffectiveSkillAction -Permission $permission -Name 'deep-research' | Should -Be 'allow'
        Get-EffectiveSkillAction -Permission $permission -Name 'unrelated-skill' | Should -Be 'deny'
        foreach ($name in Get-OpenCodeCandidateNames) {
            Get-EffectiveSkillAction -Permission $permission -Name $name | Should -Be 'allow'
        }

        $bytes = [IO.File]::ReadAllBytes($configPath)
        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'appends native allow rules for <Label> and keeps other skills denied' -TestCases @(
        @{
            Label = 'a V2-only skill deny'
            Text  = '{"permissions":[{"action":"skill","resource":"*","effect":"deny"},{"action":"bash","resource":"*","effect":"allow"}]}'
        }
        @{
            # The native array comes first in the file but still runs after
            # the legacy object, whose rules must not be rewritten.
            Label = 'mixed V1 and V2 rules'
            Text  = '{"permissions":[{"action":"s*","resource":"private-*","effect":"deny"}],"permission":{"skill":{"*":"allow","deep-*":"deny"},"*":"deny","bash":"ask"}}'
        }
        @{
            # Legacy exact allows for every skill do not survive a native deny.
            Label = 'a V2 deny over V1 exact allows'
            Text  = '{"permission":{"skill":{__ALLOWS__}},"permissions":[{"action":"skill","resource":"*","effect":"deny"}]}'
        }
    ) {
        param($Label, $Text)
        $allows = @(Get-OpenCodeCandidateNames | ForEach-Object { '"' + $_ + '":"allow"' }) -join ','
        $Text = $Text.Replace('__ALLOWS__', $allows)
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        [IO.File]::WriteAllText($configPath, $Text, [Text.UTF8Encoding]::new($false))
        $before = ConvertFrom-Json $Text
        # Only the OpenCode deep-research copy fails; other calls (including
        # the -LiteralPath config backup) reach the real cmdlet.
        Mock Copy-Item {
            param($Path, $LiteralPath, $Destination, $Recurse, $Force)
            if ("$Destination" -like '*\.agents\skills\*' -and "$Path" -like '*deep-research*') { throw 'OpenCode deep-research copy failed' }
            if ($LiteralPath) {
                & $script:copyItemCommand -LiteralPath $LiteralPath -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
            }
            else {
                & $script:copyItemCommand -Path $Path -Destination $Destination -Recurse:$Recurse -Force:$Force -ErrorAction Stop
            }
        }

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*deep-research copy failed*'

        $raw = [IO.File]::ReadAllText($configPath)
        $raw | Should -Match '"permissions":\s*\['
        $after = ConvertFrom-Json $raw
        # The legacy object is untouched and the original native rules lead.
        ($after.permission | ConvertTo-Json -Depth 10 -Compress) | Should -BeExactly ($before.permission | ConvertTo-Json -Depth 10 -Compress)
        $original = @($before.permissions)
        $rules = @($after.permissions)
        ($rules[0..($original.Count - 1)] | ConvertTo-Json -Depth 10 -Compress) | Should -BeExactly ($original | ConvertTo-Json -Depth 10 -Compress)
        $expected = @(Get-OpenCodeCandidateNames | Where-Object { $_ -ne 'deep-research' })
        $appended = @($rules | Select-Object -Skip $original.Count)
        @($appended | ForEach-Object { $_.resource }) | Should -Be $expected
        foreach ($rule in $appended) {
            $rule.action | Should -BeExactly 'skill'
            $rule.effect | Should -BeExactly 'allow'
        }
        foreach ($name in $expected) {
            Get-EffectiveV2SkillAction -Config $after -Name $name | Should -Be 'allow'
        }
        Get-EffectiveV2SkillAction -Config $after -Name 'deep-research' | Should -Be 'deny'
        Get-EffectiveV2SkillAction -Config $after -Name 'unrelated-skill' | Should -Be (Get-EffectiveV2SkillAction -Config $before -Name 'unrelated-skill')
        Get-EffectiveV2SkillAction -Config $after -Name 'private-skill' | Should -Be 'deny'
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0

        $bytes = [IO.File]::ReadAllBytes($configPath)
        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw '*deep-research copy failed*'
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'leaves a V2 permissions array that already allows skills byte-for-byte untouched (<Label>)' -TestCases @(
        @{ Label = 'V2 only'; Text = "{`n  `"permissions`": [ { `"action`": `"skill`", `"resource`": `"*`", `"effect`": `"allow`" } ]`n}`n" }
        @{ Label = 'over a V1 deny'; Text = "{`n  `"permission`": { `"skill`": `"deny`" },`n  `"permissions`": [ { `"action`": `"skill`", `"resource`": `"*`", `"effect`": `"allow`" } ]`n}`n" }
    ) {
        param($Label, $Text)
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        [IO.File]::WriteAllText($configPath, $Text, [Text.UTF8Encoding]::new($false))
        $bytes = [IO.File]::ReadAllBytes($configPath)

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }

    It 'appends only the last denied skill to mixed V2 JSONC and backs up the comments' {
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.jsonc'
        $jsonc = @'
{
  // Other skills inherit the legacy allow.
  "permission": "allow",
  "permissions": [
    {"action":"skill","resource":"deep-*","effect":"allow"},
    {"action":"s?ill","resource":"deep-research","effect":"deny"}
  ]
}
'@
        [IO.File]::WriteAllText($configPath, $jsonc, [Text.UTF8Encoding]::new($false))

        Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main

        $after = [IO.File]::ReadAllText($configPath) | ConvertFrom-Json
        $after.permission | Should -BeExactly 'allow'
        $after.permissions.Count | Should -Be 3
        $after.permissions[2].resource | Should -BeExactly 'deep-research'
        $after.permissions[2].effect | Should -BeExactly 'allow'
        $backups = @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.jsonc.backup-*')
        $backups.Count | Should -Be 1
        [IO.File]::ReadAllText($backups[0].FullName) | Should -BeExactly $jsonc
    }

    It 'refuses a malformed V2 permissions value (<Label>) and leaves the config untouched' -TestCases @(
        @{ Label = 'null'; Text = '{"permissions":null}' }
        @{ Label = 'wrong array key case'; Text = '{"Permissions":[]}' }
        @{ Label = 'wrong field case'; Text = '{"permissions":[{"Action":"skill","resource":"*","effect":"deny"}]}' }
        @{ Label = 'string'; Text = '{"permissions":"deny"}' }
        @{ Label = 'object'; Text = '{"permissions":{"action":"skill","resource":"*","effect":"deny"}}' }
        @{ Label = 'scalar element'; Text = '{"permissions":["deny"]}' }
        @{ Label = 'missing effect'; Text = '{"permissions":[{"action":"skill","resource":"*"}]}' }
        @{ Label = 'non-string effect'; Text = '{"permissions":[{"action":"skill","resource":"*","effect":0}]}' }
        @{ Label = 'unknown effect'; Text = '{"permissions":[{"action":"skill","resource":"*","effect":"bogus"}]}' }
        @{ Label = 'upper-case effect'; Text = '{"permissions":[{"action":"skill","resource":"*","effect":"ALLOW"}]}' }
        @{ Label = 'ignorable char in effect'; Text = '{"permissions":[{"action":"skill","resource":"*","effect":"al\u00adlow"}]}' }
        @{ Label = 'NUL char in effect'; Text = '{"permissions":[{"action":"skill","resource":"*","effect":"al\u0000low"}]}' }
        @{ Label = 'extra rule property'; Text = '{"permissions":[{"action":"skill","resource":"*","effect":"allow","note":"x"}]}' }
    ) {
        param($Label, $Text)
        $configDir = Join-Path $env:USERPROFILE '.config\opencode'
        $null = New-Item -ItemType Directory -Path $configDir -Force
        $configPath = Join-Path $configDir 'opencode.json'
        [IO.File]::WriteAllText($configPath, $Text, [Text.UTF8Encoding]::new($false))
        $bytes = [IO.File]::ReadAllBytes($configPath)

        { Install-AiSkills -RepoUrl $script:fixtureRepo -Branch main } | Should -Throw "*'permissions' must be an array*"

        [Convert]::ToBase64String([IO.File]::ReadAllBytes($configPath)) | Should -BeExactly ([Convert]::ToBase64String($bytes))
        @(Get-ChildItem -LiteralPath $configDir -Filter 'opencode.json.backup-*').Count | Should -Be 0
    }
}
