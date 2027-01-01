Describe 'Invoke-AiUpgrade managed packages' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            $profilePath,
            [ref]$tokens,
            [ref]$errors
        )
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

        . (& "$PSScriptRoot\Get-TestProfileFunctions.ps1" -Ast $ast -Name @(
            'Test-IsAdministrator', 'Get-GlobalNpmInventory', 'Invoke-WingetPackage',
            'Remove-NpmRetiredPackageDir', 'Enter-DeferredNoteScope', 'Add-DeferredNote',
            'Exit-DeferredNoteScope', 'Invoke-AiUpgrade'
        ))

        $script:cleanup = ${function:Remove-NpmRetiredPackageDir}
        function npm {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$ArgumentList)
        }
        function winget {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$ArgumentList)
        }
        # Rebuilds WinGet PATH entries after upgrades; tests mock it, the stub keeps the registry untouched.
        function Add-WingetPackagePaths { [CmdletBinding(SupportsShouldProcess = $true)] param() }
        # Healthy by default; individual tests mock it to simulate a winget that cannot start.
        function Test-WingetRunnable { param([string]$WingetPath, [int]$TimeoutMs, [scriptblock]$RepairAction) $true }
        function Find-Module { param($Name, $Repository, $ErrorAction) }
        function Update-Module { param($Name, $Scope, [switch]$Force, $ErrorAction) }
        # A stub, so the mock does not depend on which PowerShellGet build the
        # machine happens to have.
        function Install-Module {
            param(
                $Name,
                $MinimumVersion,
                $Repository,
                $Scope,
                [switch]$Force,
                [switch]$SkipPublisherCheck,
                $Confirm,
                $ErrorAction
            )
        }
        $script:testHostTitle = $null
        try {
            $script:testHostTitle = $Host.UI.RawUI.WindowTitle
        } catch {}
    }
    AfterAll {
        if ($script:testHostTitle) {
            try {
                $Host.UI.RawUI.WindowTitle = $script:testHostTitle
            } catch {}
        }
    }


    BeforeEach {
        $script:_AiToolsInternal = @{
            UpgradeCommands        = @()
            WingetPackages         = @('ZhipuAI.ZCode')
            ExtendedWingetPackages = @('Microsoft.VCRedist.2015+.x64')
            SdkWingetPackages      = @()
            DbWingetPackages       = @()
            MoreAiWingetPackages   = @('MiniMax.MiniMaxCode')
            DockerWingetPackage    = 'Docker.DockerDesktop'
            PodmanWingetPackage    = 'RedHat.Podman'
            GitWingetPackage       = 'Git.Git'
            NpmPackages            = @('@earendil-works/pi-coding-agent')
            MoreAiNpmPackages      = @('@qwen-code/qwen-code', '@mimo-ai/cli', '@moonshot-ai/kimi-code')
        }
        $script:npmCalls = @()
        $script:wingetCalls = @()
        $script:wingetOutput = @('No installed package found matching input criteria.')
        $script:wingetExitCode = 0
        $script:startProcessCalls = @()
        $script:upgradeExitCodes = @{}
        $script:inventoryJson = '{"dependencies":{}}'
        $script:outdatedJson = '{}'
        $script:updateExitCode = 0

        Mock Write-Host {}
        Mock Write-Warning {}
        # Only the cleanup tests below supply a disposable root explicitly.
        Mock Remove-NpmRetiredPackageDir {}
        Mock Test-IsAdministrator { return $false }
        Mock Get-Command {
            if ($Name -in @('npm', 'winget')) { return [pscustomobject]@{ Name = $Name } }
            return $null
        }
        Mock winget {
            param($ArgumentList)
            $script:wingetCalls += [pscustomobject]@{ Args = @($ArgumentList) }
            $global:LASTEXITCODE = $script:wingetExitCode
            return $script:wingetOutput
        }
        Mock Start-Process {
            $script:startProcessCalls += [pscustomobject]@{
                FilePath     = $PesterBoundParameters.FilePath
                ArgumentList = @($PesterBoundParameters.ArgumentList)
            }
            $argsList = @($PesterBoundParameters.ArgumentList)
            $idIdx = $argsList.IndexOf('--id')
            $packageId = if ($idIdx -ge 0 -and ($idIdx + 1) -lt $argsList.Count) {
                $argsList[$idIdx + 1]
            } else {
                $argsList[-1]
            }
            $exitCode = if ($script:upgradeExitCodes.ContainsKey($packageId)) {
                $script:upgradeExitCodes[$packageId]
            }
            else {
                0
            }
            return [pscustomobject]@{ ExitCode = $exitCode }
        }
        Mock npm {
            param($ArgumentList)
            $callArgs = @($ArgumentList)
            $script:npmCalls += [pscustomobject]@{ Args = $callArgs }
            if ($callArgs[0] -eq 'ls') {
                $global:LASTEXITCODE = 0
                return $script:inventoryJson
            }
            if ($callArgs[0] -eq 'root') {
                $global:LASTEXITCODE = 0
                return 'C:\npm\node_modules'
            }
            if ($callArgs[0] -eq 'outdated') {
                $global:LASTEXITCODE = if ($script:outdatedJson -eq '{}') { 0 } else { 1 }
                return $script:outdatedJson
            }
            $global:LASTEXITCODE = $script:updateExitCode
        }
    }

    It 'rejects conflicting installer modes before launching Winget' {
        { Invoke-WingetPackage -Action install -PackageId Git.Git -Interactive -Unattended } | Should -Throw '*Cannot combine*'
        $script:startProcessCalls.Count | Should -Be 0
    }

    It 'requests unattended installs without changing scope' {
        $before = $env:__COMPAT_LAYER
        Invoke-WingetPackage -Action install -PackageId Test.Package -Unattended -NoUpgrade | Should -Be 0
        ($script:startProcessCalls[0].ArgumentList -join ' ') | Should -Be 'install --source winget --exact --id Test.Package --no-upgrade --silent --disable-interactivity --accept-package-agreements --accept-source-agreements'
        $env:__COMPAT_LAYER | Should -Be $before
    }

    It 'formats cumulative hours beyond one day' {
        $formatter = $ast.Find({ param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Format-UpgradeElapsed'
        }, $true)
        . ([scriptblock]::Create($formatter.Extent.Text))
        $script:runClock = [pscustomobject]@{ Elapsed = [timespan]::FromSeconds(90061) }
        Format-UpgradeElapsed | Should -Be '25:01:01'
    }

    It 'reports start, stages and completed timing on a normal skip' {
        Invoke-AiUpgrade
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { "$Object" -match '^Invoke-AiUpgrade started at .+\.$' }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { "$Object" -match '^\[.+ \| \+\d{2,}:\d{2}:\d{2}\] npm global packages$' }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { "$Object" -match '^Invoke-AiUpgrade completed at .+; wall time \d{2,}:\d{2}:\d{2}\.$' }
    }

    It 'reports stopped early and propagates terminating errors' {
        Mock Get-GlobalNpmInventory { throw 'timing test failure' }
        { Invoke-AiUpgrade } | Should -Throw '*timing test failure*'
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { "$Object" -match '^Invoke-AiUpgrade stopped early at .+; wall time ' }
    }

    It 'does not report timing for invalid parameters' {
        { Invoke-AiUpgrade -UserScope } | Should -Throw
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { "$Object" -match '^Invoke-AiUpgrade ' }
    }

    It 'reports when no managed npm AI tools are installed' {
        Invoke-AiUpgrade

        @($script:npmCalls | Where-Object { $_.Args[0] -in @('outdated', 'up') }).Count | Should -Be 0
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> npm: no managed npm packages are installed.'
        }
    }

    It 'discovers installed tools from npm inventory without command probes' {
        $script:inventoryJson = '{"dependencies":{"@qwen-code/qwen-code":{"version":"1.0.0"},"@mimo-ai/cli":{"version":"1.0.0"}}}'

        Invoke-AiUpgrade

        $outdatedCall = @($script:npmCalls | Where-Object { $_.Args[0] -eq 'outdated' })[0]
        $outdatedCall.Args | Should -Be @('outdated', '-g', '--json', '@mimo-ai/cli', '@qwen-code/qwen-code')
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> npm: all managed npm packages are already up to date.'
        }
    }

    It 'updates only installed packages reported as outdated' {
        $script:inventoryJson = '{"dependencies":{"@qwen-code/qwen-code":{"version":"1.0.0"},"@mimo-ai/cli":{"version":"1.0.0"}}}'
        $script:outdatedJson = '{"@mimo-ai/cli":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0"}}'

        Invoke-AiUpgrade

        $updateCall = @($script:npmCalls | Where-Object { $_.Args[0] -eq 'up' })[0]
        $updateCall.Args | Should -Be @('up', '-g', '@mimo-ai/cli')
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq 'npm-managed packages updated successfully.'
        }
    }

    It 'prints a skip message when npm is unavailable' {
        Mock Get-Command { return $null }

        Invoke-AiUpgrade

        $script:npmCalls.Count | Should -Be 0
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> npm: skipped (npm is not available).'
        }
    }

    It 'skips safely when the npm inventory cannot be parsed' {
        $script:inventoryJson = 'not-json'

        Invoke-AiUpgrade

        @($script:npmCalls | Where-Object { $_.Args[0] -eq 'up' }).Count | Should -Be 0
        Should -Invoke Write-Warning -ParameterFilter { $Message -like 'Could not parse the global npm inventory*' }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> npm: skipped (global package inventory is unavailable).'
        }
    }

    It 'warns when an npm update fails' {
        $script:inventoryJson = '{"dependencies":{"@qwen-code/qwen-code":{"version":"1.0.0"}}}'
        $script:outdatedJson = '{"@qwen-code/qwen-code":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0"}}'
        $script:updateExitCode = 9

        Invoke-AiUpgrade

        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter {
            $Message -eq 'npm update failed with exit code 9 for: @qwen-code/qwen-code'
        }
    }

    It 'reports managed Winget updates without installing them by default' {
        $script:wingetOutput = @(
            'Name                  Id                    Version Available',
            '-------------------------------------------------------------',
            'ZCode                 ZhipuAI.ZCode          1.0.0   2.0.0',
            'Unrelated application Vendor.Unrelated      3.0.0   4.0.0'
        )

        Invoke-AiUpgrade

        ($script:wingetCalls[0].Args -join ' ') | Should -Be 'list --upgrade-available --source winget --accept-source-agreements --disable-interactivity'
        $script:startProcessCalls.Count | Should -Be 0
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq ">>> winget: report only; run 'aiu -Winget' to install these updates."
        }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '      ZhipuAI.ZCode  1.0.0 -> 2.0.0'
        }
    }

    It 'accepts lowercase -winget and upgrades only reported managed packages' {
        $script:wingetOutput = @(
            'Name         Id                    Version Available Source',
            '-----------------------------------------------------------',
            'ZCode        ZhipuAI.ZCode          1.0.0   2.0.0     winget',
            'MiniMax Code MiniMax.MiniMaxCode    1.1.0   1.2.0     winget',
            'Other        Vendor.Unrelated       3.0.0   4.0.0     winget'
        )

        Invoke-AiUpgrade -winget

        $script:startProcessCalls.Count | Should -Be 2
        ($script:startProcessCalls[0].ArgumentList -join ' ') | Should -Be 'upgrade --source winget --exact --id MiniMax.MiniMaxCode --silent --disable-interactivity --accept-package-agreements --accept-source-agreements'
        ($script:startProcessCalls[1].ArgumentList -join ' ') | Should -Be 'upgrade --source winget --exact --id ZhipuAI.ZCode --silent --disable-interactivity --accept-package-agreements --accept-source-agreements'
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> winget: [1/2] upgrading MiniMax.MiniMaxCode  1.1.0 -> 1.2.0'
        }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> winget: [2/2] upgrading ZhipuAI.ZCode  1.0.0 -> 2.0.0'
        }
    }

    It 'matches regex punctuation in an exact managed Winget package ID' {
        $script:wingetOutput = @(
            'Name                  Id                               Version Available Source',
            '----------------------------------------------------------------------------',
            'Visual C++ Runtime    Microsoft.VCRedist.2015+.x64     14.1    14.2      winget'
        )

        Invoke-AiUpgrade -Winget

        $script:startProcessCalls.Count | Should -Be 1
        ($script:startProcessCalls[0].ArgumentList -join ' ') | Should -Be 'upgrade --source winget --exact --id Microsoft.VCRedist.2015+.x64 --silent --disable-interactivity --accept-package-agreements --accept-source-agreements'
    }

    It 'warns on a Winget query failure and continues to npm' {
        $script:wingetExitCode = 7

        Invoke-AiUpgrade -winget

        $script:startProcessCalls.Count | Should -Be 0
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter {
            $Message -eq 'Could not query managed Winget updates (exit code 7).'
        }
        @($script:npmCalls | Where-Object { $_.Args[0] -eq 'ls' }).Count | Should -Be 1
    }

    It 'skips the Winget stage and continues to npm when winget cannot start' {
        Mock Test-WingetRunnable { $false }

        Invoke-AiUpgrade -winget

        $script:wingetCalls.Count | Should -Be 0
        $script:startProcessCalls.Count | Should -Be 0
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like '*winget: skipped*failed to start*' }
        @($script:npmCalls | Where-Object { $_.Args[0] -eq 'ls' }).Count | Should -Be 1
    }

    It 'warns instead of reporting up to date when the Winget query fails to launch' {
        $global:LASTEXITCODE = 0
        Mock winget { throw 'Access is denied' }

        Invoke-AiUpgrade -winget

        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -like 'Could not start winget*Access is denied*' }
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { $Object -like '*winget: all managed packages*' }
        $script:startProcessCalls.Count | Should -Be 0
        @($script:npmCalls | Where-Object { $_.Args[0] -eq 'ls' }).Count | Should -Be 1
    }

    It 'continues after a managed Winget package upgrade fails' {
        $script:wingetOutput = @(
            'Name         Id                    Version Available Source',
            '-----------------------------------------------------------',
            'ZCode        ZhipuAI.ZCode          1.0.0   2.0.0     winget',
            'MiniMax Code MiniMax.MiniMaxCode    1.1.0   1.2.0     winget'
        )
        $script:upgradeExitCodes['MiniMax.MiniMaxCode'] = 9

        Invoke-AiUpgrade -Winget

        $script:startProcessCalls.Count | Should -Be 2
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter {
            $Message -eq 'Winget update failed for: MiniMax.MiniMaxCode (exit code 9)'
        }
        @($script:npmCalls | Where-Object { $_.Args[0] -eq 'ls' }).Count | Should -Be 1
    }

    It 'rebuilds WinGet PATH entries after upgrading, but not in report-only mode' {
        $script:wingetOutput = @(
            'Name         Id                    Version Available Source',
            '-----------------------------------------------------------',
            'ZCode        ZhipuAI.ZCode          1.0.0   2.0.0     winget'
        )
        Mock Add-WingetPackagePaths {}

        Invoke-AiUpgrade
        Should -Invoke Add-WingetPackagePaths -Times 0 -Exactly

        Invoke-AiUpgrade -Winget
        Should -Invoke Add-WingetPackagePaths -Times 1 -Exactly
    }

    It 'probes on custom binary before invoking CLI upgrade command' {
        $_AiToolsInternal.UpgradeCommands = @(
            @{ Label = 'cursor'; Cmd = 'agent'; Probe = 'cursor-agent'; Args = @('update') }
        )
        $script:agentCalled = $false
        Mock Get-Command {
            if ($Name -in @('npm', 'cursor-agent', 'agent')) { return [pscustomobject]@{ Name = $Name } }
            return $null
        }
        function agent {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$ArgumentList)
            $script:agentCalled = $true
        }

        Invoke-AiUpgrade

        $script:agentCalled | Should -BeTrue
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> cursor: agent update'
        }
    }

    It 'runs grok update from the registered UpgradeCommands entry' {
        # Use the real registry entry so a dropped or renamed grok updater fails here.
        $configAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_AiToolsInternal'
        }, $true)
        $realConfig = & ([scriptblock]::Create($configAst.Extent.Text + '; $_AiToolsInternal'))
        $_AiToolsInternal.UpgradeCommands = @($realConfig.UpgradeCommands | Where-Object { $_.Label -eq 'grok' })
        $_AiToolsInternal.UpgradeCommands.Count | Should -Be 1

        $script:grokArgs = $null
        Mock Get-Command {
            if ($Name -in @('npm', 'grok')) { return [pscustomobject]@{ Name = $Name } }
            return $null
        }
        function grok {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$ArgumentList)
            $script:grokArgs = @($ArgumentList)
        }

        Invoke-AiUpgrade

        $script:grokArgs | Should -Be @('update')
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> grok: grok update'
        }
    }

    It 'upgrades vibe through uv from the registered entry, only when vibe is installed' {
        $configAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_AiToolsInternal'
        }, $true)
        $realConfig = & ([scriptblock]::Create($configAst.Extent.Text + '; $_AiToolsInternal'))
        $_AiToolsInternal.UpgradeCommands = @($realConfig.UpgradeCommands | Where-Object { $_.Label -eq 'vibe' })
        $_AiToolsInternal.UpgradeCommands.Count | Should -Be 1

        $script:uvArgs = $null
        $script:available = @('npm', 'uv')
        Mock Get-Command { if ($Name -in $script:available) { [pscustomobject]@{ Name = $Name } } }
        function vibe { 'vibe 1.2.3' }
        function uv {
            param([Parameter(ValueFromRemainingArguments = $true)][object[]]$ArgumentList)
            # A function gets the argument array as one item; native uv gets them separately.
            $script:uvArgs = @($ArgumentList | ForEach-Object { $_ })
        }

        Invoke-AiUpgrade
        $script:uvArgs | Should -BeNullOrEmpty

        $script:available += 'vibe'
        Invoke-AiUpgrade
        $script:uvArgs | Should -Be @('tool', 'upgrade', 'mistral-vibe')
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> vibe [vibe 1.2.3]: uv tool upgrade mistral-vibe'
        }
    }

    It 'rejects -UserScope without -Winget' {
        { Invoke-AiUpgrade -UserScope } | Should -Throw '*Cannot specify -UserScope without -Winget*'
    }

    It 'rejects -UserScope when session is elevated' {
        Mock Test-IsAdministrator { return $true }
        { Invoke-AiUpgrade -Winget -UserScope } | Should -Throw '*Cannot use -UserScope in an elevated PowerShell session*'
    }

    It 'passes user-scope and unattended flags when -Winget -UserScope is supplied' {
        $script:wingetOutput = @(
            'Name         Id                    Version Available Source',
            '-----------------------------------------------------------',
            'ZCode        ZhipuAI.ZCode          1.0.0   2.0.0     winget'
        )

        Invoke-AiUpgrade -Winget -UserScope

        $script:startProcessCalls.Count | Should -Be 1
        ($script:startProcessCalls[0].ArgumentList -join ' ') | Should -Be 'upgrade --source winget --exact --id ZhipuAI.ZCode --scope user --silent --disable-interactivity --accept-package-agreements --accept-source-agreements'
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> winget: [1/1] upgrading ZhipuAI.ZCode  1.0.0 -> 2.0.0 [user scope]'
        }
    }

    It 'restores initial window title after npm stage runs' {
        $initialTitle = 'Custom Tab Title'
        $Host.UI.RawUI.WindowTitle = $initialTitle
        $script:inventoryJson = '{"dependencies":{"@qwen-code/qwen-code":{"version":"1.0.0"}}}'
        $script:outdatedJson = '{"@qwen-code/qwen-code":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0"}}'
        Mock npm {
            param($ArgumentList)
            $callArgs = @($ArgumentList)
            $script:npmCalls += [pscustomobject]@{ Args = $callArgs }
            if ($callArgs[0] -eq 'ls') {
                $global:LASTEXITCODE = 0
                return $script:inventoryJson
            }
            if ($callArgs[0] -eq 'outdated') {
                $Host.UI.RawUI.WindowTitle = 'npm outdated @qwen-code/qwen-code'
                $global:LASTEXITCODE = 1
                return $script:outdatedJson
            }
            if ($callArgs[0] -eq 'up') {
                $Host.UI.RawUI.WindowTitle = 'npm up -g @qwen-code/qwen-code'
                $global:LASTEXITCODE = 0
                return ''
            }
        }

        Invoke-AiUpgrade

        $Host.UI.RawUI.WindowTitle | Should -Be $initialTitle
    }

    It 'falls back to default shell title if initial title was an npm command' {
        $Host.UI.RawUI.WindowTitle = 'npm outdated @some-pkg'
        $script:inventoryJson = '{"dependencies":{}}'

        Invoke-AiUpgrade

        $expectedDefault = if ($PSEdition -eq 'Core') { 'PowerShell' } else { 'Windows PowerShell' }
        $Host.UI.RawUI.WindowTitle | Should -Be $expectedDefault
    }

    It 'reports when all managed PowerShell modules are already up to date' {
        $_AiToolsInternal.PowerShellModules = @(
            @{ Name = 'Pester'; MinimumVersion = '6.0'; Repository = 'PSGallery'; Scope = 'CurrentUser' }
        )
        Mock Get-Command {
            if ($Name -in @('npm', 'winget', 'Find-Module', 'Update-Module')) { return [pscustomobject]@{ Name = $Name } }
            return $null
        }
        Mock Get-Module {
            return [pscustomobject]@{ Name = 'Pester'; Version = [version]'6.2.0' }
        }
        Mock Find-Module {
            return [pscustomobject]@{ Name = 'Pester'; Version = '6.2.0' }
        }
        Mock Update-Module {}
        Mock Install-Module {}

        Invoke-AiUpgrade

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> powershell modules: all managed modules are already up to date.'
        }
        Should -Invoke Install-Module -Times 0 -Exactly
    }

    It 'updates an outdated managed PowerShell module when a newer version is available' {
        $_AiToolsInternal.PowerShellModules = @(
            @{ Name = 'Pester'; MinimumVersion = '6.0'; Repository = 'PSGallery'; Scope = 'CurrentUser' }
        )
        Mock Get-Command {
            if ($Name -in @('npm', 'winget', 'Find-Module', 'Update-Module')) { return [pscustomobject]@{ Name = $Name } }
            return $null
        }
        # The installed version changes once the module has been installed, so
        # the new version is discoverable the way it is after a real install.
        $script:moduleInstalled = $false
        Mock Get-Module {
            if ($script:moduleInstalled) {
                return [pscustomobject]@{
                    Name = 'Pester'; Version = [version]'6.2.0'; ModuleBase = (Join-Path $TestDrive 'Pester\6.2.0')
                }
            }
            return [pscustomobject]@{
                Name = 'Pester'; Version = [version]'6.0.1'; ModuleBase = (Join-Path $TestDrive 'Pester\6.0.1')
            }
        }
        Mock Find-Module {
            return [pscustomobject]@{ Name = 'Pester'; Version = '6.2.0' }
        }
        Mock Install-Module { $script:moduleInstalled = $true }

        Invoke-AiUpgrade

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> powershell modules: 1 update(s) available:'
        }
        # Install-Module rather than Update-Module: the inbox PowerShellGet
        # 1.x build has no -Scope, and the newer module has to land in the
        # scope the profile manages.
        Should -Invoke Install-Module -Times 1 -Exactly -ParameterFilter {
            $Name -eq 'Pester' -and $Repository -eq 'PSGallery' -and $Scope -eq 'CurrentUser' -and $Force
        }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq 'PowerShell-managed modules updated successfully.'
        }
    }

    It 'leaves a package alone when only a nested copy of it is outdated' {
        $_AiToolsInternal.NpmPackages = @('typescript', 'gloomberb')
        $script:inventoryJson = '{"dependencies":{"typescript":{"version":"7.0.2"},"gloomberb":{"version":"0.20.26"}}}'
        # npm outdated -g <names> reports every copy in the tree: typescript here
        # is gloomberb's nested dependency, not the managed top-level install.
        $script:outdatedJson = '{"typescript":{"current":"5.9.3","wanted":"5.9.3","latest":"7.0.2","dependent":"bun-ffi-structs","location":"C:\\npm\\node_modules\\gloomberb\\node_modules\\typescript"},"gloomberb":{"current":"0.20.26","wanted":"0.20.28","latest":"0.20.28","dependent":"global","location":"C:\\npm\\node_modules\\gloomberb"}}'

        Invoke-AiUpgrade

        $updateCalls = @($script:npmCalls | Where-Object { $_.Args[0] -eq 'up' })
        $updateCalls.Count | Should -Be 1
        $updateCalls[0].Args | Should -Be @('up', '-g', 'gloomberb')
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '>>> npm: outdated only as a nested dependency, left alone: typescript'
        }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -eq '      gloomberb  0.20.26 -> 0.20.28'
        }
    }

    It 'warns instead of reporting success when npm skipped install scripts' {
        $script:inventoryJson = '{"dependencies":{"@qwen-code/qwen-code":{"version":"1.0.0"}}}'
        $script:outdatedJson = '{"@qwen-code/qwen-code":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0"}}'
        Mock npm {
            param($ArgumentList)
            $callArgs = @($ArgumentList)
            $script:npmCalls += [pscustomobject]@{ Args = $callArgs }
            if ($callArgs[0] -eq 'ls') {
                $global:LASTEXITCODE = 0
                return $script:inventoryJson
            }
            if ($callArgs[0] -eq 'root') {
                $global:LASTEXITCODE = 0
                return 'C:\npm\node_modules'
            }
            if ($callArgs[0] -eq 'outdated') {
                $global:LASTEXITCODE = 1
                return $script:outdatedJson
            }
            $global:LASTEXITCODE = 0
            return @(
                'changed 1 package in 4s',
                'npm warn install-scripts 1 package has install scripts not yet covered by allowScripts:',
                'npm warn install-scripts   gloomberb@0.20.28 (preinstall: node bin/without-bun.cjs || exit 0)',
                'npm warn install-scripts Run `npm install -g --allow-scripts=gloomberb` to allow these scripts once'
            )
        }

        Invoke-AiUpgrade

        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter {
            $Message -like 'npm skipped install scripts for 1 package(s)*gloomberb@0.20.28*'
        }
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter {
            $Object -eq 'npm-managed packages updated successfully.'
        }
    }

    It 'removes unlocked retired npm folders and leaves in-use or foreign ones' {
        $root = Join-Path ([System.IO.Path]::GetTempPath()) ('aiu-retire-' + [guid]::NewGuid().ToString('N'))
        $scope = Join-Path $root '@openai'
        $sha1 = [System.Security.Cryptography.SHA1]::Create()
        # Same scheme as @npmcli/arborist retire-path.js.
        $retireName = {
            param($packagePath)
            $hashBytes = $sha1.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($packagePath))
            '.{0}-{1}' -f (Split-Path -Leaf $packagePath), ([Convert]::ToBase64String($hashBytes) -replace '[^a-zA-Z0-9]+', '').Substring(0, 8)
        }
        try {
            foreach ($name in @('codex', 'codex2')) {
                New-Item -ItemType Directory -Path (Join-Path $scope $name) -Force | Out-Null
            }
            $retired = Join-Path $scope (& $retireName (Join-Path $scope 'codex'))
            $retiredInUse = Join-Path $scope (& $retireName (Join-Path $scope 'codex2'))
            # Dash-named folder that is not a retire path of an installed package.
            $foreign = Join-Path $scope '.codex-ABCDEFGH'
            foreach ($dir in @($retired, $retiredInUse, $foreign)) {
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
                Set-Content -LiteralPath (Join-Path $dir 'payload.bin') -Value 'x'
            }

            $lock = [System.IO.File]::Open((Join-Path $retiredInUse 'payload.bin'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
            try {
                & $script:cleanup -NpmRoot $root
            }
            finally {
                $lock.Dispose()
            }

            Test-Path -LiteralPath $retired | Should -BeFalse
            Test-Path -LiteralPath $retiredInUse | Should -BeTrue
            Test-Path -LiteralPath $foreign | Should -BeTrue
            Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
                $Object -like '      removed retired npm folder .codex-*'
            }
            Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
                $Object -like '*is in use or inaccessible; left in place*'
            }
        }
        finally {
            $sha1.Dispose()
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'leaves a retired tree containing a junction and its external target intact' {
        $root = Join-Path $TestDrive 'node_modules'
        $package = Join-Path $root 'example'
        $sha1 = [System.Security.Cryptography.SHA1]::Create()
        try {
            $hash = $sha1.ComputeHash([Text.Encoding]::UTF8.GetBytes($package))
            $retired = Join-Path $root ('.example-' + ([Convert]::ToBase64String($hash) -replace '[^a-zA-Z0-9]+', '').Substring(0, 8))
        }
        finally { $sha1.Dispose() }
        $external = Join-Path $TestDrive 'workspace'
        $payload = Join-Path $external 'source.txt'
        $nested = Join-Path $retired 'node_modules'
        $junction = Join-Path $nested 'linked'
        New-Item -ItemType Directory -Path $package, $nested, $external -Force | Out-Null
        Set-Content -LiteralPath $payload -Value 'source'
        New-Item -ItemType Junction -Path $junction -Target $external -ErrorAction Stop | Out-Null
        try {
            & $script:cleanup -NpmRoot $root

            Get-Content -LiteralPath $payload | Should -Be 'source'
            Test-Path -LiteralPath $junction | Should -BeTrue
        }
        finally {
            if (Test-Path -LiteralPath $junction) { [IO.Directory]::Delete($junction) }
        }
    }

    It 'does not sweep stdout from a failed npm root lookup' {
        Mock npm { $global:LASTEXITCODE = 1; $TestDrive }
        Mock Get-ChildItem {}

        & $script:cleanup

        Should -Invoke Get-ChildItem -Times 0 -Exactly -ParameterFilter { $LiteralPath -eq $TestDrive }
    }

    It 'reports a retired folder sweep failure without throwing' {
        $root = Join-Path ([System.IO.Path]::GetTempPath()) ('aiu-retire-fail-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $root -Force | Out-Null
        Mock Get-ChildItem { throw 'enumeration exploded' }
        try {
            { & $script:cleanup -NpmRoot $root } | Should -Not -Throw
        }
        finally {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter {
            $Object -like '*retired npm folder sweep skipped: *enumeration exploded*'
        }
    }
    Context 'npm upgrade hooks' {
        BeforeAll {
            function Invoke-TestPreHook {}
            function Invoke-TestPostHook { param($PreResult) }
        }

        BeforeEach {
            $script:_AiToolsInternal.NpmUpgradeHooks = @(
                @{ Package = '@hooked/cli'; Pre = 'Invoke-TestPreHook'; Post = 'Invoke-TestPostHook' }
            )
            $script:inventoryJson = '{"dependencies":{"@hooked/cli":{"version":"1.0.0"}}}'
            $script:outdatedJson = '{"@hooked/cli":{"current":"1.0.0","wanted":"2.0.0","latest":"2.0.0"}}'
            $script:hookOrder = [System.Collections.Generic.List[string]]::new()
            Mock Invoke-TestPreHook { $script:hookOrder.Add('pre'); [pscustomobject]@{ Proceed = $true; Token = 7 } }
            Mock Invoke-TestPostHook { $script:hookOrder.Add('post') }
            Mock npm {
                param($ArgumentList)
                $callArgs = @($ArgumentList)
                $script:npmCalls += [pscustomobject]@{ Args = $callArgs }
                switch ($callArgs[0]) {
                    'ls' { $global:LASTEXITCODE = 0; return $script:inventoryJson }
                    'root' { $global:LASTEXITCODE = 0; return 'C:\npm\node_modules' }
                    'outdated' { $global:LASTEXITCODE = if ($script:outdatedJson -eq '{}') { 0 } else { 1 }; return $script:outdatedJson }
                    default { $script:hookOrder.Add('npm'); $global:LASTEXITCODE = $script:updateExitCode }
                }
            }
        }

        It 'updates an installed hooked package between its pre and post hooks' {
            Invoke-AiUpgrade

            $script:hookOrder | Should -Be @('pre', 'npm', 'post')
            @($script:npmCalls | Where-Object { $_.Args[0] -eq 'up' })[0].Args | Should -Be @('up', '-g', '@hooked/cli')
            Should -Invoke Invoke-TestPostHook -Times 1 -Exactly -ParameterFilter { $PreResult.Token -eq 7 }
        }

        It 'drops a package its pre hook vetoes and skips its post hook' {
            Mock Invoke-TestPreHook { [pscustomobject]@{ Proceed = $false } }

            Invoke-AiUpgrade

            @($script:npmCalls | Where-Object { $_.Args[0] -eq 'up' }).Count | Should -Be 0
            Should -Invoke Invoke-TestPostHook -Times 0 -Exactly
        }

        It 'keeps unrelated updates when a hook returns a string instead of a Boolean' {
            $script:inventoryJson = '{"dependencies":{"@hooked/cli":{"version":"1.0.0"},"@mimo-ai/cli":{"version":"1.0.0"}}}'
            $script:outdatedJson = '{"@hooked/cli":{"latest":"2.0.0"},"@mimo-ai/cli":{"latest":"2.0.0"}}'
            Mock Invoke-TestPreHook { [pscustomobject]@{ Proceed = 'false' } }

            Invoke-AiUpgrade

            @($script:npmCalls | Where-Object { $_.Args[0] -eq 'up' })[0].Args | Should -Be @('up', '-g', '@mimo-ai/cli')
            Should -Invoke Invoke-TestPostHook -Times 0 -Exactly
            Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like '*Boolean Proceed*' }
        }

        It 'treats a failing pre hook as a veto and reports it in the notes' {
            Mock Invoke-TestPreHook { throw 'pre boom' }
            $script:printed = [System.Collections.Generic.List[string]]::new()
            Mock Write-Host { $script:printed.Add("$Object") }

            Invoke-AiUpgrade

            @($script:npmCalls | Where-Object { $_.Args[0] -eq 'up' }).Count | Should -Be 0
            $script:printed[-1] | Should -Match 'pre-upgrade hook failed\. pre boom'
        }

        It 'survives native npm warnings under Stop and restarts after the update' {
            # Exercise 5.1 native redirection without running a package manager.
            $shim = Join-Path $TestDrive 'fake-npm.cmd'
            [IO.File]::WriteAllLines($shim, [string[]]@(
                '@echo off', 'echo npm warning %1 1>&2',
                ('if "%1"=="ls" echo ' + $script:inventoryJson),
                ('if "%1"=="outdated" echo ' + $script:outdatedJson),
                'if "%1"=="root" echo C:\npm\node_modules', 'exit /b 0'
            ), [Text.Encoding]::ASCII)
            Set-Alias -Name npm -Value $shim -Scope Local

            Invoke-AiUpgrade -ErrorAction Stop

            $script:hookOrder | Should -Be @('pre', 'post')
            Should -Invoke Write-Host -ParameterFilter { "$Object" -like '*npm warning up*' }
        }

        It 'runs the post hook even when npm fails' {
            $script:updateExitCode = 9

            Invoke-AiUpgrade

            $script:hookOrder | Should -Be @('pre', 'npm', 'post')
        }

        It 'runs the post hook on a terminating npm failure' {
            Mock npm { throw 'npm launch failed' } -ParameterFilter { $ArgumentList[0] -eq 'up' }

            { Invoke-AiUpgrade } | Should -Throw '*npm launch failed*'

            $script:hookOrder | Should -Be @('pre', 'post')
            $global:_DeferredNotes.Depth | Should -Be 0
        }

        It 'never invokes disruptive hooks for <Reason>' -ForEach @(
            @{ Reason = 'invalid JSON'; OutputText = 'unreadable' }
            @{ Reason = 'missing versions'; OutputText = '{"@hooked/cli":{}}' }
            @{ Reason = 'a scalar entry'; OutputText = '{"@hooked/cli":true}' }
            @{ Reason = 'a null entry'; OutputText = '{"@hooked/cli":null}' }
            @{ Reason = 'an array version'; OutputText = '{"@hooked/cli":{"latest":["2.0.0"]}}' }
            @{ Reason = 'an unchanged version'; OutputText = '{"@hooked/cli":{"latest":"1.0.0"}}' }
            @{ Reason = 'an error object'; OutputText = '{"error":{"code":"ENOTFOUND"}}' }
            @{ Reason = 'empty output on failure'; OutputText = '' }
        ) {
            $script:outdatedJson = $OutputText

            Invoke-AiUpgrade

            Should -Invoke Invoke-TestPreHook -Times 0 -Exactly
            Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { $Object -like '>>> npm:*already up to date*' }
            Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like ' - *npm outdated*' }
        }

        It 'does not run hooks on partial results after an unexpected npm failure' {
            Mock npm { $global:LASTEXITCODE = 9; $script:outdatedJson } -ParameterFilter { $ArgumentList[0] -eq 'outdated' }

            Invoke-AiUpgrade

            Should -Invoke Invoke-TestPreHook -Times 0 -Exactly
            Should -Invoke Write-Host -ParameterFilter { $Object -like '*npm outdated failed*9*' }
        }

        It 'accepts a wanted prerelease without latest' {
            $script:outdatedJson = '{"@hooked/cli":{"wanted":"1.0.1-beta.1"}}'

            Invoke-AiUpgrade

            $script:hookOrder | Should -Be @('pre', 'npm', 'post')
        }

        It 'leaves hooks alone for an up-to-date package' {
            $script:outdatedJson = '{}'

            Invoke-AiUpgrade

            Should -Invoke Invoke-TestPreHook -Times 0 -Exactly
        }

        It 'reports a broken hooked package without running its hooks' {
            $script:inventoryJson = '{"dependencies":{"@hooked/cli":{"version":"1.0.0","invalid":true}}}'

            Invoke-AiUpgrade

            Should -Invoke Write-Host -ParameterFilter { $Object -like '*@hooked/cli not updated*broken package*' }
            Should -Invoke Invoke-TestPreHook -Times 0 -Exactly
        }

        It 'does not report an absent hooked package as skipped' {
            $script:inventoryJson = '{"dependencies":{"@qwen-code/qwen-code":{"version":"1.0.0"}}}'
            $script:outdatedJson = '{}'

            Invoke-AiUpgrade

            Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { "$Object" -like '*not installed, skipped:*@hooked/cli*' }
            Should -Invoke Invoke-TestPreHook -Times 0 -Exactly
        }
    }
}
