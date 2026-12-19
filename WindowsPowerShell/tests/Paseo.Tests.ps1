[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseDeclaredVarsMoreThanAssignments', '_AiToolsInternal')]
param()

BeforeAll {
    $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$tokens, [ref]$errors)
    if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

    foreach ($functionName in @(
        'Enter-DeferredNoteScope', 'Add-DeferredNote', 'Exit-DeferredNoteScope',
        'Get-GlobalNpmInventory', 'Invoke-PaseoCliJson', 'Start-PaseoDaemon', 'Get-PaseoInstallState', 'Add-PaseoStartup', 'Remove-PaseoStartup',
        'Install-PaseoCli', 'Install-PaseoApp', 'Stop-PaseoDaemonForChange', 'Invoke-PaseoPreUpgrade', 'Invoke-PaseoPostUpgrade'
    )) {
        $functionAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName
        }, $true)
        if (-not $functionAst) { throw "Could not load $functionName from the profile." }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    # Mock targets for native commands and profile helpers that are not loaded.
    function npm { param([Parameter(ValueFromRemainingArguments = $true)][object[]]$ArgumentList) }
    function node { param([Parameter(ValueFromRemainingArguments = $true)][object[]]$ArgumentList) }
    function Invoke-WingetPackage { param($Action, $PackageId, [switch]$UserScope, [switch]$Unattended) }
    function Test-IsAdministrator { $false }

    $configAst = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $node.Left.Extent.Text -eq '$_AiToolsInternal'
    }, $true)
    $script:_AiToolsInternal = $configAst.Right.Expression.SafeGetValue()
    $script:shortcutPath = Join-Path ([Environment]::GetFolderPath('Startup')) 'Paseo daemon.lnk'
    $script:originalNotes = $global:_DeferredNotes

    # Builds a Get-PaseoInstallState result; pass overrides as a hashtable.
    function New-PaseoState {
        param([hashtable]$Override = @{})
        $state = [ordered]@{
            NpmStateKnown         = $true
            NpmVersion            = $null
            NpmShim               = $null
            AppInstalled          = $false
            DaemonRunning         = $false
            DaemonDesktopManaged  = $false
            DaemonStateKnown      = $true
            StartupShortcut       = $script:shortcutPath
            StartupShortcutExists = $false
        }
        foreach ($key in $Override.Keys) { $state[$key] = $Override[$key] }
        return [pscustomobject]$state
    }
}

AfterAll {
    $global:_DeferredNotes = $script:originalNotes
}

Describe 'Paseo npm registration' {
    It 'keeps the CLI out of bulk installs and pairs its daemon hooks for upgrades' {
        $package = $_AiToolsInternal.Paseo.NpmPackage
        $package | Should -Be '@getpaseo/cli'
        $_AiToolsInternal.NpmPackages | Should -Not -Contain $package
        $_AiToolsInternal.MoreAiNpmPackages | Should -Not -Contain $package

        $hooks = @($_AiToolsInternal.NpmUpgradeHooks | Where-Object { $_.Package -eq $package })
        $hooks | Should -HaveCount 1
        $hooks[0].Pre | Should -Be 'Invoke-PaseoPreUpgrade'
        $hooks[0].Post | Should -Be 'Invoke-PaseoPostUpgrade'
    }
}

Describe 'Invoke-PaseoCliJson' {
    It 'keeps stderr out of JSON and reads the native exit code even under Stop' {
        $shim = Join-Path $TestDrive 'fake paseo.cmd'
        [IO.File]::WriteAllLines($shim, [string[]]@(
            '@echo off', 'echo diagnostic 1>&2', 'echo [{"args":"%*"}]', 'exit /b 7'
        ), [Text.Encoding]::ASCII)
        $LASTEXITCODE = 99

        $result = Invoke-PaseoCliJson -Shim $shim -Arguments @('ls', '-g', '-a') -ErrorAction Stop

        $result.ExitCode | Should -Be 7
        ($result.Data -is [array]) | Should -BeTrue
        $result.Data[0].args | Should -Be 'ls -g -a --json'
        $result.ErrorText | Should -Be 'diagnostic'
    }

    It 'reports failure if the shim disappeared before launch' {
        $result = Invoke-PaseoCliJson -Shim (Join-Path $TestDrive 'absent.cmd') -Arguments @('daemon', 'start')

        $result.ExitCode | Should -Not -Be 0
        $result.Data | Should -BeNullOrEmpty
    }
}

Describe 'Paseo inventory failures' {
    It 'keeps a healthy CLI when npm reports an unrelated package problem' {
        Mock Write-Warning {}
        Mock npm {
            $global:LASTEXITCODE = 1
            '{"error":{"code":"ELSPROBLEMS"},"dependencies":{"@getpaseo/cli":{"version":"1.0.0"},"bad":{"missing":true}}}'
        }

        $inventory = Get-GlobalNpmInventory

        $inventory.Packages['@getpaseo/cli'] | Should -Be '1.0.0'
        $inventory.Unhealthy | Should -Contain 'bad'
        $inventory.Incomplete | Should -BeFalse
    }

    It 'blocks both installers for <Reason>' -ForEach @(
        @{ Reason = 'empty output'; Json = '' }
        @{ Reason = 'invalid dependencies'; Json = '{"dependencies":[]}' }
        @{ Reason = 'an npm error'; Json = '{"error":{"code":"EACCES"}}' }
        @{ Reason = 'a partial inventory'; Json = '{"error":{"code":"EACCES"},"dependencies":{}}' }
        @{ Reason = 'an unexplained failure'; Json = '{"dependencies":{}}'; Code = 1 }
        @{ Reason = 'a broken entry'; Json = '{"dependencies":{"@getpaseo/cli":{"invalid":true,"version":"1.0.0"}}}' }
    ) {
        $script:inventoryJson = $Json
        $script:inventoryExit = [int]$Code
        Mock Get-Command { [pscustomobject]@{ Name = $Name } }
        Mock Test-Path { $false }
        Mock Get-ChildItem {}
        Mock Write-Warning {}
        Mock Write-Host {}
        Mock npm { $global:LASTEXITCODE = $script:inventoryExit; $script:inventoryJson }
        Mock node { 'v24.11.0' }
        Mock Invoke-WingetPackage {}
        Mock Add-PaseoStartup {}
        Mock Remove-PaseoStartup {}

        Install-PaseoCli
        Install-PaseoApp -Confirm:$false

        Should -Invoke npm -Times 0 -Exactly -ParameterFilter { $ArgumentList[0] -ne 'ls' }
        Should -Invoke Invoke-WingetPackage -Times 0 -Exactly
        Should -Invoke Write-Host -Times 2 -Exactly -ParameterFilter { $Object -like '*cannot verify*' }
    }
}

Describe 'Start-PaseoDaemon' {
    BeforeEach {
        # A launcher stand-in: exits at once with the given code.
        function New-Launcher([int]$Code) {
            $launcher = [pscustomobject]@{ Handle = [IntPtr]1; ExitCode = $Code }
            $launcher | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($Milliseconds) $true }
            $launcher
        }
        Mock Start-Process { New-Launcher 0 }
        Mock Start-Sleep {}
        Mock Invoke-PaseoCliJson { [pscustomobject]@{ ExitCode = 0; Data = [pscustomobject]@{ localDaemon = 'running' } } }
    }

    It 'launches through ShellExecute with no redirected handles' {
        Start-PaseoDaemon -Shim 'C:\npm\paseo.cmd' | Should -Be 0

        # A redirected or inherited stdout would let the daemon hold the caller's pipe open.
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter {
            $FilePath -eq 'C:\npm\paseo.cmd' -and ($ArgumentList -join ' ') -eq 'daemon start' -and
                $WindowStyle -eq 'Hidden' -and $PassThru -and -not $NoNewWindow -and
                -not $RedirectStandardOutput -and -not $RedirectStandardError -and -not $RedirectStandardInput
        }
    }

    It 'returns the launcher exit code when it fails' {
        Mock Start-Process { New-Launcher 3 }

        Start-PaseoDaemon -Shim 'C:\npm\paseo.cmd' | Should -Be 3
        Should -Invoke Invoke-PaseoCliJson -Times 0 -Exactly
    }

    It 'returns -1 when the launcher cannot start' {
        Mock Start-Process { throw 'missing' }

        Start-PaseoDaemon -Shim 'C:\npm\paseo.cmd' | Should -Be -1
    }

    It 'returns -1 when the daemon never reports running' {
        Mock Invoke-PaseoCliJson { [pscustomobject]@{ ExitCode = 0; Data = [pscustomobject]@{ localDaemon = 'not_ready' } } }

        Start-PaseoDaemon -Shim 'C:\npm\paseo.cmd' -TimeoutSeconds 0 | Should -Be -1
    }
}

Describe 'Get-PaseoInstallState' {
    BeforeEach {
        Mock Get-Command { [pscustomobject]@{ Name = $Name } }
        Mock Get-GlobalNpmInventory { [pscustomobject]@{ Available = $true; Packages = @{ '@getpaseo/cli' = '0.21.6' } } }
        Mock npm { $global:LASTEXITCODE = 0; 'C:\npm-prefix' }
        Mock Test-Path { $LiteralPath -eq 'C:\npm-prefix\paseo.cmd' }
        Mock Get-ChildItem { }
        Mock Invoke-PaseoCliJson { [pscustomobject]@{ ExitCode = 0; Data = [pscustomobject]@{ localDaemon = 'running'; desktopManaged = $false }; Text = '' } }
    }

    It 'allows a fresh app install without npm unless a startup entry suggests a CLI' {
        Mock Get-Command { $null }

        (Get-PaseoInstallState).NpmStateKnown | Should -BeTrue

        Mock Test-Path { $LiteralPath -eq $script:shortcutPath }
        $state = Get-PaseoInstallState
        $state.NpmStateKnown | Should -BeFalse
        $state.DaemonStateKnown | Should -BeFalse
    }

    It 'reports the npm install, its shim and a running npm daemon' {
        $state = Get-PaseoInstallState

        $state.NpmVersion | Should -Be '0.21.6'
        $state.NpmShim | Should -Be 'C:\npm-prefix\paseo.cmd'
        $state.DaemonRunning | Should -BeTrue
        $state.DaemonDesktopManaged | Should -BeFalse
        $state.AppInstalled | Should -BeFalse
    }

    It 'reads the shim path despite native npm warnings under Stop' {
        $shim = Join-Path $TestDrive 'fake-npm.cmd'
        [IO.File]::WriteAllLines($shim, [string[]]@(
            '@echo off', 'echo npm warning 1>&2', 'echo C:\npm-prefix', 'exit /b 0'
        ), [Text.Encoding]::ASCII)
        Set-Alias -Name npm -Value $shim -Scope Local

        (Get-PaseoInstallState -ErrorAction Stop).NpmShim | Should -Be 'C:\npm-prefix\paseo.cmd'
    }

    It 'ignores stdout from a failed prefix lookup' {
        Mock npm { $global:LASTEXITCODE = 1; 'C:\npm-prefix' }

        (Get-PaseoInstallState).DaemonStateKnown | Should -BeFalse
        Should -Invoke Invoke-PaseoCliJson -Times 0 -Exactly
    }

    It 'detects the desktop app by its product code key' {
        Mock Test-Path { $LiteralPath -like 'HKLM:*\ca8eee31-e786-591a-8405-a3710823b93a' }

        (Get-PaseoInstallState -SkipDaemon).AppInstalled | Should -BeTrue
        Should -Invoke Get-ChildItem -Times 0 -Exactly -ParameterFilter { $LiteralPath -like 'HKLM:*' }
    }

    It 'detects the desktop app from its Apps & Features entry' {
        Mock Get-ChildItem { [pscustomobject]@{ PSPath = 'key1' } } -ParameterFilter { $LiteralPath -like 'HKCU:*' }
        Mock Get-ItemProperty { [pscustomobject]@{ DisplayName = 'Paseo 0.21.6' } }

        (Get-PaseoInstallState -SkipDaemon).AppInstalled | Should -BeTrue
    }

    It 'does not mistake another product for the app' {
        Mock Get-ChildItem { [pscustomobject]@{ PSPath = 'key1' } } -ParameterFilter { $LiteralPath -like 'HKCU:*' }
        Mock Get-ItemProperty { [pscustomobject]@{ DisplayName = 'Paseo Tools Suite' } }

        (Get-PaseoInstallState -SkipDaemon).AppInstalled | Should -BeFalse
    }

    It 'reports an unknown daemon state when status output is unreadable' {
        Mock Invoke-PaseoCliJson { [pscustomobject]@{ ExitCode = 1; Data = $null; Text = '' } }

        $state = Get-PaseoInstallState

        $state.DaemonStateKnown | Should -BeFalse
        $state.DaemonRunning | Should -BeFalse
    }

    It 'treats <Reason> as unknown' -ForEach @(
        @{ Reason = 'failed status'; Code = 1; Local = 'stopped'; Managed = $false }
        @{ Reason = 'transitional status'; Code = 0; Local = 'not_ready'; Managed = $false }
        @{ Reason = 'unknown status'; Code = 0; Local = 'other'; Managed = $false }
        @{ Reason = 'malformed ownership'; Code = 0; Local = 'running'; Managed = 'false' }
        @{ Reason = 'null ownership'; Code = 0; Local = 'running'; Managed = $null }
    ) {
        $script:response = [pscustomobject]@{ ExitCode = $Code; Data = [pscustomobject]@{ localDaemon = $Local; desktopManaged = $Managed } }
        Mock Invoke-PaseoCliJson { $script:response }

        (Get-PaseoInstallState).DaemonStateKnown | Should -BeFalse
    }

    It 'rejects a singleton array even if its element looks like a stopped daemon' {
        Mock Invoke-PaseoCliJson {
            [pscustomobject]@{ ExitCode = 0; Data = @([pscustomobject]@{ localDaemon = 'stopped'; desktopManaged = $false }) }
        }

        (Get-PaseoInstallState).DaemonStateKnown | Should -BeFalse
    }

    It 'recognizes a successful stopped response' {
        Mock Invoke-PaseoCliJson { [pscustomobject]@{ ExitCode = 0; Data = [pscustomobject]@{ localDaemon = 'stopped'; desktopManaged = $false } } }

        $state = Get-PaseoInstallState

        $state.DaemonStateKnown | Should -BeTrue
        $state.DaemonRunning | Should -BeFalse
    }

    It 'skips the daemon query with -SkipDaemon' {
        $null = Get-PaseoInstallState -SkipDaemon

        Should -Invoke Invoke-PaseoCliJson -Times 0 -Exactly
    }

    It 'reports no shim and no daemon when the CLI is not installed' {
        Mock Get-GlobalNpmInventory { [pscustomobject]@{ Available = $true; Packages = @{} } }

        $state = Get-PaseoInstallState

        $state.NpmVersion | Should -BeNullOrEmpty
        $state.NpmShim | Should -BeNullOrEmpty
        $state.DaemonRunning | Should -BeFalse
        Should -Invoke Invoke-PaseoCliJson -Times 0 -Exactly
    }
}

Describe 'Add-PaseoStartup' {
    BeforeEach {
        Mock Write-Host {}
        $script:saved = @()
        # A fake WScript.Shell: CreateShortcut returns a link object that records Save().
        $script:existingLink = $null
        Mock New-Object {
            $shell = [pscustomobject]@{}
            $shell | Add-Member -MemberType ScriptMethod -Name CreateShortcut -Value {
                param($path)
                if ($script:existingLink) { return $script:existingLink }
                $link = [pscustomobject]@{ Path = $path; TargetPath = ''; Arguments = ''; WorkingDirectory = ''; Description = '' }
                $link | Add-Member -MemberType ScriptMethod -Name Save -Value { $script:saved += $this }
                return $link
            }
            return $shell
        } -ParameterFilter { $ComObject -eq 'WScript.Shell' }
        Mock Get-PaseoInstallState { New-PaseoState @{ NpmShim = 'C:\npm\paseo.cmd' } }
    }

    It 'writes a hidden conhost shortcut that starts the npm daemon' {
        Add-PaseoStartup

        $script:saved.Count | Should -Be 1
        $script:saved[0].Path | Should -Be $script:shortcutPath
        $script:saved[0].TargetPath | Should -Be (Join-Path $env:SystemRoot 'System32\conhost.exe')
        $script:saved[0].Arguments | Should -Be '--headless "C:\npm\paseo.cmd" daemon start'
    }

    It 'leaves an identical existing shortcut alone' {
        Mock Get-PaseoInstallState { New-PaseoState @{ NpmShim = 'C:\npm\paseo.cmd'; StartupShortcutExists = $true } }
        $script:existingLink = [pscustomobject]@{
            TargetPath = (Join-Path $env:SystemRoot 'System32\conhost.exe')
            Arguments  = '--headless "C:\npm\paseo.cmd" daemon start'
        }

        Add-PaseoStartup

        $script:saved.Count | Should -Be 0
    }

    It 'adds nothing without the npm CLI' {
        Mock Get-PaseoInstallState { New-PaseoState }

        Add-PaseoStartup

        Should -Invoke New-Object -Times 0 -Exactly
    }

    It 'honors -WhatIf' {
        Add-PaseoStartup -WhatIf

        $script:saved.Count | Should -Be 0
    }
}

Describe 'Remove-PaseoStartup' {
    BeforeEach {
        Mock Write-Host {}
        Mock Remove-Item {}
    }

    It 'removes the shortcut when present' {
        Mock Test-Path { $true }

        Remove-PaseoStartup -Confirm:$false

        Should -Invoke Remove-Item -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $script:shortcutPath }
    }

    It 'does nothing when the shortcut is absent' {
        Mock Test-Path { $false }

        Remove-PaseoStartup -Confirm:$false

        Should -Invoke Remove-Item -Times 0 -Exactly
    }
}

Describe 'Install-PaseoCli' {
    BeforeEach {
        $global:_DeferredNotes = $null
        $script:printed = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $script:printed.Add("$Object") }
        Mock Get-Command { [pscustomobject]@{ Name = $Name } }
        Mock node { 'v24.11.0' }
        Mock npm { $global:LASTEXITCODE = 0 }
        Mock Add-PaseoStartup {}
        Mock Get-PaseoInstallState { New-PaseoState }
    }

    It 'installs the CLI, adds the startup entry and prints the notes at the end' {
        Install-PaseoCli

        Should -Invoke npm -Times 1 -Exactly -ParameterFilter { ($ArgumentList -join ' ') -eq 'install -g @getpaseo/cli' }
        Should -Invoke Add-PaseoStartup -Times 1 -Exactly
        $script:printed[-1] | Should -Match 'Install-PaseoApp'
        ($script:printed | Where-Object { $_ -match "Run 'paseo' once" }).Count | Should -Be 1
    }

    It 'configures startup after a successful install with redirected npm warnings under Stop' {
        $shim = Join-Path $TestDrive 'fake-npm.cmd'
        [IO.File]::WriteAllLines($shim, [string[]]@(
            '@echo off', 'echo npm warning 1>&2', 'exit /b 0'
        ), [Text.Encoding]::ASCII)
        Set-Alias -Name npm -Value $shim -Scope Local

        Install-PaseoCli -ErrorAction Stop 2>&1 | Out-Null

        Should -Invoke Add-PaseoStartup -Times 1 -Exactly
        $script:printed[-1] | Should -Match 'Install-PaseoApp'
    }

    It 'adds no startup entry when npm fails' {
        Mock npm { $global:LASTEXITCODE = 1 }

        Install-PaseoCli

        Should -Invoke Add-PaseoStartup -Times 0 -Exactly
    }

    It 'honors -NoStartup' {
        Install-PaseoCli -NoStartup

        Should -Invoke Add-PaseoStartup -Times 0 -Exactly
        ($script:printed -join ' ') | Should -Not -Match 'starts at every sign-in'
    }

    It 'preserves setup notes when shortcut creation fails' {
        Mock Add-PaseoStartup { throw 'COM unavailable' }

        Install-PaseoCli

        ($script:printed -join ' ') | Should -Match 'Retry Add-PaseoStartup.*COM unavailable'
        ($script:printed -join ' ') | Should -Match "Run 'paseo' once"
        $script:printed[-1] | Should -Match 'Install-PaseoApp'
    }

    It 'does not install or configure startup under WhatIf' {
        Install-PaseoCli -WhatIf

        Should -Invoke npm -Times 0 -Exactly
        Should -Invoke Add-PaseoStartup -Times 0 -Exactly
    }

    It 'skips with a note when the desktop app is installed' {
        Mock Get-PaseoInstallState { New-PaseoState @{ AppInstalled = $true } }

        Install-PaseoCli

        Should -Invoke npm -Times 0 -Exactly
        Should -Invoke Add-PaseoStartup -Times 0 -Exactly
        ($script:printed | Where-Object { $_ -match 'desktop app is installed' }).Count | Should -BeGreaterThan 0
    }

    It 'does not touch an existing install or its startup entry' {
        Mock Get-PaseoInstallState { New-PaseoState @{ NpmVersion = '0.21.6'; NpmShim = 'C:\npm\paseo.cmd' } }

        Install-PaseoCli

        Should -Invoke npm -Times 0 -Exactly
        Should -Invoke Add-PaseoStartup -Times 0 -Exactly
    }

    It 'refuses a Node.js older than the minimum' {
        Mock node { 'v22.15.1' }

        Install-PaseoCli

        Should -Invoke npm -Times 0 -Exactly
    }

    It 'defers its notes to an enclosing run' {
        Enter-DeferredNoteScope
        Install-PaseoCli

        ($script:printed | Where-Object { $_ -match 'Install-PaseoApp' }).Count | Should -Be 0
        $global:_DeferredNotes.Items.Count | Should -Be 2

        Exit-DeferredNoteScope
        $script:printed[-1] | Should -Match 'Install-PaseoApp'
    }
}

Describe 'Install-PaseoApp' {
    BeforeEach {
        $global:_DeferredNotes = $null
        Mock Write-Host {}
        Mock Write-Warning {}
        Mock npm { $global:LASTEXITCODE = 0 }
        Mock Remove-PaseoStartup {}
        Mock Invoke-WingetPackage { 0 }
        $script:cliCalls = @()
        Mock Invoke-PaseoCliJson {
            $script:cliCalls += ($Arguments -join ' ')
            [pscustomobject]@{ ExitCode = 0; Data = @(); Text = '[]' }
        }
        Mock Start-PaseoDaemon { $script:cliCalls += 'daemon start'; 0 }
        Mock Get-PaseoInstallState {
            New-PaseoState @{
                NpmVersion = '0.21.6'; NpmShim = 'C:\npm\paseo.cmd'
                DaemonRunning = $true; StartupShortcutExists = $true
            }
        }
    }

    It 'stops the npm daemon, installs the app, then removes the npm CLI and startup entry' {
        Install-PaseoApp -Confirm:$false

        $script:cliCalls | Should -Be @('ls -g -a', 'daemon stop --keep-terminals')
        Should -Invoke Invoke-WingetPackage -Times 1 -Exactly -ParameterFilter { $PackageId -eq 'Paseo.Paseo' }
        Should -Invoke Remove-PaseoStartup -Times 1 -Exactly
        Should -Invoke npm -Times 1 -Exactly -ParameterFilter { ($ArgumentList -join ' ') -eq 'uninstall -g @getpaseo/cli' }
    }

    It 'reports the uninstall result and app notes despite redirected npm warnings under Stop' {
        $shim = Join-Path $TestDrive 'fake-npm.cmd'
        [IO.File]::WriteAllLines($shim, [string[]]@(
            '@echo off', 'echo npm warning 1>&2', 'exit /b 7'
        ), [Text.Encoding]::ASCII)
        Set-Alias -Name npm -Value $shim -Scope Local

        Install-PaseoApp -Confirm:$false -ErrorAction Stop 2>&1 | Out-Null

        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -like '*uninstall*exit 7*' }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like '*Keep daemon running after quit*' }
    }

    It 'keeps the npm CLI and restarts its daemon when winget fails' {
        Mock Invoke-WingetPackage { 1 }

        Install-PaseoApp -Confirm:$false

        $script:cliCalls | Should -Be @('ls -g -a', 'daemon stop --keep-terminals', 'daemon start')
        Should -Invoke npm -Times 0 -Exactly
        Should -Invoke Remove-PaseoStartup -Times 0 -Exactly
    }

    It 'restores the daemon and propagates a winget launch error' {
        Mock Invoke-WingetPackage { throw 'winget missing' }

        { Install-PaseoApp -Confirm:$false } | Should -Throw '*winget missing*'

        $script:cliCalls | Should -Be @('ls -g -a', 'daemon stop --keep-terminals', 'daemon start')
        Should -Invoke npm -Times 0 -Exactly
        Should -Invoke Remove-PaseoStartup -Times 0 -Exactly
        $global:_DeferredNotes.Depth | Should -Be 0
    }

    It 'reports a failed rollback instead of claiming a restart' {
        Mock Invoke-WingetPackage { 1 }
        Mock Start-PaseoDaemon { 7 }

        Install-PaseoApp -Confirm:$false

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like '*Could not restart*exit 7*' }
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { $Object -like 'Restarted*' }
    }

    It 'keeps the npm install and running daemon when the app switch would interrupt an agent' {
        Mock Invoke-PaseoCliJson {
            [pscustomobject]@{ ExitCode = 0; Data = @([pscustomobject]@{ status = 'running'; name = 'active' }) }
        } -ParameterFilter { $Arguments[0] -eq 'ls' }

        Install-PaseoApp -Confirm:$false

        Should -Invoke Invoke-PaseoCliJson -Times 0 -Exactly -ParameterFilter { $Arguments[1] -eq 'stop' }
        Should -Invoke Invoke-WingetPackage -Times 0 -Exactly
        Should -Invoke Remove-PaseoStartup -Times 0 -Exactly
        Should -Invoke npm -Times 0 -Exactly
        Should -Invoke Write-Host -ParameterFilter { $Object -like '*app switch deferred*busy*active*' }
    }

    It 'changes nothing when the daemon cannot be stopped' {
        Mock Invoke-PaseoCliJson { [pscustomobject]@{ ExitCode = 1; Data = $null; Text = '' } } -ParameterFilter { $Arguments[1] -eq 'stop' }

        Install-PaseoApp -Confirm:$false

        Should -Invoke Invoke-WingetPackage -Times 0 -Exactly
        Should -Invoke npm -Times 0 -Exactly
    }

    It 'replaces nothing while the npm daemon state is unknown' {
        Mock Get-PaseoInstallState { New-PaseoState @{ NpmVersion = '0.21.6'; NpmShim = 'C:\npm\paseo.cmd'; DaemonStateKnown = $false } }

        Install-PaseoApp -Confirm:$false

        Should -Invoke Invoke-WingetPackage -Times 0 -Exactly
        Should -Invoke npm -Times 0 -Exactly
        $script:cliCalls.Count | Should -Be 0
    }

    It 'does nothing when only the app is installed' {
        Mock Get-PaseoInstallState { New-PaseoState @{ AppInstalled = $true } }

        Install-PaseoApp -Confirm:$false

        Should -Invoke Invoke-WingetPackage -Times 0 -Exactly
        Should -Invoke npm -Times 0 -Exactly
    }

    It 'cleans up a leftover startup shortcut without reinstalling the app' {
        Mock Get-PaseoInstallState { New-PaseoState @{ AppInstalled = $true; StartupShortcutExists = $true } }

        Install-PaseoApp -Confirm:$false

        Should -Invoke Remove-PaseoStartup -Times 1 -Exactly
        Should -Invoke Invoke-WingetPackage -Times 0 -Exactly
        Should -Invoke npm -Times 0 -Exactly
    }

    It 'reports a startup cleanup failure without claiming removal' {
        Mock Remove-PaseoStartup { throw 'access denied' }

        Install-PaseoApp -Confirm:$false

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like '*Retry Remove-PaseoStartup*' }
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { $Object -like '*removed the Paseo daemon startup entry*' }
        Should -Invoke npm -Times 1 -Exactly
    }

    It 'leaves a daemon managed by the app running' {
        Mock Get-PaseoInstallState {
            New-PaseoState @{ NpmVersion = '0.21.6'; NpmShim = 'C:\npm\paseo.cmd'; DaemonRunning = $true; DaemonDesktopManaged = $true }
        }

        Install-PaseoApp -Confirm:$false

        $script:cliCalls.Count | Should -Be 0
    }

    It 'honors -WhatIf' {
        Install-PaseoApp -WhatIf

        Should -Invoke Invoke-WingetPackage -Times 0 -Exactly
        Should -Invoke npm -Times 0 -Exactly
        $script:cliCalls.Count | Should -Be 0
    }
}

Describe 'Invoke-PaseoPreUpgrade' {
    BeforeEach {
        $global:_DeferredNotes = $null
        $script:printed = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $script:printed.Add("$Object") }
        Mock Get-PaseoInstallState { New-PaseoState @{ NpmVersion = '0.21.6'; NpmShim = 'C:\npm\paseo.cmd'; DaemonRunning = $true } }
        $script:agentsJson = '[{"shortId":"a1","name":"idle one","status":"idle"}]'
        $script:stopExitCodes = [System.Collections.Generic.Queue[int]]::new()
        $script:stopError = ''
        $script:cliCalls = @()
        Mock Invoke-PaseoCliJson {
            $joined = $Arguments -join ' '
            $script:cliCalls += $joined
            if ($joined -like 'ls*') {
                $data = ('{"agents":' + $script:agentsJson + '}' | ConvertFrom-Json).agents
                return [pscustomobject]@{ ExitCode = 0; Data = $data; Text = $script:agentsJson }
            }
            if ($joined -eq 'terminal ls --all') {
                return [pscustomobject]@{ ExitCode = 0; Data = @(); Text = '[]' }
            }
            $code = if ($script:stopExitCodes.Count) { $script:stopExitCodes.Dequeue() } else { 0 }
            return [pscustomobject]@{ ExitCode = $code; Data = $null; Text = ''; ErrorText = $script:stopError }
        }
    }

    It 'stops the daemon, keeping terminals, when no agent is busy' {
        $result = Invoke-PaseoPreUpgrade

        $result.Proceed | Should -BeTrue
        $result.Restart | Should -BeTrue
        $script:cliCalls | Should -Be @('ls -g -a', 'daemon stop --keep-terminals')
    }

    It 'vetoes with a note while an agent is mid-turn' {
        $script:agentsJson = '[{"shortId":"a1","name":"busy one","status":"running"},{"shortId":"b2","name":"-","status":"idle"}]'

        $result = Invoke-PaseoPreUpgrade

        $result.Proceed | Should -BeFalse
        $script:cliCalls | Should -Be @('ls -g -a')
        ($script:printed | Where-Object { $_ -match '1 agent\(s\) busy \(busy one\)' }).Count | Should -Be 1
    }

    It 'vetoes a missing shim even if the second inventory no longer lists Paseo' {
        Mock Get-PaseoInstallState { New-PaseoState }

        (Invoke-PaseoPreUpgrade).Proceed | Should -BeFalse
        $script:cliCalls.Count | Should -Be 0
    }

    It 'does not stop for an unsafe agent response <Json>' -ForEach @(
        @{ Json = '{"error":"unavailable"}' }
        @{ Json = '[{"status":"idle"},{}]' }
        @{ Json = '[null]' }
        @{ Json = '[[{"status":"idle"}]]' }
        @{ Json = '[{"status":"unknown"}]' }
        @{ Json = '[{"shortId":"a1","status":"initializing"}]' }
    ) {
        $script:agentsJson = $Json

        (Invoke-PaseoPreUpgrade).Proceed | Should -BeFalse
        $script:cliCalls | Should -Be @('ls -g -a')
        $script:printed[-1] | Should -Match 'not updated'
    }

    It 'treats closed and errored agents as not busy' {
        $script:agentsJson = '[{"shortId":"a1","name":"old","status":"closed"},{"shortId":"b2","name":"bad","status":"error"}]'

        $result = Invoke-PaseoPreUpgrade

        $result.Proceed | Should -BeTrue
        $script:cliCalls | Should -Be @('ls -g -a', 'daemon stop --keep-terminals')
    }

    It 'proceeds when the daemon has no agents at all' {
        $script:agentsJson = '[]'

        (Invoke-PaseoPreUpgrade).Proceed | Should -BeTrue
    }

    It 'does not stop the daemon when the agent query fails even with an empty list on stdout' {
        Mock Invoke-PaseoCliJson {
            [pscustomobject]@{ ExitCode = 1; Data = @(); Text = '[]' }
        } -ParameterFilter { $Arguments[0] -eq 'ls' }

        (Invoke-PaseoPreUpgrade).Proceed | Should -BeFalse
        Should -Invoke Invoke-PaseoCliJson -Times 0 -Exactly -ParameterFilter { $Arguments[1] -eq 'stop' }
        $script:printed[-1] | Should -Match 'could not list agents.*exit 1'
    }

    It 'vetoes with a note when the daemon state is unknown' {
        Mock Get-PaseoInstallState { New-PaseoState @{ NpmVersion = '0.21.6'; NpmShim = 'C:\npm\paseo.cmd'; DaemonStateKnown = $false } }

        (Invoke-PaseoPreUpgrade).Proceed | Should -BeFalse
        $script:cliCalls.Count | Should -Be 0
        ($script:printed | Where-Object { $_ -match 'could not read the daemon status' }).Count | Should -Be 1
    }

    It 'falls back to a plain stop for an older <Component>' -ForEach @(
        @{ Component = 'daemon'; Diagnostic = '{"error":{"code":"TERMINALS_KEEP_UNSUPPORTED"}}' }
        @{ Component = 'CLI'; Diagnostic = "error: unknown option '--keep-terminals'" }
    ) {
        Mock Write-Warning {}
        $script:stopError = $Diagnostic
        $script:stopExitCodes.Enqueue(1)

        $result = Invoke-PaseoPreUpgrade

        $result.Proceed | Should -BeTrue
        $script:cliCalls | Should -Be @('ls -g -a', 'daemon stop --keep-terminals', 'terminal ls --all', 'daemon stop')
    }

    It 'defers a plain stop when the terminal list is <Reason>' -ForEach @(
        @{ Reason = 'nonempty'; Code = 0; Terminals = @([pscustomobject]@{ id = 'active' }) }
        @{ Reason = 'unreadable'; Code = 0; Terminals = $null }
        @{ Reason = 'from a failed command'; Code = 1; Terminals = @() }
    ) {
        $script:stopError = '{"error":{"code":"TERMINALS_KEEP_UNSUPPORTED"}}'
        $script:stopExitCodes.Enqueue(1)
        $script:terminalResult = [pscustomobject]@{ ExitCode = $Code; Data = $Terminals }
        Mock Invoke-PaseoCliJson { $script:terminalResult } -ParameterFilter { $Arguments[0] -eq 'terminal' }

        (Invoke-PaseoPreUpgrade).Proceed | Should -BeFalse

        $script:cliCalls | Should -Be @('ls -g -a', 'daemon stop --keep-terminals')
        $script:printed[-1] | Should -Match 'cannot keep terminals'
    }

    It 'does not risk closing terminals on a timeout' {
        $script:stopError = '{"error":{"code":"TIMEOUT"}}'
        $script:stopExitCodes.Enqueue(1)

        (Invoke-PaseoPreUpgrade).Proceed | Should -BeFalse
        $script:cliCalls | Should -Be @('ls -g -a', 'daemon stop --keep-terminals')
    }

    It 'vetoes when the daemon does not stop' {
        Mock Write-Warning {}
        $script:stopError = '{"error":{"code":"TERMINALS_KEEP_UNSUPPORTED"}}'
        $script:stopExitCodes.Enqueue(1)
        $script:stopExitCodes.Enqueue(1)

        (Invoke-PaseoPreUpgrade).Proceed | Should -BeFalse
    }

    It 'proceeds without touching a <Reason> daemon' -ForEach @(
        @{ Reason = 'stopped'; Running = $false; Managed = $false }
        @{ Reason = 'desktop-managed'; Running = $true; Managed = $true }
    ) {
        $script:daemon = New-PaseoState @{ NpmShim = 'C:\npm\paseo.cmd'; DaemonRunning = $Running; DaemonDesktopManaged = $Managed }
        Mock Get-PaseoInstallState { $script:daemon }

        $result = Invoke-PaseoPreUpgrade

        $result.Proceed | Should -BeTrue
        $result.Restart | Should -BeFalse
        $script:cliCalls.Count | Should -Be 0
    }
}

Describe 'Invoke-PaseoPostUpgrade' {
    BeforeEach {
        $global:_DeferredNotes = $null
        Mock Write-Host {}
        Mock Start-PaseoDaemon { 0 }
    }

    It 'starts the daemon the pre hook stopped' {
        Invoke-PaseoPostUpgrade -PreResult ([pscustomobject]@{ Restart = $true; Shim = 'C:\npm\paseo.cmd' })

        Should -Invoke Start-PaseoDaemon -Times 1 -Exactly -ParameterFilter { $Shim -eq 'C:\npm\paseo.cmd' }
    }

    It 'defers recovery instructions when the daemon fails to restart' {
        Mock Start-PaseoDaemon { 7 }

        Enter-DeferredNoteScope
        try {
            Invoke-PaseoPostUpgrade -PreResult ([pscustomobject]@{ Restart = $true; Shim = 'C:\npm\paseo.cmd' })
            Should -Invoke Write-Host -Times 0 -Exactly
        }
        finally { Exit-DeferredNoteScope }

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like '*exit 7*paseo daemon start*' }
    }

    It 'does nothing when nothing was stopped' {
        Invoke-PaseoPostUpgrade -PreResult ([pscustomobject]@{ Restart = $false; Shim = $null })

        Should -Invoke Start-PaseoDaemon -Times 0 -Exactly
    }
}
