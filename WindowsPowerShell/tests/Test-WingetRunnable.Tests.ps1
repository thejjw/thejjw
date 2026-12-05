Describe 'Test-WingetRunnable' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "Profile parse errors: $errors" }
        $definition = $ast.Find({ param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Test-WingetRunnable'
        }, $true)
        if (-not $definition) { throw 'Missing function: Test-WingetRunnable' }
        . ([scriptblock]::Create($definition.Extent.Text))

        # A harmless console exe stands in for winget so the tests never launch the real one.
        $script:healthyExe = Join-Path $env:SystemRoot 'System32\whoami.exe'
        # A copy the current user may not execute reproduces the Access is denied launch failure.
        $script:deniedExe = Join-Path $TestDrive 'denied-winget.exe'
        Copy-Item $script:healthyExe $script:deniedExe
        $null = icacls $script:deniedExe /deny "$($env:USERNAME):(X)"
    }

    AfterAll {
        $null = icacls $script:deniedExe /remove:d "$($env:USERNAME)"
    }

    BeforeEach {
        $script:repairCalls = 0
        $script:savedExitCode = $global:LASTEXITCODE
        Mock Write-Warning {}
        # Guards the real repair: tests must never stop a live winget server.
        Mock Stop-Process { throw 'Unexpected Stop-Process' }
    }

    AfterEach {
        $global:LASTEXITCODE = $script:savedExitCode
    }

    It 'returns true for a launchable executable without touching LASTEXITCODE' {
        $global:LASTEXITCODE = 42
        Test-WingetRunnable -WingetPath $script:healthyExe -RepairAction { $script:repairCalls++; $true } | Should -BeTrue
        $global:LASTEXITCODE | Should -Be 42
        $script:repairCalls | Should -Be 0
        Should -Invoke Write-Warning -Times 0 -Exactly
    }

    It 'runs the repair once on Access is denied and reports a persistent failure' {
        Test-WingetRunnable -WingetPath $script:deniedExe -RepairAction { $script:repairCalls++; $true } | Should -BeFalse
        $script:repairCalls | Should -Be 1
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -like '*still fails to start*' }
    }

    It 'skips the retry when the repair cannot be applied' {
        Test-WingetRunnable -WingetPath $script:deniedExe -RepairAction { $script:repairCalls++; $false } | Should -BeFalse
        $script:repairCalls | Should -Be 1
        Should -Invoke Write-Warning -Times 0 -Exactly -ParameterFilter { $Message -like '*still fails to start*' }
    }

    It 'does not repair a missing executable' {
        Test-WingetRunnable -WingetPath (Join-Path $TestDrive 'missing.exe') -RepairAction { $script:repairCalls++; $true } | Should -BeFalse
        $script:repairCalls | Should -Be 0
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -like '*launch error 2*' }
    }

    It 'treats a probe that outlives the timeout as not runnable without repairing' {
        # A script that ignores its arguments and runs for about two seconds.
        $slowCmd = Join-Path $TestDrive 'slow-winget.cmd'
        Set-Content -LiteralPath $slowCmd -Value '@ping -n 3 127.0.0.1 >nul' -Encoding Ascii
        Test-WingetRunnable -WingetPath $slowCmd -TimeoutMs 200 -RepairAction { $script:repairCalls++; $true } | Should -BeFalse
        $script:repairCalls | Should -Be 0
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -like '*timed out*' }
    }
}
