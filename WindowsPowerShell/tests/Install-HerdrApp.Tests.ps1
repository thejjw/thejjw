Describe 'Install-HerdrApp' {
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

        $functionAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Install-HerdrApp'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Install-HerdrApp from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))

        # Persistent PATH writes are mocked in every test; this stub only gives Mock a target.
        function Add-UserPathEntry { param([string]$Path) }
        # tests/AGENTS.md: the persistent User PATH must be unchanged after these tests.
        $script:userPathBefore = [Environment]::GetEnvironmentVariable('Path', 'User')
        # Keep any settings write inside TestDrive should a regression reach that step.
        $script:originalHerdrHome = $env:HERDR_APP_HOME
        $env:HERDR_APP_HOME = Join-Path $TestDrive 'herdr-app'
    }

    AfterAll {
        $env:HERDR_APP_HOME = $script:originalHerdrHome
    }

    AfterEach {
        [Environment]::GetEnvironmentVariable('Path', 'User') | Should -Be $script:userPathBefore
    }

    BeforeEach {
        $script:_AiToolsInternal = @{ Urls = @{ HerdrApp = 'https://example.invalid/install.ps1' } }

        Mock Write-Host {}
        Mock Get-Command { return $null }
        Mock Add-UserPathEntry { return $true }
        Mock New-Item {}
        Mock Test-Path { return $false }
        Mock powershell { $global:LASTEXITCODE = 0 }
    }

    It 'reports a failed installer exit code and stops' {
        Mock powershell { $global:LASTEXITCODE = 1 }

        Install-HerdrApp

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -eq 'Failed to install herdr-app (exit 1).' }
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { $Object -like 'herdr-app installed*' }
    }

    It 'does nothing when herdr-app already resolves' {
        Mock Get-Command { return [pscustomobject]@{ Name = 'herdr-app' } }

        Install-HerdrApp

        Should -Invoke powershell -Times 0 -Exactly
    }
}
