Describe 'Install-HerdrApp' {
    BeforeAll {
        . (& "$PSScriptRoot\Get-TestProfileFunctions.ps1" -Name Install-HerdrApp,Get-HerdrAppHome)
        function Set-HerdrKeyBindings {}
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

        $null = [IO.Directory]::CreateDirectory($env:HERDR_APP_HOME)
        Mock Set-HerdrKeyBindings {}
        Mock Write-Warning {}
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
        Should -Invoke Set-HerdrKeyBindings -Times 0 -Exactly

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -eq 'Failed to install herdr-app (exit 1).' }
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { $Object -like 'herdr-app installed*' }
    }

    It 'does nothing when herdr-app already resolves' {
        Mock Get-Command { return [pscustomobject]@{ Name = 'herdr-app' } }

        Install-HerdrApp
        Should -Invoke Set-HerdrKeyBindings -Times 0 -Exactly

        Should -Invoke powershell -Times 0 -Exactly
    }

    It 'initializes settings before applying shortcuts' {
        Mock Set-HerdrKeyBindings {
            $settings = [IO.File]::ReadAllText("$env:HERDR_APP_HOME\settings.json") | ConvertFrom-Json
            $settings.telemetry | Should -BeFalse
        }
        Install-HerdrApp
        Should -Invoke Set-HerdrKeyBindings -Times 1 -Exactly
        Should -Invoke Write-Warning -Times 0 -Exactly
    }

    It 'keeps installation successful when shortcut setup fails' {
        Mock Set-HerdrKeyBindings { throw 'offline' }
        Install-HerdrApp
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -like '*offline*Set-HerdrKeyBindings*' }
        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -like 'herdr-app installed*' }
    }
}
