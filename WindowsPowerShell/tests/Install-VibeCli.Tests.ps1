BeforeAll {
    . (& "$PSScriptRoot\Get-TestProfileFunctions.ps1" -Name @('Install-VibeSettings', 'Install-VibeCli'))

    # Persistent environment writes and uv are mocked; the stubs only give Mock a target.
    function Set-UserEnvironmentValue { param([string]$Name, [string]$Value) }
    function Add-UserPathEntry { param([string]$Path) }
    function uv { param([Parameter(ValueFromRemainingArguments = $true)][object[]]$ArgumentList) }
    $script:originalVibeHome = $env:VIBE_HOME
    $script:userPathBefore = [Environment]::GetEnvironmentVariable('Path', 'User')
}

AfterAll {
    $env:VIBE_HOME = $script:originalVibeHome
    [Environment]::GetEnvironmentVariable('Path', 'User') | Should -BeExactly $script:userPathBefore
}

Describe 'Install-VibeSettings' {
    BeforeEach {
        $env:VIBE_HOME = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:config = Join-Path $env:VIBE_HOME 'config.toml'
        $script:sentinel = Join-Path $env:VIBE_HOME '.config_setup_done_v2'
        $script:utf8 = [Text.UTF8Encoding]::new($false)
        Mock Set-UserEnvironmentValue {}
        Mock Write-Host {}
    }

    It 'applies the SSH workaround even when telemetry was already configured' {
        $null = New-Item -ItemType File -Path $script:sentinel -Force
        Install-VibeSettings

        Should -Invoke Set-UserEnvironmentValue -Times 1 -Exactly -ParameterFilter {
            $Name -eq 'VIBE_TOKEN_STORE' -and $Value -eq 'file'
        }
        Should -Invoke Write-Host -ParameterFilter { $Object -like '*SSH*unencrypted*' }
        Test-Path -LiteralPath $script:config | Should -BeFalse
    }

    It 'creates the config with telemetry and commit attribution off' {
        Install-VibeSettings

        [IO.File]::ReadAllText($script:config) | Should -BeExactly "enable_telemetry = false`ninclude_commit_signature = false`n"
        Test-Path -LiteralPath $script:sentinel | Should -BeTrue
    }

    It 'upgrades telemetry-only installs and keeps nested keys, CRLF and BOMless non-ASCII text' {
        $null = New-Item -ItemType File -Path (Join-Path $env:VIBE_HOME '.config_setup_done') -Force
        $label = [string][char]0xD55C + [char]0x00E9
        $before = @("# $label", '"enable_telemetry" = true', '"include_commit_signature" = true', 'theme = "auto"', '', '[[models]]', 'name = "x"', '[tools.mine]', 'enable_telemetry = true', 'include_commit_signature = true', '') -join "`r`n"
        [IO.File]::WriteAllText($script:config, $before, $script:utf8)

        Install-VibeSettings

        $expected = @('enable_telemetry = false', 'include_commit_signature = false', "# $label", 'theme = "auto"', '', '[[models]]', 'name = "x"', '[tools.mine]', 'enable_telemetry = true', 'include_commit_signature = true', '') -join "`r`n"
        [IO.File]::ReadAllText($script:config) | Should -BeExactly $expected
        [IO.File]::ReadAllBytes($script:config)[0] | Should -Be ([byte][char]'e')
    }

    It 'skips after setup unless -Force is given, without duplicating the key' {
        Install-VibeSettings
        [IO.File]::WriteAllText($script:config, "enable_telemetry = true`n", $script:utf8)

        Install-VibeSettings
        [IO.File]::ReadAllText($script:config) | Should -BeExactly "enable_telemetry = true`n"

        Install-VibeSettings -Force
        [IO.File]::ReadAllText($script:config) | Should -BeExactly "enable_telemetry = false`ninclude_commit_signature = false`n"
    }
}

Describe 'Install-VibeCli' {
    BeforeEach {
        $script:available = @('uv')
        $script:installExit = 0
        $script:dirExit = 0
        $script:calls = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host {}
        Mock Write-Warning {}
        Mock Get-Command { if ($Name -in $script:available) { [pscustomobject]@{ Name = $Name } } }
        Mock Add-UserPathEntry { $script:calls.Add("path:$Path"); $true }
        Mock Install-VibeSettings { $script:calls.Add('settings') }
        Mock uv {
            $script:calls.Add("uv $($ArgumentList -join ' ')")
            if ($ArgumentList[1] -eq 'install') { $global:LASTEXITCODE = $script:installExit; return }
            $global:LASTEXITCODE = $script:dirExit
            'C:\uv-bin'
        }
    }

    It 'installs with uv, registers the tool directory, then applies settings' {
        Install-VibeCli

        $script:calls | Should -Be @('uv tool install --python 3.14 mistral-vibe', 'uv tool dir --bin', 'path:C:\uv-bin', 'settings')
    }

    It 'only applies settings when vibe is already installed' {
        $script:available = @('vibe', 'uv')
        Install-VibeCli
        $script:calls | Should -Be @('settings')
    }

    It 'warns and changes nothing when uv is missing' {
        $script:available = @()
        Install-VibeCli
        $script:calls | Should -BeNullOrEmpty
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -like 'uv not found*' }
    }

    It 'skips settings when the install fails' {
        $script:installExit = 2
        Install-VibeCli
        $script:calls | Should -Be @('uv tool install --python 3.14 mistral-vibe')
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -like '*uv exit code 2*' }
    }

    It 'leaves PATH alone when the tool directory lookup fails' {
        $script:dirExit = 1
        Install-VibeCli
        Should -Invoke Add-UserPathEntry -Times 0 -Exactly
        $script:calls[-1] | Should -Be 'settings'
    }
}
