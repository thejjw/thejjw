Describe 'Install-ClaudeGlobalSettings' {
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
                $node.Name -eq 'Install-ClaudeGlobalSettings'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Install-ClaudeGlobalSettings from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    BeforeEach {
        $script:claudeDir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:settingsJson = Join-Path $script:claudeDir 'settings.json'
        $script:sentinel = Join-Path $script:claudeDir '.config_setup_done'
        $null = New-Item -ItemType Directory -Path $script:claudeDir -Force
        $script:_AiToolsInternal = @{ Urls = @{ CcStatusline = 'https://example.invalid/cc_statusline.sh' } }

        Mock Join-Path {
            if ($Path -eq $HOME -and $ChildPath -eq '.claude') {
                return $script:claudeDir
            }
            return [IO.Path]::Combine($Path, $ChildPath)
        }
        Mock Invoke-RestMethod {
            [IO.File]::WriteAllText($OutFile, '#!/bin/sh', [Text.Encoding]::ASCII)
        }
        Mock Write-Host {}
        Mock Write-Warning {}
    }

    It 'preserves existing env keys while setting CLAUDE_CODE_USE_POWERSHELL_TOOL and attribution' {
        $existing = @{
            env = @{
                CUSTOM_KEY = 'keep'
            }
        } | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($script:settingsJson, $existing, [Text.UTF8Encoding]::new($false))

        Install-ClaudeGlobalSettings -Force

        $settings = [IO.File]::ReadAllText($script:settingsJson) | ConvertFrom-Json
        $settings.env.CUSTOM_KEY | Should -BeExactly 'keep'
        $settings.env.CLAUDE_CODE_USE_POWERSHELL_TOOL | Should -BeExactly '1'
        $settings.attribution.commit | Should -BeExactly ''
        $settings.attribution.pr | Should -BeExactly ''
        $settings.attribution.sessionUrl | Should -BeFalse
        Test-Path -LiteralPath $script:sentinel | Should -BeTrue
    }

    It 'refuses to overwrite when existing env is not a JSON object' {
        [IO.File]::WriteAllText($script:settingsJson, '{"env":"invalid"}', [Text.UTF8Encoding]::new($false))
        $before = [IO.File]::ReadAllText($script:settingsJson)

        Install-ClaudeGlobalSettings -Force

        [IO.File]::ReadAllText($script:settingsJson) | Should -BeExactly $before
        Test-Path -LiteralPath $script:sentinel | Should -BeFalse
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter {
            $Message -eq 'claude: env must be a JSON object; settings were not changed.'
        }
    }

    It 'preserves BOMless UTF-8 non-ASCII characters and writes BOMless UTF-8' {
        $label = [string]([char]0xD55C) + [char]0xAE00 + '-' + [char]0x00E9
        $existing = @{
            note = $label
            env  = @{ GREETING = $label }
        } | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($script:settingsJson, $existing, [Text.UTF8Encoding]::new($false))

        Install-ClaudeGlobalSettings -Force

        $bytes = [IO.File]::ReadAllBytes($script:settingsJson)
        @($bytes | Select-Object -First 3) | Should -Not -Be @(0xEF, 0xBB, 0xBF)
        $settings = [IO.File]::ReadAllText($script:settingsJson) | ConvertFrom-Json
        ($settings.note -ceq $label) | Should -BeTrue
        ($settings.env.GREETING -ceq $label) | Should -BeTrue
        $settings.env.CLAUDE_CODE_USE_POWERSHELL_TOOL | Should -BeExactly '1'
    }

    It 'skips when sentinel exists without Force' {
        [IO.File]::WriteAllText($script:settingsJson, '{"model":"keep-me"}', [Text.UTF8Encoding]::new($false))
        $null = New-Item -ItemType File -Path $script:sentinel -Force
        $before = [IO.File]::ReadAllText($script:settingsJson)

        Install-ClaudeGlobalSettings

        [IO.File]::ReadAllText($script:settingsJson) | Should -BeExactly $before
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }

    It 'respects WhatIf without downloading or writing files' {
        Install-ClaudeGlobalSettings -WhatIf

        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
        Test-Path -LiteralPath $script:settingsJson | Should -BeFalse
        Test-Path -LiteralPath $script:sentinel | Should -BeFalse
    }
}
