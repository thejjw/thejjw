Describe 'Install-QwenSettings' {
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
                $node.Name -eq 'Install-QwenSettings'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Install-QwenSettings from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    BeforeEach {
        $script:qwenDir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:settingsJson = Join-Path $script:qwenDir 'settings.json'
        $script:sentinel = Join-Path $script:qwenDir '.config_setup_done'
        $null = New-Item -ItemType Directory -Path $script:qwenDir -Force

        Mock Join-Path {
            if ($Path -eq $HOME -and $ChildPath -eq '.qwen') {
                return $script:qwenDir
            }
            return [IO.Path]::Combine($Path, $ChildPath)
        }
        Mock Write-Host {}
    }

    It 'configures privacy defaults while preserving unrelated keys and BOMless UTF-8 non-ASCII text' {
        $label = [string]([char]0xD55C) + [char]0xAE00 + '-' + [char]0x00E9
        $existing = @{
            note    = $label
            privacy = @{ existing = $true }
        } | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($script:settingsJson, $existing, [Text.UTF8Encoding]::new($false))

        Install-QwenSettings -Force

        $bytes = [IO.File]::ReadAllBytes($script:settingsJson)
        @($bytes | Select-Object -First 3) | Should -Not -Be @(0xEF, 0xBB, 0xBF)
        $settings = [IO.File]::ReadAllText($script:settingsJson) | ConvertFrom-Json
        ($settings.note -ceq $label) | Should -BeTrue
        $settings.privacy.existing | Should -BeTrue
        $settings.privacy.usageStatisticsEnabled | Should -BeFalse
        $settings.ui.enableUserFeedback | Should -BeFalse
        $settings.telemetry.enabled | Should -BeFalse
        Test-Path -LiteralPath $script:sentinel | Should -BeTrue
    }

    It 'skips when sentinel exists without Force' {
        [IO.File]::WriteAllText($script:settingsJson, '{"keep":true}', [Text.UTF8Encoding]::new($false))
        $null = New-Item -ItemType File -Path $script:sentinel -Force
        $before = [IO.File]::ReadAllText($script:settingsJson)

        Install-QwenSettings

        [IO.File]::ReadAllText($script:settingsJson) | Should -BeExactly $before
    }

    It 'respects WhatIf without creating settings or sentinel' {
        Install-QwenSettings -WhatIf

        Test-Path -LiteralPath $script:settingsJson | Should -BeFalse
        Test-Path -LiteralPath $script:sentinel | Should -BeFalse
    }

    It 'throws clearly on malformed JSON or non-object root' {
        [IO.File]::WriteAllText($script:settingsJson, '{not-json', [Text.UTF8Encoding]::new($false))
        { Install-QwenSettings -Force } | Should -Throw '*unable to parse settings file*'

        [IO.File]::WriteAllText($script:settingsJson, '["array"]', [Text.UTF8Encoding]::new($false))
        { Install-QwenSettings -Force } | Should -Throw '*must contain a JSON object*'
    }
}
