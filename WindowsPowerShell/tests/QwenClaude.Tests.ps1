Describe 'Qwen Claude Code profiles' {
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

        foreach ($functionName in @('claudeq', 'claudeqd', 'claudeq2', 'claudeq2d')) {
            $functionAst = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                    $node.Name -eq $functionName
            }, $true)
            if (-not $functionAst) { throw "Could not find $functionName in the profile." }

            . ([scriptblock]::Create($functionAst.Extent.Text))
        }

        # Capture the child environment without reading credentials or running setup.
        $_ProfileHelpers = New-Module -AsCustomObject -ScriptBlock {
            function GetAiApiKey { 'test-key' }
            function SaveProcessEnvVars($names) {
                $saved = @{}
                foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }
                $saved
            }
            function RestoreProcessEnvVars($saved) {
                foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
            }
        }
        function Install-GlobalClaudeMd {}
        function Install-ClaudeGlobalSettings {}
        function claude {
            [pscustomobject]@{
                Model = $env:ANTHROPIC_MODEL
                Fable = $env:ANTHROPIC_DEFAULT_FABLE_MODEL
                Opus = $env:ANTHROPIC_DEFAULT_OPUS_MODEL
                Sonnet = $env:ANTHROPIC_DEFAULT_SONNET_MODEL
                Haiku = $env:ANTHROPIC_DEFAULT_HAIKU_MODEL
                Subagent = $env:CLAUDE_CODE_SUBAGENT_MODEL
                Effort = $env:CLAUDE_CODE_EFFORT_LEVEL
                Arguments = $args
            }
        }
    }

    It 'routes <Launcher> to Qwen 4' -ForEach @(
        @{ Launcher = 'claudeq';   Model = 'qwen4-35b-a3b[1m]' }
        @{ Launcher = 'claudeqd';  Model = 'qwen4-35b-a3b[1m]' }
        @{ Launcher = 'claudeq2';  Model = 'qwen4-max[1m]' }
        @{ Launcher = 'claudeq2d'; Model = 'qwen4-max[1m]' }
    ) {
        $launch = & $Launcher 'two words'
        $launch.Model | Should -BeExactly $Model
        $launch.Fable | Should -BeExactly 'qwen4-max[1m]'
        $launch.Opus | Should -BeExactly 'qwen4-max[1m]'
        $launch.Sonnet | Should -BeExactly 'qwen4-35b-a3b[1m]'
        $launch.Haiku | Should -BeExactly 'qwen4-35b-a3b'
        $launch.Subagent | Should -BeExactly 'qwen4-35b-a3b'
        $launch.Effort | Should -BeExactly 'xhigh'
        $launch.Arguments[0] | Should -BeExactly 'two words'
        ($launch.Arguments -contains '--dangerously-skip-permissions') | Should -Be ($Launcher.EndsWith('d'))
    }
}
