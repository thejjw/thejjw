Describe 'CoralBricks subscription launchers' {
    BeforeAll {
        $path = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $tokens = $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

        # Load only the shared helpers and launchers, not profile startup code.
        $nodes = $ast.FindAll({
            param($node)
            ($node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -in '$_ProfileHelpers', '$_DshInternal') -or
            ($node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -in 'Get-CoralBricksLaunchKey', 'Invoke-CoralBricksDsh', 'dshcb', 'dshcba',
                    'Invoke-CoralBricksClaude', 'claudecb', 'claudecbd', 'claudecba', 'claudecbad')
        }, $true)
        foreach ($node in $nodes) { . ([scriptblock]::Create($node.Extent.Text)) }

        $_ProfileHelpers | Add-Member ScriptMethod GetAiApiKey {
            param($Name)
            if ($Name -ne 'CORAL_SUBSCRIPTION_KEY') { throw 'Unexpected credential' }
            return $env:CORAL_SUBSCRIPTION_KEY
        } -Force
        function Install-GlobalClaudeMd {}
        function Install-ClaudeGlobalSettings {}
        function Read-Host {
            param($Prompt, [switch]$AsSecureString)
            if (-not $AsSecureString) { throw 'Insecure prompt' }
            return $script:secret
        }
        function dsh {
            $script:forwarded = @($args)
            $script:patch = $args[2]
            $script:yaml = [IO.File]::ReadAllText($script:patch)
            $script:reference = [regex]::Match($script:yaml, 'apiKeyEnv: (\w+)').Groups[1].Value
            $script:launch = [Environment]::GetEnvironmentVariable($script:reference)
            if ($script:failLaunch) { throw 'DSH failed' }
        }
        function claude {
            $script:launch = $_ProfileHelpers.SaveProcessEnvVars($script:names)
            $script:forwarded = @($args)
            if ($script:failLaunch) { throw 'Claude failed' }
        }
        $script:slots = @('ANTHROPIC_MODEL', 'ANTHROPIC_SMALL_FAST_MODEL', 'ANTHROPIC_DEFAULT_FABLE_MODEL',
            'ANTHROPIC_DEFAULT_OPUS_MODEL', 'ANTHROPIC_DEFAULT_SONNET_MODEL', 'ANTHROPIC_DEFAULT_HAIKU_MODEL',
            'CLAUDE_CODE_SUBAGENT_MODEL')
        $script:names = $script:slots + @('ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_API_KEY',
            'CLAUDE_CODE_MAX_CONTEXT_TOKENS', 'CLAUDE_CODE_AUTO_COMPACT_WINDOW', 'CLAUDE_CODE_USE_POWERSHELL_TOOL',
            'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'CLAUDE_CODE_EFFORT_LEVEL', 'CORAL_SUBSCRIPTION_KEY')
    }

    BeforeEach {
        $script:original = $_ProfileHelpers.SaveProcessEnvVars($script:names)
        $env:CORAL_SUBSCRIPTION_KEY = 'stored'
        $env:ANTHROPIC_API_KEY = 'other-provider'
        $env:ANTHROPIC_AUTH_TOKEN = 'previous'
        $env:ANTHROPIC_MODEL = $null
        $env:CLAUDE_CODE_EFFORT_LEVEL = 'low'
        $script:before = $_ProfileHelpers.SaveProcessEnvVars($script:names)
        $script:launch = $script:secret = $null
        $script:failLaunch = $false
    }

    AfterEach {
        try {
            foreach ($name in $script:names) {
                [Environment]::GetEnvironmentVariable($name) | Should -Be $script:before[$name]
            }
        }
        finally { $_ProfileHelpers.RestoreProcessEnvVars($script:original) }
    }

    It 'routes <command> to CoralBricks for new DSH sessions' -ForEach @(
        @{ command = 'dshcb'; model = 'deepseek-v4.1-flash-value' }
        @{ command = 'dshcba'; model = 'deepseek-v4.1-flash-abliterated-value' }
    ) {
        & $command --no-open --port 3100
        $script:launch | Should -Be 'stored'
        ($script:forwarded -join '|') | Should -Be "web|--patch|$script:patch|--no-open|--port|3100"
        $script:yaml | Should -Match 'api: anthropic-messages'
        $script:yaml | Should -Match 'baseURL: https://inference\.coralbricks\.ai'
        $script:yaml | Should -Match 'contextWindow: 1048576'
        $script:yaml | Should -Match "id: $([regex]::Escape($model))\s"
        $script:yaml | Should -Match "provider: coralbricks\s+model: $([regex]::Escape($model))$"
        $script:yaml | Should -Not -Match 'stored'
        Test-Path -LiteralPath $script:patch | Should -BeFalse
        [Environment]::GetEnvironmentVariable($script:reference) | Should -BeNullOrEmpty
    }

    It 'cleans up a one-time DSH key and patch after a failed headless task' {
        $script:secret = ConvertTo-SecureString 'temporary' -AsPlainText -Force
        $script:failLaunch = $true
        { dshcba -CustomKey headless 'two words' } | Should -Throw '*DSH failed*'
        $script:launch | Should -Be 'temporary'
        $script:yaml | Should -Not -Match 'temporary'
        ($script:forwarded -join '|') | Should -Be "headless|--patch|$script:patch|two words"
        Test-Path -LiteralPath $script:patch | Should -BeFalse
        [Environment]::GetEnvironmentVariable($script:reference) | Should -BeNullOrEmpty
    }

    It 'does not start DSH with a blank custom key' {
        $script:secret = [System.Security.SecureString]::new()
        dshcb -CustomKey
        $script:launch | Should -BeNullOrEmpty
    }

    It 'routes <command> and forwards Claude flags' -ForEach @(
        @{ command = 'claudecb'; model = 'deepseek-v4.1-flash-value'; skip = $false }
        @{ command = 'claudecbd'; model = 'deepseek-v4.1-flash-value'; skip = $true }
        @{ command = 'claudecba'; model = 'deepseek-v4.1-flash-abliterated-value'; skip = $false }
        @{ command = 'claudecbad'; model = 'deepseek-v4.1-flash-abliterated-value'; skip = $true }
    ) {
        & $command -c -p 'two words'
        foreach ($slot in $script:slots) { $script:launch[$slot] | Should -Be $model }
        $script:launch.ANTHROPIC_BASE_URL | Should -Be 'https://inference.coralbricks.ai'
        $script:launch.ANTHROPIC_AUTH_TOKEN | Should -Be 'stored'
        $script:launch.ANTHROPIC_API_KEY | Should -BeNullOrEmpty
        $script:launch.CLAUDE_CODE_EFFORT_LEVEL | Should -BeExactly 'max'
        $script:launch.CLAUDE_CODE_MAX_CONTEXT_TOKENS | Should -Be '1048576'
        $script:launch.CLAUDE_CODE_AUTO_COMPACT_WINDOW | Should -Be '786432'
        $script:launch.CLAUDE_CODE_USE_POWERSHELL_TOOL | Should -Be '1'
        $script:launch.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC | Should -Be '1'
        $expected = @('-c', '-p', 'two words')
        if ($skip) { $expected += '--dangerously-skip-permissions' }
        ($script:forwarded -join '|') | Should -Be ($expected -join '|')
    }

    It 'uses a secure one-time key and preserves literal arguments after --' {
        $script:secret = ConvertTo-SecureString 'temporary' -AsPlainText -Force
        claudecbad -CustomKey --resume '--' '-CustomKey'
        $script:launch.ANTHROPIC_AUTH_TOKEN | Should -Be 'temporary'
        $script:launch.CORAL_SUBSCRIPTION_KEY | Should -Be 'stored'
        ($script:forwarded -join '|') | Should -Be '--resume|--dangerously-skip-permissions|--|-CustomKey'
    }

    It 'does not fall back to the stored key on empty input' {
        $script:secret = [System.Security.SecureString]::new()
        claudecba -CustomKey
        $script:launch | Should -BeNullOrEmpty
    }

    It 'does not launch without a subscription key' {
        $env:CORAL_SUBSCRIPTION_KEY = $script:before.CORAL_SUBSCRIPTION_KEY = $null
        claudecb
        $script:launch | Should -BeNullOrEmpty
    }

    It 'restores credentials and routing even when Claude fails' {
        $script:failLaunch = $true
        { claudecb } | Should -Throw '*Claude failed*'
    }
}
