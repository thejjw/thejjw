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
                $node.Left.Extent.Text -eq '$_ProfileHelpers') -or
            ($node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -in 'Invoke-CoralBricksClaude', 'claudecb', 'claudecbd', 'claudecba', 'claudecbad')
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
            'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'CORAL_SUBSCRIPTION_KEY')
    }

    BeforeEach {
        $script:original = $_ProfileHelpers.SaveProcessEnvVars($script:names)
        $env:CORAL_SUBSCRIPTION_KEY = 'stored'
        $env:ANTHROPIC_API_KEY = 'other-provider'
        $env:ANTHROPIC_AUTH_TOKEN = 'previous'
        $env:ANTHROPIC_MODEL = $null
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
