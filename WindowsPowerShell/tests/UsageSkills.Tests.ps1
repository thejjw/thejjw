Describe 'Offline usage queries' {
    BeforeAll {
        $skills = Join-Path $PSScriptRoot '..\..\ai-skills'
        $names = 'KIMI_CODE_PLAN_API_KEY', 'KIMI_CODE_BASE_URL', 'DEEPSEEK_API_KEY', 'MINIMAX_CODE_API_KEY', 'ZAI_API_KEY'
        $saved = @{}
        foreach ($name in $names) { $saved[$name] = [Environment]::GetEnvironmentVariable($name) }

        # Always bypass the local credential store, including for Antigravity.
        function Invoke-TestQuery($provider) {
            $scripts = Join-Path $skills "$provider-usage-query\scripts"
            if ($provider -eq 'agy') {
                & "$scripts\Get-Quota.ps1" -AccessToken fixture -Project example
            } else {
                & "$scripts\Get-Usage.ps1" -WarningAction SilentlyContinue 3>$null
            }
        }
    }
    BeforeEach {
        foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, 'fixture') }
        $env:KIMI_CODE_BASE_URL = $null
    }
    AfterEach {
        foreach ($name in $names) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    }

    It 'preserves the provider response for <provider>' -ForEach @(
        @{ provider = 'kimi'; json = '{"usage":{"limit":"20"}}' }
        @{ provider = 'minimax'; json = '{"model_remains":[]}' }
        @{ provider = 'deepseek'; json = '{"is_available":false,"balance_infos":[]}' }
        @{ provider = 'agy'; json = '{"groups":[{"buckets":[{"remainingFraction":0}]}]}' }
    ) {
        Mock Invoke-RestMethod { $json | ConvertFrom-Json }
        (Invoke-TestQuery $provider | ConvertFrom-Json | ConvertTo-Json -Depth 10 -Compress) | Should -Be $json
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter {
            $Headers.Authorization -eq 'Bearer fixture' -and $MaximumRedirection -eq 0
        }
    }
    It 'normalizes Kimi paths under the trusted origin' {
        $env:KIMI_CODE_BASE_URL = 'https://api.kimi.com/custom///'
        Mock Invoke-RestMethod { @{ limits = @() } }
        Invoke-TestQuery kimi | Out-Null
        Should -Invoke Invoke-RestMethod -Times 1 -ParameterFilter { $Uri -eq 'https://api.kimi.com/custom/usages' }
    }
    It 'rejects untrusted Kimi origins before sending a request' {
        $env:KIMI_CODE_BASE_URL = 'https://api.kimi.com.example.invalid'
        Mock Invoke-RestMethod { throw 'unexpected request' }
        { Invoke-TestQuery kimi } | Should -Throw '*HTTPS base URL*'
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }
    It 'retains weekly limits, reset times and new provider fields' {
        Mock Invoke-RestMethod {
            @{ data = @{ limits = @(@{ type = 'TOKENS_LIMIT'; window = 'weekly'; nextResetTime = 1234; usage = 5 }) } }
        }
        $result = Invoke-TestQuery z-ai | ConvertFrom-Json
        $quota = $result.'quota/limit'.limits[0]
        $quota.type | Should -Be 'TOKENS_LIMIT'
        $quota.window | Should -Be 'weekly'
        $quota.nextResetTime | Should -Be 1234
        $quota.usage | Should -Be 5
        Should -Invoke Invoke-RestMethod -Times 2 -Exactly -ParameterFilter { $Uri -match 'startTime=.+&endTime=.+' }
    }
    It 'fails on authentication errors for <_>' -ForEach 'kimi', 'minimax', 'deepseek', 'agy', 'z-ai' {
        $provider = $_
        Mock Invoke-RestMethod { throw '401 Unauthorized' }
        { Invoke-TestQuery $provider } | Should -Throw
    }
    It 'rejects unexpected schemas for <_>' -ForEach 'kimi', 'minimax', 'deepseek', 'agy', 'z-ai' {
        $provider = $_
        Mock Invoke-RestMethod { @{ changed = 1 } }
        { Invoke-TestQuery $provider } | Should -Throw
    }
}
