Describe 'Install-DshSettings' -Skip:(-not (Get-Command dsh -ErrorAction SilentlyContinue)) {
    BeforeAll {
        $path = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $tokens = $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        if ($errors) { throw ($errors -join '; ') }
        $nodes = $ast.FindAll({
            param($node)
            ($node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_DshInternal') -or
            ($node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Install-DshSettings')
        }, $true)
        foreach ($node in $nodes) { . ([scriptblock]::Create($node.Extent.Text)) }
        $script:previousHome = $env:DSH_HOME
    }
    BeforeEach {
        $env:DSH_HOME = Join-Path $TestDrive ('isolated home ' + [guid]::NewGuid())
        $script:web = Join-Path $env:DSH_HOME 'profiles\web\cordis.patch.yml'
    }
    AfterEach { $env:DSH_HOME = $previousHome }

    It 'composes both profiles on first launch without choosing a default' {
        Install-DshSettings
        foreach ($app in 'web', 'headless') {
            $dump = (dsh $app --dump-config) -join "`n"
            $LASTEXITCODE | Should -Be 0
            $dump | Should -Match 'id: session-log-deepseek[\s\S]*?enabled: false'
            $dump | Should -Match 'apiKeyEnv: CORAL_SUBSCRIPTION_KEY'
            $dump | Should -Match 'baseURL: https://inference\.coralbricks\.ai'
            $dump | Should -Match 'deepseek-v4\.1-flash-value'
            $dump | Should -Match 'deepseek-v4\.1-flash-abliterated-value'
            $patch = Join-Path $env:DSH_HOME "profiles\$app\cordis.patch.yml"
            $yaml = Join-Path (npm root -g) '@deepseek-ai\dsh\node_modules\yaml'
            $providers = node -e @'
const rows = require(process.argv[1]).parse(require('node:fs').readFileSync(process.argv[2], 'utf8'))
console.log(JSON.stringify(rows.find(row => row.id === 'llm-pi-ai').config.providers))
'@ $yaml $patch | ConvertFrom-Json
            $providers.'opencode-go'.api | Should -Be 'anthropic-messages'
            $providers.'opencode-go'.baseURL | Should -Be 'https://opencode.ai/inference/go/anthropic'
            $providers.'opencode-go'.apiKeyEnv | Should -Be 'OPENCODE_GO_API_KEY'
            $providers.'opencode-go'.models[0].id | Should -BeExactly 'deepseek-v4.1-flash'
            $providers.'alibaba-token-plan'.api | Should -Be 'anthropic-messages'
            $providers.'alibaba-token-plan'.baseURL | Should -Be 'https://token-plan.maas.qwencloudapi.com/apps/anthropic'
            $providers.'alibaba-token-plan'.apiKeyEnv | Should -Be 'QWEN_TOKEN_PLAN_API_KEY'
            $providers.'alibaba-token-plan'.models[0].id | Should -BeExactly 'deepseek-v4.1-flash'
            $providers.'minimax-code'.apiKeyEnv | Should -Be 'MINIMAX_CODE_API_KEY'
            $providers.'minimax-code'.models[0].id | Should -BeExactly 'DeepSeek-Flash'
            [IO.File]::ReadAllText($patch) | Should -Not -Match 'agent-default-model'
        }
    }

    It 'preserves other providers, extra models and a user default across forced updates' {
        $null = New-Item -ItemType Directory -Path (Split-Path $web) -Force
        [IO.File]::WriteAllText($web, @'
- id: agent-default-model
  config: { provider: custom, model: original }
- id: llm-pi-ai
  config:
    providers:
      custom: { baseURL: https://example.org }
      coralbricks:
        models:
          - id: extra
- id: session-log-deepseek
  config:
    enabled: true
    maxBytes: 4096
'@)
        Install-DshSettings
        $text = [IO.File]::ReadAllText($web)
        $text | Should -Match 'enabled: false'
        [IO.File]::WriteAllText($web, $text.Replace('enabled: false', 'enabled: true'))
        Install-DshSettings
        [IO.File]::ReadAllText($web) | Should -Match 'enabled: true'
        Install-DshSettings -Force
        $text = [IO.File]::ReadAllText($web)
        $text | Should -Match 'enabled: false'
        $text | Should -Match 'maxBytes: 4096'
        $text | Should -Match 'model: original'
        $text | Should -Match 'https://example.org'
        $text | Should -Match 'id: extra'
        [regex]::Matches($text, 'id: deepseek-v4\.1-flash-value').Count | Should -Be 1
    }

    It 'does not create a home under WhatIf' {
        Install-DshSettings -WhatIf
        Test-Path $env:DSH_HOME | Should -BeFalse
    }

    It 'leaves both profiles untouched when the second patch is malformed' {
        $bad = Join-Path $env:DSH_HOME 'profiles\headless\cordis.patch.yml'
        $null = New-Item -ItemType Directory -Path (Split-Path $bad) -Force
        [IO.File]::WriteAllText($bad, '[broken')
        { Install-DshSettings 2>$null } | Should -Throw
        [IO.File]::ReadAllText($bad) | Should -Be '[broken'
        Test-Path $web | Should -BeFalse
        Test-Path (Join-Path $env:DSH_HOME '.config_setup_done') | Should -BeFalse
    }
}
