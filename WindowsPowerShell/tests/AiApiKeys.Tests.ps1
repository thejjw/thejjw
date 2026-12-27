Describe 'AI API key credential helpers' {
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

        $script:functionAsts = @{}
        foreach ($functionName in @('Set-AiApiKeysCS', 'Load-AiApiKeysFromCS', 'Remove-AiApiKeysFromCS')) {
            $functionAst = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                    $node.Name -eq $functionName
            }, $true)
            if (-not $functionAst) { throw "Could not find $functionName in the profile." }

            $script:functionAsts[$functionName] = $functionAst
        }

        $deprecatedFunction = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Set-AiApiKeys'
        }, $true)
        $script:deprecatedFunctionExists = $null -ne $deprecatedFunction

        foreach ($functionName in $script:functionAsts.Keys) {
            . ([scriptblock]::Create($script:functionAsts[$functionName].Extent.Text))
        }

        # The credential helpers read their key list from $_AiKeysInternal, so the
        # configuration group has to be defined before the functions under test run.
        $internalAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_AiKeysInternal'
        }, $true)
        if (-not $internalAst) { throw 'Could not find $_AiKeysInternal in the profile.' }

        . ([scriptblock]::Create($internalAst.Extent.Text))
        $script:testKey = "Software\thejjw\AiApiKeysTest-$([guid]::NewGuid())"
        $_AiKeysInternal.FallbackPath = "HKEY_CURRENT_USER\$script:testKey"
    }

    BeforeEach {
        $script:savedCredentials = [System.Collections.Generic.List[object]]::new()
        $script:existingCredentials = @{}
        $script:failBailianSave = $false
        $script:failRemoveResource = $null
        $script:failRetrieveAll = $false
        $script:hostMessages = [System.Collections.Generic.List[string]]::new()
        $script:removedCredentials = [System.Collections.Generic.List[object]]::new()
        $script:vaultCredentials = [System.Collections.Generic.List[object]]::new()
        $script:vault = [pscustomobject]@{
            All      = $script:vaultCredentials
            Existing = $script:existingCredentials
            Removed  = $script:removedCredentials
            Saved    = $script:savedCredentials
        }
        $script:vault | Add-Member -MemberType ScriptMethod -Name Retrieve -Value {
            param($resource, $userName)
            if ($script:failRead) { throw [IO.FileNotFoundException]::new('Cannot open Vault') }
            if (-not $this.Existing.ContainsKey($resource)) {
                throw [Runtime.InteropServices.COMException]::new('Missing credential', -2147023728)
            }

            $credential = [pscustomobject]@{ Password = $this.Existing[$resource] }
            $credential | Add-Member -MemberType ScriptMethod -Name RetrievePassword -Value {}
            return $credential
        }
        $script:vault | Add-Member -MemberType ScriptMethod -Name Add -Value {
            param($vaultItem)
            if ($script:failAdd) { throw [IO.FileNotFoundException]::new('Cannot open Vault') }
            if ($script:failBailianSave -and $vaultItem.Resource -eq 'BAILIAN_TOKEN_PLAN_API_KEY') {
                throw 'Simulated Bailian save failure.'
            }

            [void]$this.Saved.Add($vaultItem)
        }
        $script:vault | Add-Member -MemberType ScriptMethod -Name RetrieveAll -Value {
            if ($script:failRead) { throw [IO.FileNotFoundException]::new('Cannot open Vault') }
            if ($script:failRetrieveAll) { throw 'Simulated vault enumeration failure.' }
            return @($this.All)
        }
        $script:vault | Add-Member -MemberType ScriptMethod -Name Remove -Value {
            param($vaultItem)
            if ($vaultItem.Resource -eq $script:failRemoveResource) {
                throw "Simulated removal failure: $($vaultItem.Resource)"
            }
            [void]$this.Removed.Add($vaultItem)
        }

        $script:processNames = @('KIMI_CODE_PLAN_API_KEY', 'OPENCODE_GO_API_KEY', 'TEST_GROUPED_API_KEY', 'TEST_OTHER_API_KEY')
        $script:processNames += @('QWEN_TOKEN_PLAN_API_KEY', 'BAILIAN_TOKEN_PLAN_API_KEY')
        $script:failAdd = $false
        $script:failRead = $false
        $script:originalProcessValues = @{}
        foreach ($name in $script:processNames) {
            $script:originalProcessValues[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        }

        Mock New-Object {
            if ($TypeName -eq 'Windows.Security.Credentials.PasswordVault') {
                return $script:vault
            }
            if ($TypeName -eq 'Windows.Security.Credentials.PasswordCredential') {
                return [pscustomobject]@{
                    Resource = [string]$ArgumentList[0]
                    UserName = [string]$ArgumentList[1]
                    Password = [string]$ArgumentList[2]
                }
            }

            throw "Unexpected New-Object type: $TypeName"
        }
        Mock Read-Host {
            if ($AsSecureString -and $Prompt -like 'Enter value for QWEN_TOKEN_PLAN_API_KEY*') {
                return ConvertTo-SecureString 'test-qwen-token' -AsPlainText -Force
            }
            if ($AsSecureString) { return [System.Security.SecureString]::new() }
            return 'n'
        }
        Mock Write-Host { [void]$script:hostMessages.Add([string]$Object) }
    }

    AfterEach {
        [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($script:testKey, $false)
        foreach ($name in $script:processNames) {
            [Environment]::SetEnvironmentVariable($name, $script:originalProcessValues[$name], 'Process')
        }
    }

    It 'round-trips encrypted keys and aliases when <operation> cannot open the vault' -ForEach @(
        @{ operation = 'Retrieve' }
        @{ operation = 'Add' }
    ) {
        $script:failRead = $operation -eq 'Retrieve'
        $script:failAdd = $operation -eq 'Add'
        Set-AiApiKeysCS -WarningAction SilentlyContinue
        $encrypted = [Microsoft.Win32.Registry]::GetValue($_AiKeysInternal.FallbackPath, 'QWEN_TOKEN_PLAN_API_KEY', $null)
        $encrypted | Should -Not -BeNullOrEmpty
        $encrypted | Should -Not -Match 'test-qwen-token'
        $script:existingCredentials['QWEN_TOKEN_PLAN_API_KEY'] = 'older-vault-value'
        Load-AiApiKeysFromCS -Quiet -WarningAction SilentlyContinue
        $env:QWEN_TOKEN_PLAN_API_KEY | Should -Be 'test-qwen-token'
        $env:BAILIAN_TOKEN_PLAN_API_KEY | Should -Be 'test-qwen-token'
        Remove-AiApiKeysFromCS -WhatIf
        $env:QWEN_TOKEN_PLAN_API_KEY | Should -Be 'test-qwen-token'
        Remove-AiApiKeysFromCS -Confirm:$false -WarningAction SilentlyContinue
        $env:QWEN_TOKEN_PLAN_API_KEY | Should -BeNullOrEmpty
        $env:BAILIAN_TOKEN_PLAN_API_KEY | Should -BeNullOrEmpty
        [Microsoft.Win32.Registry]::GetValue($_AiKeysInternal.FallbackPath, 'QWEN_TOKEN_PLAN_API_KEY', $null) | Should -BeNullOrEmpty
    }

    It 'never backfills Bailian from a previous provider when Qwen is unreadable' {
        $script:existingCredentials['KIMI_CODE_PLAN_API_KEY'] = 'kimi-only'
        [Microsoft.Win32.Registry]::SetValue($_AiKeysInternal.FallbackPath, 'QWEN_TOKEN_PLAN_API_KEY', 'invalid')
        Set-AiApiKeysCS -WarningAction SilentlyContinue
        $script:savedCredentials.Count | Should -Be 0
        Should -Invoke Read-Host -Exactly -Times 0 -ParameterFilter { $Prompt -like '*QWEN_TOKEN_PLAN_API_KEY*' }
    }

    It 'keeps loading later providers and reports the unreadable key' {
        [Microsoft.Win32.Registry]::SetValue($_AiKeysInternal.FallbackPath, 'QWEN_TOKEN_PLAN_API_KEY', 'invalid')
        $script:existingCredentials['OPENCODE_GO_API_KEY'] = 'later-key'
        Load-AiApiKeysFromCS -Quiet -WarningVariable warnings -WarningAction SilentlyContinue
        $env:OPENCODE_GO_API_KEY | Should -Be 'later-key'
        "$warnings" | Should -Match 'Failed to load: QWEN_TOKEN_PLAN_API_KEY'
    }

    It 'reports partial cleanup instead of success when the vault cannot open' {
        $script:failRead = $true
        Remove-AiApiKeysFromCS -Confirm:$false -WarningVariable warnings -WarningAction SilentlyContinue
        "$warnings" | Should -Match 'Rerun Remove-AiApiKeysFromCS'
        "$warnings" | Should -Match 'Cleanup incomplete'
    }

    It 'removes the deprecated Set-AiApiKeys command' {
        $script:deprecatedFunctionExists | Should -BeFalse
    }

    It 'stores the OpenCode Go key in the api-key credential group' {
        Mock Read-Host {
            if ($AsSecureString -and $Prompt -like 'Enter value for OPENCODE_GO_API_KEY*') {
                return ConvertTo-SecureString 'test-go-key' -AsPlainText -Force
            }
            if ($AsSecureString) { return [System.Security.SecureString]::new() }
            return 'n'
        }

        Set-AiApiKeysCS

        $script:savedCredentials.Count | Should -Be 1
        $script:savedCredentials[0].Resource | Should -Be 'OPENCODE_GO_API_KEY'
        $script:savedCredentials[0].UserName | Should -Be 'api-key'
        $script:savedCredentials[0].Password | Should -Be 'test-go-key'
    }

    It 'loads the stored OpenCode Go key into the process environment' {
        $script:existingCredentials['OPENCODE_GO_API_KEY'] = 'stored-go-key'
        [Environment]::SetEnvironmentVariable('OPENCODE_GO_API_KEY', $null, 'Process')

        Load-AiApiKeysFromCS -Quiet

        [Environment]::GetEnvironmentVariable('OPENCODE_GO_API_KEY', 'Process') | Should -Be 'stored-go-key'
    }

    It 'removes the grouped OpenCode Go credential and clears its process variable' {
        $credential = [pscustomobject]@{ Resource = 'OPENCODE_GO_API_KEY'; UserName = 'api-key' }
        [void]$script:vaultCredentials.Add($credential)
        [Environment]::SetEnvironmentVariable('OPENCODE_GO_API_KEY', 'loaded-go-key', 'Process')

        Remove-AiApiKeysFromCS -Confirm:$false

        $script:removedCredentials.Count | Should -Be 1
        $script:removedCredentials[0] | Should -Be $credential
        [Environment]::GetEnvironmentVariable('OPENCODE_GO_API_KEY', 'Process') | Should -BeNullOrEmpty
    }

    It 'stores one Qwen input under both credential names without a Bailian prompt' {
        Set-AiApiKeysCS

        $script:savedCredentials.Count | Should -Be 2
        $script:savedCredentials[0].Resource | Should -Be 'QWEN_TOKEN_PLAN_API_KEY'
        $script:savedCredentials[1].Resource | Should -Be 'BAILIAN_TOKEN_PLAN_API_KEY'
        $script:savedCredentials[1].Password | Should -Be $script:savedCredentials[0].Password
        Should -Invoke Read-Host -Times 0 -Exactly -ParameterFilter {
            $Prompt -like '*BAILIAN_TOKEN_PLAN_API_KEY*'
        }
        $script:hostMessages | Should -Contain (
            'Duplicated QWEN_TOKEN_PLAN_API_KEY to BAILIAN_TOKEN_PLAN_API_KEY in Windows Credential Manager.'
        )
    }

    It 'backfills a missing Bailian alias from the existing Qwen credential' {
        # A key saved before the alias existed is repaired without a prompt,
        # so the alias does not stay out of step with its source.
        $script:existingCredentials['QWEN_TOKEN_PLAN_API_KEY'] = 'existing-qwen-token'

        Set-AiApiKeysCS

        $script:savedCredentials.Count | Should -Be 1
        $script:savedCredentials[0].Resource | Should -Be 'BAILIAN_TOKEN_PLAN_API_KEY'
        $script:savedCredentials[0].UserName | Should -Be 'api-key'
        $script:savedCredentials[0].Password | Should -Be 'existing-qwen-token'
        $script:hostMessages | Should -Contain 'Backfilled BAILIAN_TOKEN_PLAN_API_KEY from existing QWEN_TOKEN_PLAN_API_KEY.'
    }

    It 'leaves an existing Bailian alias untouched when Qwen is skipped' {
        $script:existingCredentials['QWEN_TOKEN_PLAN_API_KEY'] = 'existing-qwen-token'
        $script:existingCredentials['BAILIAN_TOKEN_PLAN_API_KEY'] = 'existing-bailian-token'

        Set-AiApiKeysCS

        $script:savedCredentials.Count | Should -Be 0
    }

    It 'does not duplicate Qwen when its input is blank' {
        Mock Read-Host {
            if ($AsSecureString) { return [System.Security.SecureString]::new() }
            return 'n'
        }

        Set-AiApiKeysCS

        $script:savedCredentials.Count | Should -Be 0
    }

    It 'does not duplicate Qwen when a forced overwrite is declined' {
        $script:existingCredentials['QWEN_TOKEN_PLAN_API_KEY'] = 'existing-qwen-token'

        Set-AiApiKeysCS -Force

        $script:savedCredentials.Count | Should -Be 0
    }

    It 'retains the Qwen save and reports a Bailian-specific alias failure' {
        $script:failBailianSave = $true

        Set-AiApiKeysCS

        $script:savedCredentials.Count | Should -Be 1
        $script:savedCredentials[0].Resource | Should -Be 'QWEN_TOKEN_PLAN_API_KEY'
        $script:hostMessages.Where({ $_ -like 'Failed to duplicate QWEN_TOKEN_PLAN_API_KEY to BAILIAN_TOKEN_PLAN_API_KEY:*' }).Count |
            Should -Be 1
    }

    It 'loads the Bailian alias without adding it to the setter prompt list' {
        $_AiKeysInternal.Names | Should -Not -Contain 'BAILIAN_TOKEN_PLAN_API_KEY'
        $_AiKeysInternal.Aliases.Alias | Should -Contain 'BAILIAN_TOKEN_PLAN_API_KEY'

        # The setter prompts for Names alone; only the loader folds the aliases in.
        $setterText = $script:functionAsts['Set-AiApiKeysCS'].Extent.Text
        $loaderText = $script:functionAsts['Load-AiApiKeysFromCS'].Extent.Text
        $setterText | Should -Match '\$names\s*=\s*\$_AiKeysInternal\.Names'
        $loaderText | Should -Match '\$_AiKeysInternal\.Aliases'
    }

    It 'registers every alias source as a managed key name' {
        foreach ($alias in $_AiKeysInternal.Aliases) {
            $_AiKeysInternal.Names | Should -Contain $alias.Source
        }
    }

    It 'uses the dedicated Kimi Code plan credential name' {
        $deprecatedKimiName = 'KIMI_' + 'API_KEY'

        $_AiKeysInternal.Names | Should -Contain 'KIMI_CODE_PLAN_API_KEY'
        ($_AiKeysInternal.Names -join ',') | Should -Not -Match ([regex]::Escape($deprecatedKimiName))
        ($_AiKeysInternal.Aliases.Alias -join ',') | Should -Not -Match ([regex]::Escape($deprecatedKimiName))
    }

    It 'registers the CoralBricks subscription key without a metered alias' {
        # omp keeps coralbricks-subscription separate from metered coralbricks on
        # purpose (own roster and 1-in-flight slot limit): loading the same secret
        # under CORAL_API_KEY too would let explicit coralbricks/* traffic bypass
        # the subscription route. Register CORAL_API_KEY later, on its own, only
        # for a distinct pay-as-you-go key.
        $_AiKeysInternal.Names | Should -Contain 'CORAL_SUBSCRIPTION_KEY'
        $_AiKeysInternal.Names | Should -Not -Contain 'CORAL_API_KEY'
        $_AiKeysInternal.Aliases.Alias | Should -Not -Contain 'CORAL_API_KEY'
        $_AiKeysInternal.Aliases.Alias | Should -Not -Contain 'CORAL_SUBSCRIPTION_KEY'
    }

    It 'removes only grouped credentials and clears their process variables' {
        $grouped = [pscustomobject]@{ Resource = 'TEST_GROUPED_API_KEY'; UserName = 'api-key' }
        $unrelated = [pscustomobject]@{ Resource = 'TEST_OTHER_API_KEY'; UserName = 'other-group' }
        [void]$script:vaultCredentials.Add($grouped)
        [void]$script:vaultCredentials.Add($unrelated)
        [Environment]::SetEnvironmentVariable('TEST_GROUPED_API_KEY', 'grouped-value', 'Process')
        [Environment]::SetEnvironmentVariable('TEST_OTHER_API_KEY', 'other-value', 'Process')

        Remove-AiApiKeysFromCS -Confirm:$false

        $script:removedCredentials.Count | Should -Be 1
        $script:removedCredentials[0] | Should -Be $grouped
        [Environment]::GetEnvironmentVariable('TEST_GROUPED_API_KEY', 'Process') | Should -BeNullOrEmpty
        [Environment]::GetEnvironmentVariable('TEST_OTHER_API_KEY', 'Process') | Should -Be 'other-value'
        $script:hostMessages | Should -Contain (
            'Scrubbed 1 credential(s) from the api-key group and cleared 1 process variable(s).'
        )
    }

    It 'does not mutate the vault or process environment with WhatIf' {
        $credential = [pscustomobject]@{ Resource = 'TEST_GROUPED_API_KEY'; UserName = 'api-key' }
        [void]$script:vaultCredentials.Add($credential)
        [Environment]::SetEnvironmentVariable('TEST_GROUPED_API_KEY', 'grouped-value', 'Process')

        Remove-AiApiKeysFromCS -WhatIf

        $script:removedCredentials.Count | Should -Be 0
        [Environment]::GetEnvironmentVariable('TEST_GROUPED_API_KEY', 'Process') | Should -Be 'grouped-value'
    }

    It 'does not clear an ungrouped process variable when the grouped vault is empty' {
        [Environment]::SetEnvironmentVariable('KIMI_CODE_PLAN_API_KEY', 'kimi-value', 'Process')

        Remove-AiApiKeysFromCS -Confirm:$false

        $script:removedCredentials.Count | Should -Be 0
        [Environment]::GetEnvironmentVariable('KIMI_CODE_PLAN_API_KEY', 'Process') | Should -Be 'kimi-value'
        $script:hostMessages | Should -Contain (
            'Scrubbed 0 credential(s) from the api-key group and cleared 0 process variable(s).'
        )
    }

    It 'lists each successfully scrubbed resource in verbose mode' {
        $first = [pscustomobject]@{ Resource = 'TEST_GROUPED_API_KEY'; UserName = 'api-key' }
        $second = [pscustomobject]@{ Resource = 'KIMI_CODE_PLAN_API_KEY'; UserName = 'api-key' }
        [void]$script:vaultCredentials.Add($first)
        [void]$script:vaultCredentials.Add($second)

        $verboseMessages = @(Remove-AiApiKeysFromCS -Confirm:$false -Verbose 4>&1)
        $renderedMessages = @($verboseMessages | ForEach-Object { $_.ToString() })

        $renderedMessages | Should -Contain 'Scrubbed credential: TEST_GROUPED_API_KEY'
        $renderedMessages | Should -Contain 'Scrubbed credential: KIMI_CODE_PLAN_API_KEY'
    }

    It 'derives cleanup names from the credential group instead of a managed-name list' {
        $removerText = $script:functionAsts['Remove-AiApiKeysFromCS'].Extent.Text

        $removerText | Should -Not -Match 'DEEPSEEK_API_KEY'
        $removerText | Should -Not -Match 'KIMI_CODE_PLAN_API_KEY'
    }

    It 'makes no changes when vault enumeration fails' {
        $script:failRetrieveAll = $true
        [Environment]::SetEnvironmentVariable('KIMI_CODE_PLAN_API_KEY', 'kimi-value', 'Process')

        Remove-AiApiKeysFromCS -Confirm:$false -ErrorAction SilentlyContinue

        $script:removedCredentials.Count | Should -Be 0
        [Environment]::GetEnvironmentVariable('KIMI_CODE_PLAN_API_KEY', 'Process') | Should -Be 'kimi-value'
    }

    It 'continues after an individual credential removal fails' {
        $failed = [pscustomobject]@{ Resource = 'TEST_GROUPED_API_KEY'; UserName = 'api-key' }
        $removed = [pscustomobject]@{ Resource = 'KIMI_CODE_PLAN_API_KEY'; UserName = 'api-key' }
        [void]$script:vaultCredentials.Add($failed)
        [void]$script:vaultCredentials.Add($removed)
        $script:failRemoveResource = 'TEST_GROUPED_API_KEY'
        [Environment]::SetEnvironmentVariable('TEST_GROUPED_API_KEY', 'failed-value', 'Process')
        [Environment]::SetEnvironmentVariable('KIMI_CODE_PLAN_API_KEY', 'removed-value', 'Process')

        Remove-AiApiKeysFromCS -Confirm:$false 2>$null

        $script:removedCredentials.Count | Should -Be 1
        $script:removedCredentials[0] | Should -Be $removed
        [Environment]::GetEnvironmentVariable('TEST_GROUPED_API_KEY', 'Process') | Should -BeNullOrEmpty
        [Environment]::GetEnvironmentVariable('KIMI_CODE_PLAN_API_KEY', 'Process') | Should -BeNullOrEmpty
    }
}
