Describe 'Set-RandomMacAddress' {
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
                $node.Name -eq 'Set-RandomMacAddress'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Set-RandomMacAddress from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))

        function Set-NetAdapter { [CmdletBinding()] param($Name, $MacAddress, [switch]$Confirm) }
        function Restart-NetAdapter { [CmdletBinding()] param($Name, [switch]$Confirm) }
        function Get-NetAdapter { [CmdletBinding()] param($Name) }
    }

    BeforeEach {
        $script:appliedMac = $null
        $script:events = [System.Collections.Generic.List[string]]::new()
        Mock Set-NetAdapter {
            $script:appliedMac = $MacAddress
            [void]$script:events.Add('set')
        }
        Mock Restart-NetAdapter {
            [void]$script:events.Add('restart')
        }
        Mock Get-NetAdapter {
            [void]$script:events.Add('get')
            return [pscustomobject]@{ Name = $Name; MacAddress = $script:appliedMac }
        }
        Mock Write-Host {}
        $Error.Clear()
    }

    It 'sets a locally administered unicast MAC, restarts the adapter, and returns adapter info' {
        $result = Set-RandomMacAddress -AdapterName 'Wi-Fi'

        $script:appliedMac | Should -Match '^[0-9a-f]{12}$'
        $firstByte = [Convert]::ToByte($script:appliedMac.Substring(0, 2), 16)
        ($firstByte -band 0x02) | Should -Be 0x02
        ($firstByte -band 0x01) | Should -Be 0x00
        ($script:events -join ',') | Should -BeExactly 'set,restart,get'
        $result.Name | Should -BeExactly 'Wi-Fi'
        $result.MacAddress | Should -BeExactly $script:appliedMac
    }

    It 'respects WhatIf without modifying or restarting the adapter' {
        Set-RandomMacAddress -AdapterName 'Wi-Fi' -WhatIf

        Should -Invoke Set-NetAdapter -Times 0 -Exactly
        Should -Invoke Restart-NetAdapter -Times 0 -Exactly
    }

    It 'does not restart the adapter and reports error when Set-NetAdapter fails' {
        Mock Set-NetAdapter { throw 'Permission denied' }

        Set-RandomMacAddress -AdapterName 'Wi-Fi' -ErrorAction SilentlyContinue

        Should -Invoke Restart-NetAdapter -Times 0 -Exactly
        $Error.Count | Should -BeGreaterThan 0
        ($Error | ForEach-Object { $_.Exception.Message } | Out-String) | Should -BeLike '*Failed to set MAC address*Permission denied*'
    }
}
