Describe 'Reset-MacAddress' {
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
                $node.Name -eq 'Reset-MacAddress'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Reset-MacAddress from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))

        function Set-NetAdapter { [CmdletBinding()] param($Name, $MacAddress, [switch]$Confirm) }
        function Restart-NetAdapter { [CmdletBinding()] param($Name, [switch]$Confirm) }
        function Get-NetAdapter { [CmdletBinding()] param($Name) }
    }

    BeforeEach {
        $script:appliedMac = 'unset'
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
            return [pscustomobject]@{ Name = $Name; MacAddress = '00-11-22-33-44-55' }
        }
        Mock Write-Host {}
        $Error.Clear()
    }

    It 'resets MAC address to null, restarts the adapter, and returns adapter info' {
        $result = Reset-MacAddress -AdapterName 'Ethernet'

        $script:appliedMac | Should -BeNullOrEmpty
        ($script:events -join ',') | Should -BeExactly 'set,restart,get'
        $result.Name | Should -BeExactly 'Ethernet'
        $result.MacAddress | Should -BeExactly '00-11-22-33-44-55'
    }

    It 'respects WhatIf without modifying or restarting the adapter' {
        Reset-MacAddress -AdapterName 'Ethernet' -WhatIf

        Should -Invoke Set-NetAdapter -Times 0 -Exactly
        Should -Invoke Restart-NetAdapter -Times 0 -Exactly
    }

    It 'does not restart the adapter and reports error when Set-NetAdapter fails' {
        Mock Set-NetAdapter { throw 'Permission denied' }

        Reset-MacAddress -AdapterName 'Ethernet' -ErrorAction SilentlyContinue

        Should -Invoke Restart-NetAdapter -Times 0 -Exactly
        $Error.Count | Should -BeGreaterThan 0
        ($Error | ForEach-Object { $_.Exception.Message } | Out-String) | Should -BeLike '*Failed to reset MAC address*Permission denied*'
    }
}
