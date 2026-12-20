BeforeAll {
    $script:userPathBefore = [Environment]::GetEnvironmentVariable('PATH', 'User')
    $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$tokens, [ref]$errors)
    if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

    foreach ($functionName in @('Get-UserPathRaw', 'Get-MachinePathValue', 'Get-UserPathReport')) {
        $functionAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName
        }, $true)
        if (-not $functionAst) { throw "Could not load $functionName from the profile." }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    # Fixture folders: one with a command, one with only a DLL.
    $script:bin = Join-Path $TestDrive 'bin'
    $script:dllOnly = Join-Path $TestDrive 'dllonly'
    $script:machineDir = Join-Path $TestDrive 'machine'
    foreach ($d in $script:bin, $script:dllOnly, $script:machineDir) { $null = New-Item -ItemType Directory -Path $d -Force }
    Set-Content -LiteralPath (Join-Path $script:bin 'tool.exe') -Value 'x'
    Set-Content -LiteralPath (Join-Path $script:dllOnly 'lib.dll') -Value 'x'
    Set-Content -LiteralPath (Join-Path $script:machineDir 'm.exe') -Value 'x'
}

AfterAll {
    [Environment]::GetEnvironmentVariable('PATH', 'User') | Should -BeExactly $script:userPathBefore
}

Describe 'Get-UserPathReport' {
    BeforeEach {
        Mock Write-Host {}
        Mock Get-MachinePathValue { $script:machineDir }
    }

    It 'classifies empty, duplicate, machine, missing, no-executable and ok entries' {
        $missing = Join-Path $TestDrive 'gone'
        $script:raw = "$($script:bin);;$($script:bin)\;$($script:machineDir);$missing;$($script:dllOnly)"
        Mock Get-UserPathRaw { $script:raw }

        $report = Get-UserPathReport -Quiet

        @($report.Entries.Status) | Should -Be @('Ok', 'Empty', 'Duplicate', 'InMachinePath', 'Missing', 'NoExecutables')
        $report.Entries[2].DuplicateOf | Should -Be 1
        $report.RemovableCount | Should -Be 4
    }

    It 'ignores a single trailing semicolon and reports nothing for an empty PATH' {
        $script:raw = "$($script:bin);"
        Mock Get-UserPathRaw { $script:raw }
        (Get-UserPathReport -Quiet).EntryCount | Should -Be 1

        $script:raw = ''
        (Get-UserPathReport -Quiet).EntryCount | Should -Be 0
    }

    It 'expands %VAR% entries before comparing them' {
        $env:USERPATHREPORT_TEST = $script:bin
        try {
            $script:raw = "$($script:bin);%USERPATHREPORT_TEST%"
            Mock Get-UserPathRaw { $script:raw }

            $report = Get-UserPathReport -Quiet

            $report.Entries[1].Status | Should -Be 'Duplicate'
            $report.Entries[1].Expanded | Should -Be $script:bin
        }
        finally { Remove-Item Env:\USERPATHREPORT_TEST }
    }

    It 'names the WinGet package of a Packages entry' {
        $script:raw = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages\junegunn.fzf_Microsoft.Winget.Source_8wekyb3d8bbwe'
        Mock Get-UserPathRaw { $script:raw }

        (Get-UserPathReport -Quiet).Entries[0].Package | Should -Be 'junegunn.fzf'
    }

    It 'rates the combined machine + user length against the limits' {
        $script:raw = $script:bin
        Mock Get-UserPathRaw { $script:raw }
        (Get-UserPathReport -Quiet).Status | Should -Be 'Ok'

        Mock Get-MachinePathValue { 'C:\' + ('a' * 2100) }
        (Get-UserPathReport -Quiet).Status | Should -Be 'OverSoftLimit'

        Mock Get-MachinePathValue { 'C:\' + ('a' * 4100) }
        $report = Get-UserPathReport -Quiet
        $report.Status | Should -Be 'OverHardLimit'
        $report.CombinedLength | Should -Be (4103 + 1 + $script:bin.Length)
    }

    It 'prints only with -Quiet off' {
        $script:raw = $script:bin
        Mock Get-UserPathRaw { $script:raw }

        $null = Get-UserPathReport -Quiet
        Should -Invoke Write-Host -Times 0 -Exactly

        $null = Get-UserPathReport
        Should -Invoke Write-Host
    }
}
