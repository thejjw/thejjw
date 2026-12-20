BeforeAll {
    $script:userPathBefore = [Environment]::GetEnvironmentVariable('PATH', 'User')
    $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$tokens, [ref]$errors)
    if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

    foreach ($functionName in @(
        'Enter-DeferredNoteScope', 'Add-DeferredNote', 'Exit-DeferredNoteScope',
        'Get-UserPathRaw', 'Get-MachinePathValue', 'Get-UserPathReport', 'Save-UserPathBackup', 'Optimize-UserPath'
    )) {
        $functionAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName
        }, $true)
        if (-not $functionAst) { throw "Could not load $functionName from the profile." }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    # Persistent writers stay stubs so a broken mock cannot reach the registry.
    function Set-UserPathRaw { param([string]$Value) }
    function Send-EnvironmentChange {}

    $script:bin = Join-Path $TestDrive 'bin'
    $script:dllOnly = Join-Path $TestDrive 'dllonly'
    $script:missing = Join-Path $TestDrive 'gone'
    foreach ($d in $script:bin, $script:dllOnly) { $null = New-Item -ItemType Directory -Path $d -Force }
    Set-Content -LiteralPath (Join-Path $script:bin 'tool.exe') -Value 'x'
    Set-Content -LiteralPath (Join-Path $script:dllOnly 'lib.dll') -Value 'x'
    $script:originalNotes = $global:_DeferredNotes
}

AfterAll {
    $global:_DeferredNotes = $script:originalNotes
    [Environment]::GetEnvironmentVariable('PATH', 'User') | Should -BeExactly $script:userPathBefore
}

Describe 'Optimize-UserPath' {
    BeforeEach {
        $global:_DeferredNotes = $null
        $script:sessionPath = $env:PATH
        $script:backupDir = Join-Path $TestDrive ("backups-" + [guid]::NewGuid().ToString('N'))
        $script:stored = "$($script:bin);$($script:missing);;$($script:dllOnly);$($script:bin)"
        $script:notes = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host {}
        Mock Add-DeferredNote { $script:notes.Add($Message) }
        Mock Get-MachinePathValue { 'C:\Windows' }
        Mock Get-UserPathRaw { $script:stored }
        Mock Set-UserPathRaw { $script:stored = $Value }
        Mock Send-EnvironmentChange {}
    }

    AfterEach {
        $env:PATH = $script:sessionPath
    }

    It 'changes nothing with -WhatIf' {
        Optimize-UserPath -BackupDirectory $script:backupDir -WhatIf

        Should -Invoke Set-UserPathRaw -Times 0 -Exactly
        Should -Invoke Send-EnvironmentChange -Times 0 -Exactly
        Test-Path -LiteralPath $script:backupDir | Should -BeFalse
    }

    It 'removes dead, empty and duplicate entries, keeps order, backs up and broadcasts' {
        $original = $script:stored

        $result = Optimize-UserPath -BackupDirectory $script:backupDir -Confirm:$false

        $script:stored | Should -BeExactly "$($script:bin);$($script:dllOnly)"
        [IO.File]::ReadAllText($result.BackupPath) | Should -BeExactly $original
        @($result.Removed.Status) | Should -Be @('Missing', 'Empty', 'Duplicate')
        $result.AfterEntries | Should -Be 2
        Should -Invoke Send-EnvironmentChange -Times 1 -Exactly
        $script:notes[0] | Should -Match 'Restore-UserPath -Latest'
    }

    It 'removes folders without executables only on request' {
        $null = Optimize-UserPath -BackupDirectory $script:backupDir -RemoveNoExecutables -Confirm:$false

        $script:stored | Should -BeExactly $script:bin
    }

    It 'does nothing when there is nothing to remove' {
        $script:stored = $script:bin

        Optimize-UserPath -BackupDirectory $script:backupDir -Confirm:$false | Should -BeNullOrEmpty

        Should -Invoke Set-UserPathRaw -Times 0 -Exactly
    }

    It 'does not write when the backup fails' {
        Mock Save-UserPathBackup { throw 'disk full' }

        { Optimize-UserPath -BackupDirectory $script:backupDir -Confirm:$false } | Should -Throw '*disk full*'

        Should -Invoke Set-UserPathRaw -Times 0 -Exactly
    }

    It 'drops only vanished folders from the session PATH' {
        $env:PATH = "$($script:bin);$($script:missing)"

        $null = Optimize-UserPath -BackupDirectory $script:backupDir -Confirm:$false

        $env:PATH | Should -BeExactly $script:bin
    }
}

Describe 'Save-UserPathBackup' {
    BeforeEach {
        $script:backupDir = Join-Path $TestDrive ("prune-" + [guid]::NewGuid().ToString('N'))
        Mock Get-UserPathRaw { 'C:\one;C:\two' }
    }

    It 'writes the raw value as BOM-less UTF-8' {
        $file = Save-UserPathBackup -Directory $script:backupDir

        $bytes = [IO.File]::ReadAllBytes($file)
        $bytes[0] | Should -Not -Be 0xEF
        [IO.File]::ReadAllText($file) | Should -BeExactly 'C:\one;C:\two'
    }

    It 'keeps only the newest backups' {
        $null = New-Item -ItemType Directory -Path $script:backupDir
        foreach ($stamp in '20200101-000000-000', '20200102-000000-000', '20200103-000000-000') {
            Set-Content -LiteralPath (Join-Path $script:backupDir "user-path-$stamp.txt") -Value 'old'
        }

        $file = Save-UserPathBackup -Directory $script:backupDir -Keep 2

        $names = @(Get-ChildItem -LiteralPath $script:backupDir | Sort-Object Name -Descending | ForEach-Object Name)
        $names | Should -HaveCount 2
        $names[0] | Should -Be (Split-Path $file -Leaf)
        $names[1] | Should -Be 'user-path-20200103-000000-000.txt'
    }
}
