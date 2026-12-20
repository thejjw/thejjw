BeforeAll {
    $script:userPathBefore = [Environment]::GetEnvironmentVariable('PATH', 'User')
    $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$tokens, [ref]$errors)
    if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

    foreach ($functionName in @(
        'Enter-DeferredNoteScope', 'Add-DeferredNote', 'Exit-DeferredNoteScope',
        'Get-UserPathRaw', 'Save-UserPathBackup', 'Restore-UserPath'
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
    $script:originalNotes = $global:_DeferredNotes
}

AfterAll {
    $global:_DeferredNotes = $script:originalNotes
    [Environment]::GetEnvironmentVariable('PATH', 'User') | Should -BeExactly $script:userPathBefore
}

Describe 'Restore-UserPath' {
    BeforeEach {
        $global:_DeferredNotes = $null
        $script:sessionPath = $env:PATH
        $script:backupDir = Join-Path $TestDrive ("backups-" + [guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $script:backupDir
        $script:older = Join-Path $script:backupDir 'user-path-20260101-000000-000.txt'
        $script:newer = Join-Path $script:backupDir 'user-path-20260102-000000-000.txt'
        [IO.File]::WriteAllText($script:older, 'C:\old1;C:\old2', [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($script:newer, "C:\new1;C:\new2;C:\new3`r`n", [Text.UTF8Encoding]::new($false))
        $script:stored = 'C:\current'
        Mock Write-Host {}
        Mock Add-DeferredNote {}
        Mock Get-UserPathRaw { $script:stored }
        Mock Set-UserPathRaw { $script:stored = $Value }
        Mock Send-EnvironmentChange {}
    }

    AfterEach {
        $env:PATH = $script:sessionPath
    }

    It 'lists backups newest first without changing anything' {
        $list = @(Restore-UserPath -BackupDirectory $script:backupDir)

        $list | Should -HaveCount 2
        $list[0].Path | Should -Be $script:newer
        $list[0].Entries | Should -Be 3
        Should -Invoke Set-UserPathRaw -Times 0 -Exactly
    }

    It 'restores the newest backup, trimming the line break, and saves the replaced value first' {
        Restore-UserPath -Latest -BackupDirectory $script:backupDir -Confirm:$false

        $script:stored | Should -BeExactly 'C:\new1;C:\new2;C:\new3'
        Should -Invoke Send-EnvironmentChange -Times 1 -Exactly
        $undo = Get-ChildItem -LiteralPath $script:backupDir | Sort-Object Name -Descending | Select-Object -First 1
        [IO.File]::ReadAllText($undo.FullName) | Should -BeExactly 'C:\current'
    }

    It 'restores a named backup and adds its folders to the session PATH' {
        $env:PATH = 'C:\Windows'

        Restore-UserPath -BackupPath $script:older -BackupDirectory $script:backupDir -Confirm:$false

        $script:stored | Should -BeExactly 'C:\old1;C:\old2'
        $env:PATH | Should -BeExactly 'C:\Windows;C:\old1;C:\old2'
    }

    It 'changes nothing with -WhatIf' {
        Restore-UserPath -Latest -BackupDirectory $script:backupDir -WhatIf

        Should -Invoke Set-UserPathRaw -Times 0 -Exactly
        @(Get-ChildItem -LiteralPath $script:backupDir) | Should -HaveCount 2
    }

    It 'refuses an empty backup' {
        [IO.File]::WriteAllText($script:newer, ';', [Text.UTF8Encoding]::new($false))

        { Restore-UserPath -Latest -BackupDirectory $script:backupDir -Confirm:$false } | Should -Throw '*empty*'
        Should -Invoke Set-UserPathRaw -Times 0 -Exactly
    }

    It 'fails clearly when there is no backup' {
        $empty = Join-Path $TestDrive 'none'

        { Restore-UserPath -Latest -BackupDirectory $empty -Confirm:$false } | Should -Throw '*No user PATH backups*'
    }
}
