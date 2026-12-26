BeforeAll {
    $script:userPathBefore = [Environment]::GetEnvironmentVariable('PATH', 'User')
    $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$tokens, [ref]$errors)
    if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

    foreach ($functionName in @(
        'Enter-DeferredNoteScope', 'Add-DeferredNote', 'Exit-DeferredNoteScope', 'Save-UserPathBackup',
        'Get-WingetPackageShortName', 'Get-WingetPackageExeDirectory', 'Test-WingetJunctionTraversal', 'Add-WingetPackagePaths', 'Remove-WingetPackagePaths'
    )) {
        $functionAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName
        }, $true)
        if (-not $functionAst) { throw "Could not load $functionName from the profile." }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    # Registry readers and writers stay stubs so a broken mock cannot reach persistent state.
    function Get-UserPathRaw { '' }
    function Set-UserPathRaw { param([string]$Value) }
    function Send-EnvironmentChange {}
    function Get-WingetPortablePackage {}
    function Get-WingetLinkedCommand { @{} }

    $script:originalNotes = $global:_DeferredNotes
    $script:originalLocalAppData = $env:LOCALAPPDATA

    # Creates a fake portable package with .exe files in the given relative folders.
    function New-FakePackage {
        param([string]$Id, [string[]]$ExeFiles)
        $location = Join-Path $script:packagesRoot "$($Id)_Microsoft.Winget.Source_8wekyb3d8bbwe"
        foreach ($rel in $ExeFiles) {
            $file = Join-Path $location $rel
            $null = New-Item -ItemType Directory -Path (Split-Path $file) -Force
            Set-Content -LiteralPath $file -Value 'x'
        }
        $null = New-Item -ItemType Directory -Path $location -Force
        [pscustomobject]@{ Id = $Id; InstallLocation = $location; AddedToPath = $true }
    }
}

AfterAll {
    $global:_DeferredNotes = $script:originalNotes
    $env:LOCALAPPDATA = $script:originalLocalAppData
    [Environment]::GetEnvironmentVariable('PATH', 'User') | Should -BeExactly $script:userPathBefore
}

Describe 'Get-WingetPackageShortName' {
    It 'uses the last ID segment, skipping build suffixes' {
        Get-WingetPackageShortName -PackageId 'junegunn.fzf' | Should -Be 'fzf'
        Get-WingetPackageShortName -PackageId 'BurntSushi.ripgrep.MSVC' | Should -Be 'ripgrep'
        Get-WingetPackageShortName -PackageId 'Microsoft.Sysinternals.ProcessExplorer' | Should -Be 'processexplorer'
        Get-WingetPackageShortName -PackageId 'single' | Should -Be 'single'
    }
}

Describe 'Get-WingetPackageExeDirectory' {
    It 'prefers the install folder, else the shallowest .exe folders, newest version only' {
        $script:packagesRoot = Join-Path $TestDrive 'exe-dirs'
        $flat = New-FakePackage -Id 'a.flat' -ExeFiles 'flat.exe', 'sub\other.exe'
        $nested = New-FakePackage -Id 'b.nested' -ExeFiles 'v1\bin\tool.exe', 'v2\bin\tool.exe', 'v2\bin\deep\x.exe'
        (Get-Item (Join-Path $nested.InstallLocation 'v1\bin')).LastWriteTime = (Get-Date).AddDays(-2)
        (Get-Item (Join-Path $nested.InstallLocation 'v2\bin')).LastWriteTime = (Get-Date)

        @(Get-WingetPackageExeDirectory -InstallLocation $flat.InstallLocation) | Should -Be @($flat.InstallLocation)
        @(Get-WingetPackageExeDirectory -InstallLocation $nested.InstallLocation) | Should -Be @(Join-Path $nested.InstallLocation 'v2\bin')
    }
}

Describe 'Add-WingetPackagePaths' {
    BeforeEach {
        $global:_DeferredNotes = $null
        $script:sessionPath = $env:PATH
        $base = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $env:LOCALAPPDATA = Join-Path $base 'lad'
        $script:packagesRoot = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
        $script:root = Join-Path $base 'wgp'
        $script:backups = Join-Path $base 'backups'

        $script:fzf = New-FakePackage -Id 'junegunn.fzf' -ExeFiles 'fzf.exe'
        $script:lnav = New-FakePackage -Id 'tstack.lnav' -ExeFiles 'lnav-0.14.1\bin\lnav.exe'
        $script:rg = New-FakePackage -Id 'BurntSushi.ripgrep.MSVC' -ExeFiles 'rg-14\rg.exe'
        $script:packages = @($script:fzf, $script:lnav, $script:rg)
        $script:links = @{ 'rg.exe' = (Join-Path $script:rg.InstallLocation 'rg-14\rg.exe') }
        $script:stored = "C:\Keep;$($script:fzf.InstallLocation);C:\Other;$($script:lnav.InstallLocation)\lnav-0.14.1\bin"

        Mock Write-Host {}
        Mock Get-WingetPortablePackage { $script:packages }
        Mock Get-WingetLinkedCommand { $script:links }
        Mock Get-UserPathRaw { $script:stored }
        Mock Set-UserPathRaw { $script:stored = $Value }
        Mock Send-EnvironmentChange {}
        Mock Add-DeferredNote {}
    }

    AfterEach {
        $env:PATH = $script:sessionPath
        $env:LOCALAPPDATA = $script:originalLocalAppData
    }

    It 'replaces long entries with short junctions, keeps other entries in order and skips linked packages' {
        $result = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false

        $script:stored | Should -BeExactly "C:\Keep;C:\Other;$(Join-Path $script:root 'fzf');$(Join-Path $script:root 'lnav\bin')"
        (Get-Item (Join-Path $script:root 'lnav')).Target | Should -Be (Join-Path $script:lnav.InstallLocation 'lnav-0.14.1')
        Test-Path -LiteralPath (Join-Path $script:root 'lnav\bin\lnav.exe') | Should -BeTrue
        $result.Linked | Should -Be @('BurntSushi.ripgrep.MSVC')
        Test-Path -LiteralPath $result.BackupPath | Should -BeTrue
        # Remove-WingetPackagePaths broadcasts after clearing, Add again after appending.
        Should -Invoke Send-EnvironmentChange -Times 2 -Exactly
    }

    It 'targets the top folder so data next to a nested bin stays reachable through ..' {
        $script:packages = @(New-FakePackage -Id 'oschwartz10612.Poppler' -ExeFiles 'poppler-26.09.0\Library\bin\pdftotext.exe')
        Set-Content -LiteralPath (Join-Path $script:packages[0].InstallLocation 'poppler-26.09.0\Library\share.txt') -Value 'data'

        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false

        $entry = Join-Path $script:root 'poppler\Library\bin'
        $script:stored | Should -BeExactly "C:\Keep;C:\Other;$entry"
        Test-Path -LiteralPath (Join-Path $entry '..\share.txt') | Should -BeTrue
    }

    It 'changes nothing on a second run' {
        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false
        $after = $script:stored

        $result = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false

        $result.Changed | Should -BeFalse
        $script:stored | Should -BeExactly $after
        Should -Invoke Set-UserPathRaw -Times 2 -Exactly
        @(Get-ChildItem -LiteralPath $script:backups) | Should -HaveCount 1
    }

    It 'repairs an untrusted matching junction without changing either PATH' {
        $options = @{ JunctionRoot = $script:root; BackupDirectory = $script:backups; Confirm = $false }
        $null = Add-WingetPackagePaths @options
        $before = $env:PATH
        Mock Test-WingetJunctionTraversal { $true }
        $script:probes = 0
        Mock Test-WingetJunctionTraversal { (++$script:probes) -gt 2 } -ParameterFilter { $Path -eq "$script:root\fzf" }

        $preview = Add-WingetPackagePaths @options -WhatIf
        $preview.Changed | Should -BeFalse
        $preview.Entries.Action | Should -Be @('Repair', 'Keep')
        $result = Add-WingetPackagePaths @options
        $result.Changed | Should -BeTrue
        $script:probes | Should -Be 3
        Test-Path -LiteralPath "$script:root\fzf\fzf.exe" | Should -BeTrue
        $env:PATH | Should -BeExactly $before
        Should -Invoke Set-UserPathRaw -Times 2 -Exactly
        (Add-WingetPackagePaths @options).Changed | Should -BeFalse
    }

    It 'repairs only the stale session PATH and respects WhatIf' {
        $options = @{ JunctionRoot = $script:root; BackupDirectory = $script:backups; Confirm = $false }
        $null = Add-WingetPackagePaths @options
        $stale = "C:\Session;$script:root\FZF\;C:\Other"
        $env:PATH = $stale

        (Add-WingetPackagePaths @options -WhatIf).Changed | Should -BeFalse
        $env:PATH | Should -BeExactly $stale
        $result = Add-WingetPackagePaths @options
        $result.Changed | Should -BeTrue
        $result.BackupPath | Should -BeNullOrEmpty
        $env:PATH | Should -BeExactly "$stale;$script:root\lnav\bin"
        (Add-WingetPackagePaths @options).Changed | Should -BeFalse
        Should -Invoke Set-UserPathRaw -Times 2 -Exactly
        Should -Invoke Send-EnvironmentChange -Times 2 -Exactly
        @(Get-ChildItem -LiteralPath $script:backups) | Should -HaveCount 1
    }

    It 'retargets a junction after an upgrade without touching the PATH entry' {
        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false
        $after = $script:stored
        Remove-Item -LiteralPath (Join-Path $script:lnav.InstallLocation 'lnav-0.14.1') -Recurse -Force
        $null = New-FakePackage -Id 'tstack.lnav' -ExeFiles 'lnav-0.15.0\bin\lnav.exe'
        $env:PATH = 'C:\Session'

        $result = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false

        $result.Changed | Should -BeTrue
        $env:PATH | Should -BeExactly "C:\Session;$script:root\fzf;$script:root\lnav\bin"
        $script:stored | Should -BeExactly $after
        (Get-Item (Join-Path $script:root 'lnav')).Target | Should -Be (Join-Path $script:lnav.InstallLocation 'lnav-0.15.0')
    }

    It 'gives the short name to the first package on a clash and to its owner on later runs' {
        $script:packages = @(
            (New-FakePackage -Id 'a.tool' -ExeFiles 'a.exe'),
            (New-FakePackage -Id 'b.tool' -ExeFiles 'b.exe')
        )
        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false
        (Get-Item (Join-Path $script:root 'tool')).Target | Should -Be $script:packages[0].InstallLocation
        (Get-Item (Join-Path $script:root 'b.tool')).Target | Should -Be $script:packages[1].InstallLocation

        # b.tool now owns 'tool' (for example after a.tool was reinstalled later); it keeps it.
        [IO.Directory]::Delete((Join-Path $script:root 'tool'), $false)
        $null = New-Item -ItemType Junction -Path (Join-Path $script:root 'tool') -Target $script:packages[1].InstallLocation
        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false
        (Get-Item (Join-Path $script:root 'tool')).Target | Should -Be $script:packages[1].InstallLocation
        (Get-Item (Join-Path $script:root 'a.tool')).Target | Should -Be $script:packages[0].InstallLocation
    }

    It 'deletes junctions of removed packages but never a real folder in the way' {
        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false
        $script:packages = @($script:lnav)
        $null = New-Item -ItemType Directory -Path (Join-Path $script:root 'keepme')
        Set-Content -LiteralPath (Join-Path $script:root 'keepme\file.txt') -Value 'x'

        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false

        Test-Path -LiteralPath (Join-Path $script:root 'fzf') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:fzf.InstallLocation 'fzf.exe') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:root 'keepme\file.txt') | Should -BeTrue
        $script:stored | Should -BeExactly "C:\Keep;C:\Other;$(Join-Path $script:root 'lnav\bin')"
    }

    It 'falls back to the package ID name when a real folder blocks the short name' {
        $null = New-Item -ItemType Directory -Path (Join-Path $script:root 'fzf') -Force

        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false

        $script:stored | Should -BeExactly "C:\Keep;C:\Other;$(Join-Path $script:root 'junegunn.fzf');$(Join-Path $script:root 'lnav\bin')"
    }

    It 'leaves a package off the PATH when both names are blocked by real folders' {
        $null = New-Item -ItemType Directory -Path (Join-Path $script:root 'fzf') -Force
        $null = New-Item -ItemType Directory -Path (Join-Path $script:root 'junegunn.fzf') -Force
        Mock Write-Warning {}

        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false

        Should -Invoke Write-Warning -ParameterFilter { $Message -like '*not a junction*' }
        $script:stored | Should -BeExactly "C:\Keep;C:\Other;$(Join-Path $script:root 'lnav\bin')"
    }

    It 'changes nothing with -WhatIf' {
        $before = $script:stored

        $null = Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -WhatIf

        $script:stored | Should -BeExactly $before
        Test-Path -LiteralPath $script:root | Should -BeFalse
        Test-Path -LiteralPath $script:backups | Should -BeFalse
    }

    It 'appends nothing when clearing the old entries fails' {
        Mock Remove-WingetPackagePaths {}
        $before = $script:stored

        { Add-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false } | Should -Throw '*did not clear*'
        $script:stored | Should -BeExactly $before
    }
}

Describe 'Remove-WingetPackagePaths' {
    BeforeEach {
        $script:sessionPath = $env:PATH
        $env:LOCALAPPDATA = Join-Path $TestDrive 'remove-lad'
        $script:root = Join-Path $TestDrive 'remove-wgp'
        $packages = Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages'
        $env:REMOVE_TEST_PKGS = $packages
        $script:stored = "C:\Keep;$packages\x_Microsoft.Winget.Source_8wekyb3d8bbwe;%REMOVE_TEST_PKGS%\y;$($script:root)\fzf;$packages-not-a-child;C:\Last"
        $script:backups = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        Mock Write-Host {}
        Mock Get-UserPathRaw { $script:stored }
        Mock Set-UserPathRaw { $script:stored = $Value }
        Mock Send-EnvironmentChange {}
    }

    AfterEach {
        $env:PATH = $script:sessionPath
        $env:LOCALAPPDATA = $script:originalLocalAppData
        Remove-Item Env:\REMOVE_TEST_PKGS -ErrorAction SilentlyContinue
    }

    It 'removes long Packages and junction entries, including %VAR% ones, on a folder boundary, after a backup' {
        $original = $script:stored

        Remove-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -Confirm:$false

        $script:stored | Should -BeExactly "C:\Keep;$(Join-Path $env:LOCALAPPDATA 'Microsoft\WinGet\Packages')-not-a-child;C:\Last"
        $backup = @(Get-ChildItem -LiteralPath $script:backups)
        $backup | Should -HaveCount 1
        [IO.File]::ReadAllText($backup[0].FullName) | Should -BeExactly $original
        Should -Invoke Send-EnvironmentChange -Times 1 -Exactly
    }

    It 'skips the backup with -NoBackup' {
        Remove-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -NoBackup -Confirm:$false

        Test-Path -LiteralPath $script:backups | Should -BeFalse
    }

    It 'changes nothing with -WhatIf' {
        $before = $script:stored

        Remove-WingetPackagePaths -JunctionRoot $script:root -BackupDirectory $script:backups -WhatIf

        $script:stored | Should -BeExactly $before
    }
}
