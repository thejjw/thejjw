BeforeDiscovery {
    # Git for Windows' sh runs the POSIX installer for the parity tests.
    function Find-Sh {
        $cmd = Get-Command sh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmd) { return $cmd.Source }
        $git = Join-Path $env:ProgramFiles 'Git\bin\sh.exe'
        if (Test-Path -LiteralPath $git) { return $git }
        $null
    }
    $script:noSh = -not (Find-Sh)
}

BeforeAll {
    $script:installer = Join-Path $PSScriptRoot '..\..\ai-skills\herdr-orchestrate\scripts\Install-HerdrTemplates.ps1'
    $script:shInstaller = Join-Path $PSScriptRoot '..\..\ai-skills\herdr-orchestrate\scripts\install-herdr-templates.sh'
    $script:realSources = Join-Path $PSScriptRoot '..\..\ai-skills\herdr-orchestrate'
    $script:sh = Get-Command sh -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
    if (-not $script:sh) { $script:sh = Join-Path $env:ProgramFiles 'Git\bin\sh.exe' }

    # Writes a small source tree: one installed harness (probe cmd), one missing.
    function New-Sources([string]$Root) {
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $Root 'harnesses'), (Join-Path $Root 'roles')
        Set-Content -LiteralPath (Join-Path $Root 'harnesses\here.md') -Value "---`nharness: here`nprobe: cmd`ncommand: here-agent --yes`npaste_gap_ms: 900`n---`nnotes`n" -NoNewline
        Set-Content -LiteralPath (Join-Path $Root 'harnesses\gone.md') -Value "---`nharness: gone`nprobe: no-such-agent-xyz`ncommand: gone-agent`n---`n" -NoNewline
        Set-Content -LiteralPath (Join-Path $Root 'roles\dev.md') -Value "---`nrole: dev`ndescription: does work`nedits: yes`n---`nDev body.`n" -NoNewline
        Set-Content -LiteralPath (Join-Path $Root 'roles\look.md') -Value "---`nrole: look`ndescription: only looks`nedits: no`n---`nLook body.`n" -NoNewline
        Set-Content -LiteralPath (Join-Path $Root 'roles\_read-only.md') -Value "Shared read-only rules.`n" -NoNewline
    }

    function Invoke-Installer([hashtable]$Extra = @{}) {
        $params = @{ SourceRoot = $script:src; Destination = $script:dest; WarningAction = 'SilentlyContinue' }
        foreach ($k in $Extra.Keys) { $params[$k] = $Extra[$k] }
        @(& $script:installer @params)
    }

    # Runs install-herdr-templates.sh; returns its output lines, throws on failure.
    function Invoke-ShInstaller([string]$Source, [string]$Destination, [string[]]$Extra = @()) {
        $shArgs = @(($script:shInstaller -replace '\\', '/'), '--source', ($Source -replace '\\', '/'), '--dest', ($Destination -replace '\\', '/')) + $Extra
        $out = @(& $script:sh @shArgs 2>&1 | ForEach-Object { "$_" })
        if ($LASTEXITCODE -ne 0) { throw "sh installer failed ($LASTEXITCODE): $($out -join "`n")" }
        $out
    }

    # Source files that exercise the parsing rules: BOM, CRLF, duplicate and
    # mixed-case keys, empty and padded values, indented and empty bodies,
    # backslashes, printf directives and non-ASCII text.
    function New-TrickySources([string]$Root) {
        $null = New-Item -ItemType Directory -Force -Path (Join-Path $Root 'harnesses'), (Join-Path $Root 'roles')
        $bom = New-Object Text.UTF8Encoding $true
        $plain = New-Object Text.UTF8Encoding $false
        $uml = [string][char]0x00FC
        [IO.File]::WriteAllText((Join-Path $Root 'harnesses\tricky.md'), ("---`r`nharness: tricky`r`ncommand: run-it --dir 'C:\new\table' %s`r`nCommand: wrong`r`ncommand: second`r`npaste_gap_ms:`r`nstop: `t ctrl+c `t`r`n---`r`nnotes`r`n"), $bom)
        [IO.File]::WriteAllText((Join-Path $Root 'harnesses\plain.md'), "---`nprobe: no-such-agent-xyz`ncommand: plain`n---`n", $plain)
        [IO.File]::WriteAllText((Join-Path $Root 'roles\odd.md'), "---`ndescription: back\slash %d Gr${uml}e`nedits: no`n---`n`n  `n    indented first`n`tline\n`n`nlast line  `n `n`n", $plain)
        [IO.File]::WriteAllText((Join-Path $Root 'roles\empty.md'), "---`ndescription: header only`nedits: no`n---`n`n", $plain)
        [IO.File]::WriteAllText((Join-Path $Root 'roles\bare.md'), "No header here.`n", $bom)
        [IO.File]::WriteAllText((Join-Path $Root 'roles\caps.md'), "---`nDescription: ignored`nEdits: no`n---`nCaps body.`n", $plain)
        [IO.File]::WriteAllText((Join-Path $Root 'roles\_read-only.md'), "Shared rules.`r`n`r`n", $bom)
    }
}

Describe 'Install-HerdrTemplates' {
    BeforeEach {
        $script:src = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $script:dest = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        New-Sources $script:src
    }

    It 'generates harness-role templates and skips harnesses that are not installed' {
        $result = Invoke-Installer
        ($result | Where-Object Action -eq 'Added').Name | Sort-Object | Should -Be @('here-dev', 'here-look')
        ($result | Where-Object Action -eq 'Skipped').Name | Sort-Object | Should -Be @('gone-dev', 'gone-look')
        Test-Path (Join-Path $script:dest 'gone-dev.md') | Should -BeFalse
    }

    It 'resolves relative paths from the PowerShell location on both runs' {
        Push-Location -LiteralPath $TestDrive
        try {
            $paths = @{ SourceRoot = (Split-Path -Leaf $script:src); Destination = (Split-Path -Leaf $script:dest) }
            $null = Invoke-Installer $paths
            Test-Path -LiteralPath (Join-Path $script:dest 'here-dev.md') | Should -BeTrue
            (Invoke-Installer $paths | Where-Object Name -eq 'here-look').Action | Should -Be 'Unchanged'
        } finally { Pop-Location }
    }

    It 'rejects ambiguous harness-role filenames before creating the destination' {
        Copy-Item (Join-Path $script:src 'harnesses\here.md') (Join-Path $script:src 'harnesses\here-test.md')
        Copy-Item (Join-Path $script:src 'roles\dev.md') (Join-Path $script:src 'roles\test-dev.md')
        { Invoke-Installer } | Should -Throw '*ambiguous template name*here-test-dev*'
        if (-not $script:noSh) {
            { Invoke-ShInstaller $script:src $script:dest } | Should -Throw '*ambiguous template name*here-test-dev*'
        }
        Test-Path -LiteralPath $script:dest | Should -BeFalse
    }

    It 'writes the command, pass-through settings, marker and body' {
        $null = Invoke-Installer
        $text = [IO.File]::ReadAllText((Join-Path $script:dest 'here-dev.md'))
        $text | Should -BeExactly "---`ndescription: here dev: does work`ncommand: here-agent --yes`npaste_gap_ms: 900`nmanaged-by: herdr-orchestrate`n---`nDev body.`n"
    }

    It 'adds the shared read-only rules to read-only roles only' {
        $null = Invoke-Installer
        [IO.File]::ReadAllText((Join-Path $script:dest 'here-look.md')) | Should -Match "(?s)---`nShared read-only rules\.`n`nLook body\.`n$"
        [IO.File]::ReadAllText((Join-Path $script:dest 'here-dev.md')) | Should -Not -Match 'Shared read-only'
    }

    It 'writes BOM-less UTF-8 with LF line endings' {
        $null = Invoke-Installer
        $bytes = [IO.File]::ReadAllBytes((Join-Path $script:dest 'here-dev.md'))
        $bytes[0] | Should -Be ([byte][char]'-')
        $bytes -contains 13 | Should -BeFalse
    }

    It 'reports Unchanged on a second run and Updated after a source change' {
        $null = Invoke-Installer
        (Invoke-Installer | Where-Object Name -eq 'here-dev').Action | Should -Be 'Unchanged'
        Set-Content -LiteralPath (Join-Path $script:src 'roles\dev.md') -Value "---`ndescription: does more`nedits: yes`n---`nNew body.`n" -NoNewline
        (Invoke-Installer | Where-Object Name -eq 'here-dev').Action | Should -Be 'Updated'
        [IO.File]::ReadAllText((Join-Path $script:dest 'here-dev.md')) | Should -Match 'New body\.'
    }

    It 'includes missing harnesses with -IncludeMissing' {
        $result = Invoke-Installer @{ IncludeMissing = $true }
        ($result | Where-Object Action -eq 'Added').Count | Should -Be 4
    }

    It 'honors -Harness and -Role filters' {
        $result = Invoke-Installer @{ Harness = 'here'; Role = 'look' }
        $result.Name | Should -Be @('here-look')
    }

    It 'rejects unknown harness or role names' {
        { Invoke-Installer @{ Harness = 'HERE' } } | Should -Throw '*unknown harness*'
        { Invoke-Installer @{ Harness = 'nope' } } | Should -Throw '*Unknown harness*'
        { Invoke-Installer @{ Role = 'nope' } } | Should -Throw '*Unknown role*'
    }

    It 'never overwrites a template it does not manage unless -Force' {
        $null = New-Item -ItemType Directory -Force -Path $script:dest
        $mine = Join-Path $script:dest 'here-dev.md'
        Set-Content -LiteralPath $mine -Value "---`ncommand: my-own`n---`nmine`n" -NoNewline
        (Invoke-Installer | Where-Object Name -eq 'here-dev').Action | Should -Be 'Skipped'
        [IO.File]::ReadAllText($mine) | Should -Match 'my-own'
        (Invoke-Installer @{ Force = $true } | Where-Object Name -eq 'here-dev').Action | Should -Be 'Updated'
    }

    It 'removes stale managed templates but keeps unmanaged ones' {
        $null = New-Item -ItemType Directory -Force -Path $script:dest
        Set-Content -LiteralPath (Join-Path $script:dest 'old-role.md') -Value "---`ncommand: x`nmanaged-by: herdr-orchestrate`n---`n" -NoNewline
        Set-Content -LiteralPath (Join-Path $script:dest 'reviewer.md') -Value "---`ncommand: pi`n---`nmine`n" -NoNewline
        $result = Invoke-Installer
        ($result | Where-Object Action -eq 'Removed').Name | Should -Be @('old-role')
        Test-Path (Join-Path $script:dest 'reviewer.md') | Should -BeTrue
    }

    It 'does not remove stale templates when -Harness or -Role is set' {
        $stale = "---`ncommand: x`nmanaged-by: herdr-orchestrate`n---`n"
        $null = New-Item -ItemType Directory -Force -Path $script:dest
        $stalePath = Join-Path $script:dest 'old-role.md'
        [IO.File]::WriteAllText($stalePath, $stale)
        (Invoke-Installer @{ Harness = 'here' } | Where-Object Action -eq 'Removed') | Should -BeNullOrEmpty
        Test-Path -LiteralPath $stalePath | Should -BeTrue
        (Invoke-Installer @{ Role = 'look' } | Where-Object Action -eq 'Removed') | Should -BeNullOrEmpty
        Test-Path -LiteralPath $stalePath | Should -BeTrue
        if (-not $script:noSh) {
            $shDest = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
            $null = New-Item -ItemType Directory -Force -Path $shDest
            $shStalePath = Join-Path $shDest 'old-role.md'
            [IO.File]::WriteAllText($shStalePath, $stale)
            Invoke-ShInstaller $script:src $shDest @('--harness', 'here') | Where-Object { $_ -match '^Removed ' } | Should -BeNullOrEmpty
            Test-Path -LiteralPath $shStalePath | Should -BeTrue
            Invoke-ShInstaller $script:src $shDest @('--role', 'look') | Where-Object { $_ -match '^Removed ' } | Should -BeNullOrEmpty
            Test-Path -LiteralPath $shStalePath | Should -BeTrue
        }
    }

    It 'ignores PowerShell functions when probing harnesses' {
        function global:no-such-agent-xyz { }
        try {
            $result = Invoke-Installer
            ($result | Where-Object Name -eq 'gone-dev').Action | Should -Be 'Skipped'
            Test-Path -LiteralPath (Join-Path $script:dest 'gone-dev.md') | Should -BeFalse
        }
        finally {
            Remove-Item -Path 'Function:\global:no-such-agent-xyz' -ErrorAction SilentlyContinue
        }
    }

    It 'handles empty -Harness value without skipping everything' {
        $result = Invoke-Installer @{ Harness = '' }
        ($result | Where-Object Action -eq 'Added').Name | Sort-Object | Should -Be @('here-dev', 'here-look')
        if (-not $script:noSh) {
            $shDest = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
            # Windows PowerShell 5.1 drops empty native arguments and strips unescaped
            # double quotes (and pipes UTF-8 BOM/CRLF), so invoke via a tiny LF script.
            $runner = Join-Path $TestDrive 'empty-harness.sh'
            [IO.File]::WriteAllText($runner, 'exec sh "$1" --source "$2" --dest "$3" --harness ""' + "`n", (New-Object Text.UTF8Encoding $false))
            $shOut = @(& $script:sh ($runner -replace '\\', '/') ($script:shInstaller -replace '\\', '/') ($script:src -replace '\\', '/') ($shDest -replace '\\', '/') 2>&1 | ForEach-Object { "$_" })
            $LASTEXITCODE | Should -Be 0
            @($shOut | Where-Object { $_ -match '^Added ' }) | Should -HaveCount 2
            $shDestComma = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
            $shOutComma = Invoke-ShInstaller $script:src $shDestComma @('--harness', ',')
            @($shOutComma | Where-Object { $_ -match '^Added ' }) | Should -HaveCount 2
        }
    }

    It 'validates filters consistently in install-herdr-templates.sh' -Skip:$script:noSh {
        { Invoke-ShInstaller $script:src $script:dest @('--harness', 'HERE') } | Should -Throw '*unknown harness*'
        $repeatDest = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $null = Invoke-ShInstaller $script:src $repeatDest @('--harness', 'here', '--harness', 'gone', '--include-missing')
        (Get-ChildItem -LiteralPath $repeatDest -File | Sort-Object Name).Name | Should -Be @('gone-dev.md', 'gone-look.md', 'here-dev.md', 'here-look.md')
        $dryDest = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
        $null = Invoke-ShInstaller $script:src $dryDest @('--dry-run', '--include-missing')
        Test-Path -LiteralPath $dryDest | Should -BeFalse
    }

    It 'keeps managed templates of harnesses that are only not installed' {
        $null = Invoke-Installer @{ IncludeMissing = $true }
        $result = Invoke-Installer
        $result | Where-Object Action -eq 'Removed' | Should -BeNullOrEmpty
        Test-Path (Join-Path $script:dest 'gone-dev.md') | Should -BeTrue
    }

    It 'changes nothing with -WhatIf' {
        $null = Invoke-Installer @{ WhatIf = $true }
        Test-Path $script:dest | Should -BeFalse
    }

    It 'treats header keys case-sensitively, keeps the first duplicate and trims only blank lines' {
        New-TrickySources $script:src
        $null = Invoke-Installer @{ IncludeMissing = $true }
        $read = { param($n) [IO.File]::ReadAllText((Join-Path $script:dest "$n.md")) }
        & $read 'tricky-odd' | Should -BeExactly ("---`ndescription: tricky odd: back\slash %d Gr$([char]0x00FC)e`ncommand: run-it --dir 'C:\new\table' %s`nstop: ctrl+c`nmanaged-by: herdr-orchestrate`n---`nShared rules.`n`n    indented first`n`tline\n`n`nlast line  `n")
        & $read 'tricky-empty' | Should -BeExactly "---`ndescription: tricky empty: header only`ncommand: run-it --dir 'C:\new\table' %s`nstop: ctrl+c`nmanaged-by: herdr-orchestrate`n---`nShared rules.`n"
        & $read 'plain-bare' | Should -BeExactly "---`ndescription: plain bare: `ncommand: plain`nmanaged-by: herdr-orchestrate`n---`nNo header here.`n"
        & $read 'plain-caps' | Should -BeExactly "---`ndescription: plain caps: `ncommand: plain`nmanaged-by: herdr-orchestrate`n---`nCaps body.`n"
    }

    It 'rejects a source file whose header never closes' {
        Set-Content -LiteralPath (Join-Path $script:src 'roles\broken.md') -Value "---`ndescription: x`nbody`n" -NoNewline
        { Invoke-Installer } | Should -Throw '*Unclosed header*'
    }

    It 'rejects an unclosed header in a harness file with an unclosed-header error' {
        Set-Content -LiteralPath (Join-Path $script:src 'harnesses\broken.md') -Value "---`ncommand: x`n" -NoNewline
        { Invoke-Installer } | Should -Throw '*Unclosed header*'
        if (-not $script:noSh) {
            { Invoke-ShInstaller $script:src $script:dest } | Should -Throw '*unclosed header*'
        }
    }

    It 'produces the same bytes as install-herdr-templates.sh' -Skip:$script:noSh {
        foreach ($source in @($script:src, $script:realSources)) {
            if ($source -eq $script:src) { New-TrickySources $script:src }
            $psDest = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
            $shDest = Join-Path $TestDrive ([guid]::NewGuid().ToString('n'))
            $null = & $script:installer -SourceRoot $source -Destination $psDest -IncludeMissing -WarningAction SilentlyContinue
            $null = Invoke-ShInstaller $source $shDest @('--include-missing')
            $psFiles = @(Get-ChildItem -LiteralPath $psDest -File | Sort-Object Name)
            $shFiles = @(Get-ChildItem -LiteralPath $shDest -File | Sort-Object Name)
            $psFiles.Count | Should -BeGreaterThan 0
            ($shFiles.Name -join ',') | Should -BeExactly ($psFiles.Name -join ',')
            foreach ($f in $psFiles) {
                $shBytes = [IO.File]::ReadAllBytes((Join-Path $shDest $f.Name))
                [Convert]::ToBase64String($shBytes) | Should -BeExactly ([Convert]::ToBase64String([IO.File]::ReadAllBytes($f.FullName))) -Because $f.Name
            }
            # The sh script sees the PowerShell output as current, and vice versa.
            Invoke-ShInstaller $source $psDest @('--include-missing') | Where-Object { $_ -notmatch '^Unchanged ' } | Should -BeNullOrEmpty
            @(& $script:installer -SourceRoot $source -Destination $shDest -IncludeMissing -WarningAction SilentlyContinue | Where-Object Action -ne 'Unchanged') | Should -BeNullOrEmpty
        }
    }

    It 'removes the same stale templates as install-herdr-templates.sh' -Skip:$script:noSh {
        $stale = "---`ncommand: x`nmanaged-by: herdr-orchestrate`n---`n"
        foreach ($dir in @((Join-Path $TestDrive 'ps-stale'), (Join-Path $TestDrive 'sh-stale'))) {
            $null = New-Item -ItemType Directory -Force -Path $dir
            foreach ($n in 'here-gone', 'here-_read-only', 'nobody-dev', 'here-') { [IO.File]::WriteAllText((Join-Path $dir "$n.md"), $stale) }
            [IO.File]::WriteAllText((Join-Path $dir 'here-x.md'), "---`ncommand: x`nmanaged-by: herdr-orchestrate`n")
        }
        $null = & $script:installer -SourceRoot $script:src -Destination (Join-Path $TestDrive 'ps-stale') -IncludeMissing -WarningAction SilentlyContinue
        $null = Invoke-ShInstaller $script:src (Join-Path $TestDrive 'sh-stale') @('--include-missing')
        $left = { param($d) (Get-ChildItem -LiteralPath (Join-Path $TestDrive $d) -File | Sort-Object Name).Name -join ',' }
        & $left 'ps-stale' | Should -BeExactly 'gone-dev.md,gone-look.md,here-dev.md,here-look.md,here-x.md'
        & $left 'sh-stale' | Should -BeExactly (& $left 'ps-stale')
    }

    It 'builds a template for every real harness and role' {
        $script:src = $script:realSources
        $result = Invoke-Installer @{ IncludeMissing = $true }
        $harnessCount = @(Get-ChildItem (Join-Path $script:realSources 'harnesses') -Filter *.md).Count
        $roleCount = @(Get-ChildItem (Join-Path $script:realSources 'roles') -Filter *.md | Where-Object Name -notlike '_*').Count
        @($result | Where-Object Action -eq 'Added').Count | Should -Be ($harnessCount * $roleCount)
        foreach ($file in Get-ChildItem $script:dest -Filter *.md) {
            $text = [IO.File]::ReadAllText($file.FullName)
            $text | Should -Match "(?m)^command: \S"
            $text | Should -Match "(?m)^description: \S"
            [IO.File]::ReadAllBytes($file.FullName) | Where-Object { $_ -gt 127 } | Should -BeNullOrEmpty
        }
    }
}
