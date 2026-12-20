BeforeAll {
    $script:installer = Join-Path $PSScriptRoot '..\..\ai-skills\herdr-orchestrate\scripts\Install-HerdrTemplates.ps1'
    $script:realSources = Join-Path $PSScriptRoot '..\..\ai-skills\herdr-orchestrate'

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
