Describe 'Document sibling discovery' {
    BeforeAll {
        $finder = Join-Path $PSScriptRoot '..\..\ai-skills\polish-document\scripts\find-related-files.ps1'
    }

    It 'returns a JSON array for <Count> candidates' -ForEach @(
        @{ Count = 0 }
        @{ Count = 1 }
        @{ Count = 2 }
    ) {
        $folder = New-Item -ItemType Directory -Path (Join-Path $TestDrive "case-$Count")
        $target = New-Item -ItemType File -Path (Join-Path $folder.FullName 'report.md')
        if ($Count -ge 1) { New-Item -ItemType File -Path (Join-Path $folder.FullName 'report.pdf') | Out-Null }
        if ($Count -ge 2) { New-Item -ItemType File -Path (Join-Path $folder.FullName 'report-ko.md') | Out-Null }

        $json = & $finder -TargetPath $target.FullName -OutputFormat Json
        $json | Should -Match '(?s)^\s*\[.*\]\s*$'
        # Wrap the array to avoid ConvertFrom-Json enumerating it on PowerShell 5.1.
        $parsed = ('{"items":' + $json + '}') | ConvertFrom-Json
        $parsed.items.Count | Should -Be $Count
        if ($Count -ge 1) { $parsed.items[0].Relationship | Should -Be 'exact-stem' }
        if ($Count -ge 2) { $parsed.items[1].Relationship | Should -Be 'locale-neutral-stem' }
    }
}
