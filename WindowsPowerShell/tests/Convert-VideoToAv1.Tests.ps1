Describe 'Convert-VideoToAv1 planning' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$null, [ref]$errors)
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }
        $definitions = $ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                ($node.Name -like '*-Av1*' -or $node.Name -eq 'Convert-VideoToAv1')
        }, $true)
        foreach ($definition in $definitions) {
            . ([scriptblock]::Create($definition.Extent.Text))
        }
    }

    BeforeEach {
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([guid]::NewGuid().ToString()))).FullName
        $nested = [IO.Directory]::CreateDirectory((Join-Path $folder 'season [2]')).FullName
        $sources = @{
            h264 = Join-Path $folder 'first.mp4'
            hevc = Join-Path $nested 'second [1].mkv'
            vp9  = Join-Path $nested 'third.webm'
            av1  = Join-Path $folder 'fourth.mp4'
        }
        foreach ($file in $sources.Values) { [IO.File]::WriteAllText($file, ('x' * 1000)) }
        Mock Assert-Av1Tools { 'FFmpeg; ffprobe' }
        Mock Get-Av1Media {
            $codec = switch ([IO.Path]::GetFileNameWithoutExtension($Path)) {
                'first'      { 'h264' }
                'second [1]' { 'hevc' }
                'third'      { 'vp9' }
                'fourth'     { 'av1' }
                default      { throw "Unexpected probe: $Path" }
            }
            [pscustomobject]@{
                Codec = $codec; BitRate = 4000000; AudioBitRate = 128000
                Duration = 60; Width = 1920; Height = 1080; Fps = 30
            }
        }
        Mock Start-Av1Process { throw 'Planning must not start a native process after mocked preflight and probe' }
    }

    AfterEach {
        Should -Invoke Start-Av1Process -Times 0 -Exactly
        @(Get-ChildItem -LiteralPath $folder -Recurse -Force).Count | Should -Be 5
        foreach ($file in $sources.Values) { [IO.File]::ReadAllText($file) | Should -BeExactly ('x' * 1000) }
    }

    It 'returns only H.264 and HEVC plans by default, including nested literal paths' {
        $plans = @(Convert-VideoToAv1 -Path $folder -DryRun)
        $plans.Count | Should -Be 2
        $avc = $plans | Where-Object Source -eq $sources.h264
        $avc.Codec | Should -Be 'h264'
        $avc.TargetKbps | Should -Be 2800
        $avc.EstimatedBytes | Should -Be 700
        $hevc = $plans | Where-Object Source -eq $sources.hevc
        $hevc.Codec | Should -Be 'hevc'
        $hevc.TargetKbps | Should -Be 3200
        $hevc.EstimatedBytes | Should -Be 800
    }

    It 'includes other codecs with Everything but skips AV1 even without an AV1 filename suffix' {
        $plans = @(Convert-VideoToAv1 -Path $folder -Everything -Quality Low -DryRun)
        $plans.Count | Should -Be 3
        $plans.Source | Should -Contain $sources.h264
        $plans.Source | Should -Contain $sources.hevc
        $plans.Source | Should -Not -Contain $sources.av1
        $vp9 = $plans | Where-Object Source -eq $sources.vp9
        $vp9.Codec | Should -Be 'vp9'
        $vp9.TargetKbps | Should -Be 2400
        $vp9.EstimatedBytes | Should -Be 600
    }

    It 'honors WhatIf even with source deletion enabled' {
        Convert-VideoToAv1 -Path $folder -DeleteAlways -WhatIf -ErrorAction Stop
    }

    It 'rejects TryCrfFirst with quality <Quality>' -ForEach @('Low', '1GB', '2GB', '4GB' | ForEach-Object { @{ Quality = $_ } }) {
        { Convert-VideoToAv1 -Path $folder -DryRun -TryCrfFirst -Quality $Quality -ErrorAction Stop } | Should -Throw
    }

    It 'rejects simultaneous <First> and <Second>' -ForEach @(
        @{ First = 'DeleteOriginal'; Second = 'DeleteSafe' }
        @{ First = 'DeleteOriginal'; Second = 'DeleteAlways' }
        @{ First = 'DeleteSafe'; Second = 'DeleteAlways' }
    ) {
        $options = @{ $First = $true; $Second = $true }
        { Convert-VideoToAv1 -Path $folder -DryRun @options -ErrorAction Stop } | Should -Throw
    }
}
