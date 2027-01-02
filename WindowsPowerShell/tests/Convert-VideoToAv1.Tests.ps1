BeforeAll {
    $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$null, [ref]$errors)
    if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }
    $definitions = $ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
            ($node.Name -like '*-Av1*' -or $node.Name -in 'Convert-VideoToAv1', 'Invoke-And')
    }, $true)
    foreach ($definition in $definitions) {
        . ([scriptblock]::Create($definition.Extent.Text))
    }
}

Describe 'Convert-VideoToAv1 planning' {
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

    It 'rejects an even VMAF stride before probing' {
        { Convert-VideoToAv1 -Path $folder -VmafSubsample 2 -DryRun } | Should -Throw '*odd*'
        Should -Invoke Assert-Av1Tools -Times 0 -Exactly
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

Describe 'Convert-VideoToAv1 in Invoke-And' {
    BeforeEach {
        $previousExit = Get-Variable LASTEXITCODE -Scope Global -ErrorAction Ignore
        if ($previousExit) { $previousCode = $previousExit.Value }
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([guid]::NewGuid().ToString()))).FullName
        $work = Join-Path $folder 'work'
        $original = Join-Path $folder 'movie.mp4'
        $failedInput = Join-Path $folder 'broken.mp4'
        [IO.File]::WriteAllText($original, 'original footage')
        Mock Assert-Av1Tools { 'FFmpeg; ffprobe' }
        Mock New-Av1Workspace { [IO.Directory]::CreateDirectory($work).FullName }
        Mock Get-Av1Media {
            $codec = if ([IO.Path]::GetDirectoryName($Path) -eq $work) { 'av1' } else { 'h264' }
            [pscustomobject]@{
                Codec = $codec; Duration = 60; BitRate = 4000000
                StreamCount = 1; VideoCount = 1; AudioCount = 0; SubtitleCount = 0
                AttachmentCount = 0; DataCount = 0; ChapterCount = 0
            }
        }
        Mock Invoke-Av1Process {
            if ($Arguments -contains $failedInput) {
                return [pscustomobject]@{ ExitCode = 1; StdErr = 'decode failed' }
            }
            if ($Arguments[-1] -ne 'NUL') { [IO.File]::WriteAllText($Arguments[-1], 'encoded') }
            [pscustomobject]@{ ExitCode = 0; StdErr = '' }
        }
        Mock Get-Av1Vmaf { [pscustomobject]@{ Average = 95.25; Minimum = 80.0 } }
    }

    AfterEach {
        if ($previousExit) { Set-Variable LASTEXITCODE -Scope Global -Value $previousCode }
        else { Remove-Variable LASTEXITCODE -Scope Global -ErrorAction Ignore }
        [IO.Directory]::Exists($work) | Should -BeFalse
    }

    It 'continues after an encode failure and publishes beside an existing scored file' {
        [IO.File]::WriteAllText($failedInput, 'unreadable footage')
        $existing = Join-Path $folder 'movie.95.25.av1.r.mkv'
        [IO.File]::WriteAllText($existing, 'previous encode')
        # Do not rely on filesystem enumeration order for the failed first item.
        Mock Get-Av1Candidates { Get-Item -LiteralPath $failedInput, $original }

        $result = @(Invoke-And { Convert-VideoToAv1 -Path $folder -DeleteSafe -Confirm:$false } { 'next' })

        $result | Should -Be @('next', 0)
        [IO.File]::ReadAllText($failedInput) | Should -BeExactly 'unreadable footage'
        [IO.File]::ReadAllText($existing) | Should -BeExactly 'previous encode'
        $published = @(Get-ChildItem -LiteralPath $folder -Filter '*.mkv' | Where-Object FullName -ne $existing)
        $published.Count | Should -Be 1
        $published[0].Name | Should -Match '^movie\.95\.25\.av1\.r\.\d{8}_\d{6}\.mkv$'
        [IO.File]::ReadAllText($published[0].FullName) | Should -BeExactly 'encoded'
        [IO.File]::Exists($original) | Should -BeFalse
        Get-Content -LiteralPath (Get-ChildItem -LiteralPath $folder -Filter '*.log').FullName -Raw |
            Should -Match 'converted: 1; failed: 1'
    }

    It 'propagates scoring cancellation, stops the chain and keeps the original' {
        Mock Get-Av1Vmaf { throw [OperationCanceledException]::new('scoring cancelled') }
        $chain = @{ Continued = $false }

        { Invoke-And { Convert-VideoToAv1 -Path $folder -DeleteAlways -Confirm:$false } { $chain.Continued = $true } } |
            Should -Throw '*scoring cancelled*'

        $chain.Continued | Should -BeFalse
        [IO.File]::ReadAllText($original) | Should -BeExactly 'original footage'
        Get-ChildItem -LiteralPath $folder -Filter '*.mkv' | Should -BeNullOrEmpty
    }

    It 'streams ffmpeg pass 1 and pass 2 lines live with trimmed padding and no duplication' {
        $streamedCalls = @{ Count = 0 }
        Mock Invoke-Av1Process {
            $errText = if ($Arguments -contains '1') {
                "Svt[info]: pass 1 start`r`nframe=   50 speed=1.5x    `r`n"
            } else {
                "Svt[info]: pass 2 start`r`nframe=  100 speed=2.0x    `r`n"
            }
            if ($OnLine) {
                $streamedCalls.Count++
                foreach ($line in ($errText -split '\r?\n')) {
                    & $OnLine $line
                }
            }
            if ($Arguments[-1] -ne 'NUL') { [IO.File]::WriteAllText($Arguments[-1], 'encoded') }
            [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = $errText }
        }

        Convert-VideoToAv1 -Path $folder -Confirm:$false

        $streamedCalls.Count | Should -Be 2
        $logText = [IO.File]::ReadAllLines((Get-ChildItem -LiteralPath $folder -Filter '*.log').FullName)
        foreach ($expected in 'Svt[info]: pass 1 start', 'frame=   50 speed=1.5x', 'Svt[info]: pass 2 start', 'frame=  100 speed=2.0x') {
            $hits = @($logText | Where-Object { $_ -match ('^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \+\d+\.\d+s\] ' + [regex]::Escape($expected) + '$') })
            $hits.Count | Should -Be 1
        }
    }
}

Describe 'Invoke-Av1Encode two-pass stream order' {
    BeforeDiscovery {
        $hasRealSvtAv1 = $false
        if ((Get-Command ffmpeg -CommandType Application -ErrorAction SilentlyContinue) -and
            (Get-Command ffprobe -CommandType Application -ErrorAction SilentlyContinue)) {
            $encoders = & ffmpeg -hide_banner -encoders 2>&1
            if ($LASTEXITCODE -eq 0 -and ($encoders -match '^\s*\S+\s+libsvtav1\s')) {
                $hasRealSvtAv1 = $true
            }
        }
    }

    It 'encodes a synthetic audio-first MKV in two-pass mode with preserved audio' -Skip:(-not $hasRealSvtAv1) {
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([guid]::NewGuid().ToString()))).FullName
        $workspace = [IO.Directory]::CreateDirectory((Join-Path $folder 'work')).FullName
        $source = Join-Path $folder 'audio-first.mkv'

        $synth = Invoke-Av1Process ffmpeg @(
            '-hide_banner', '-nostdin', '-y', '-loglevel', 'error',
            '-f', 'lavfi', '-i', 'anullsrc=r=48000:cl=stereo:d=0.4',
            '-f', 'lavfi', '-i', 'testsrc=s=128x128:r=25:d=0.4',
            '-map', '0:a', '-map', '1:v',
            '-c:a', 'pcm_s16le', '-c:v', 'mpeg4', $source
        )
        $synth.ExitCode | Should -Be 0

        $order = Invoke-Av1Process ffprobe @('-v', 'error', '-show_entries', 'stream=codec_type', '-of', 'csv=p=0', '-i', $source)
        $order.ExitCode | Should -Be 0
        @($order.StdOut.Trim() -split '\r?\n') | Should -Be @('audio', 'video')

        $media = Get-Av1Media -Path $source
        $media | Should -Not -BeNullOrEmpty
        $media.VideoCount | Should -Be 1
        $media.AudioCount | Should -Be 1

        $item = [pscustomobject]@{
            Source = $source
            File = Get-Item -LiteralPath $source
            Media = $media
            TargetKbps = 250
        }

        $encoded = Invoke-Av1Encode -Item $item -Workspace $workspace -Log @{}
        $encoded | Should -Not -BeNullOrEmpty
        $encoded.Exists | Should -BeTrue

        $outMedia = Get-Av1Media -Path $encoded.FullName
        $outMedia | Should -Not -BeNullOrEmpty
        $outMedia.Codec | Should -BeExactly 'av1'
        $outMedia.VideoCount | Should -Be 1
        $outMedia.AudioCount | Should -Be 1
        $outMedia.StreamCount | Should -Be $media.StreamCount
    }
}
