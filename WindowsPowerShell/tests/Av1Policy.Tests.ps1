Describe 'AV1 encoding policy' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$null, [ref]$errors)
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }
        $definitions = $ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -like '*-Av1*'
        }, $true)
        foreach ($definition in $definitions) {
            . ([scriptblock]::Create($definition.Extent.Text))
        }
    }

    Context 'Verified output smaller than the source' {
        It 'applies deletion rules at average <Average> and minimum <Minimum>' -ForEach @(
            @{ Average = 69.99; Minimum = 55;    Original = 'DiscardOutput'; Safe = 'DiscardOutput'; Always = 'DiscardOutput' }
            @{ Average = 70;    Minimum = 55;    Original = 'DiscardOutput'; Safe = 'KeepBoth';      Always = 'DeleteSource' }
            @{ Average = 92.99; Minimum = 55;    Original = 'DiscardOutput'; Safe = 'KeepBoth';      Always = 'DeleteSource' }
            @{ Average = 93;    Minimum = 54.99; Original = 'DiscardOutput'; Safe = 'DiscardOutput'; Always = 'DiscardOutput' }
            @{ Average = 93;    Minimum = 55;    Original = 'DeleteSource';  Safe = 'DeleteSource';  Always = 'DeleteSource' }
        ) {
            $score = [pscustomobject]@{ Average = $Average; Minimum = $Minimum }
            Get-Av1Decision -Mode None -Score $score | Should -BeExactly 'KeepBoth'
            Get-Av1Decision -Mode DeleteOriginal -Score $score | Should -BeExactly $Original
            Get-Av1Decision -Mode DeleteSafe -Score $score | Should -BeExactly $Safe
            Get-Av1Decision -Mode DeleteAlways -Score $score | Should -BeExactly $Always
        }

        It 'preserves the source when scoring fails, even with DeleteAlways' {
            Get-Av1Decision -Mode None -Score $null | Should -BeExactly 'KeepBoth'
            Get-Av1Decision -Mode DeleteOriginal -Score $null | Should -BeExactly 'DiscardOutput'
            Get-Av1Decision -Mode DeleteSafe -Score $null | Should -BeExactly 'KeepBoth'
            Get-Av1Decision -Mode DeleteAlways -Score $null | Should -BeExactly 'KeepBoth'
        }
    }

    Context 'VMAF window scoring' {
        BeforeEach {
            $scoring = @{
                Distorted = 'encoded.mkv'; Reference = 'source.mkv'; Log = @{}
                Duration = 60; Mode = 'Sequential'; Jobs = 1; Partitions = 2; Subsample = 1
            }
            $results = [Collections.Generic.Queue[object]]::new()
            $windowed = [Collections.Generic.List[bool]]::new()
            $logged = [Collections.Generic.List[string]]::new()
            $startedArgs = [Collections.Generic.List[object]]::new()
            $process = [pscustomobject]@{}
            $process | Add-Member ScriptMethod WaitForExit { $true }

            function Write-Av1Log { param($Message) $logged.Add($Message) }
            function Start-Av1Process {
                param($Exe, $Arguments, [switch]$StreamLines)
                $windowed.Add($Arguments -contains '-ss')
                $startedArgs.Add([pscustomobject]@{ Arguments = $Arguments; StreamLines = $StreamLines.IsPresent })
                [pscustomobject]@{ Process = $process; Result = $results.Dequeue() }
            }
            function Wait-Av1Process {
                param($Job, [scriptblock]$OnLine)
                if ($OnLine -and $Job.Result.StdErr) {
                    foreach ($line in ($Job.Result.StdErr -split '\r?\n')) {
                        & $OnLine $line
                    }
                }
                $Job.Result
            }
        }

        It 'uses the last libvmaf score when stderr contains multiple matches' {
            $results.Enqueue(@{ ExitCode = 0; StdErr = "[libvmaf] VMAF score: 81`r`n[Parsed_libvmaf_2 @ abc] VMAF score: 96.237" })
            $score = Get-Av1Vmaf @scoring
            $score.Average | Should -Be 96.24
            $score.Minimum | Should -Be 96.24
        }

        It 'weights the average by window duration and retains the lowest score' {
            $scoring.Mode = 'Full'
            # The extra microsecond in the second window tips the mean above 85.125.
            $scoring.Duration = 1.000001
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 80' })
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 90.25' })
            $score = Get-Av1Vmaf @scoring
            $score.Average | Should -Be 85.13
            $score.Minimum | Should -Be 80
        }

        It 'discards partial scores and retries the whole video after a failed window' {
            $scoring.Mode = 'Full'
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 70' })
            $results.Enqueue(@{ ExitCode = 1; StdErr = '[libvmaf] VMAF score: 99' })
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 94' })
            $score = Get-Av1Vmaf @scoring
            ($windowed -join ',') | Should -Be 'True,True,False'
            $score.Average | Should -Be 94
            $score.Minimum | Should -Be 94
        }

        It 'retains a genuine zero-score window without falling back to sequential' {
            $scoring.Mode = 'Full'
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 99' })
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 0.00' })
            $score = Get-Av1Vmaf @scoring
            ($windowed -join ',') | Should -Be 'True,True'
            $score.Average | Should -Be 49.5
            $score.Minimum | Should -Be 0
            Get-Av1Decision -Mode DeleteAlways -Score $score | Should -BeExactly 'DiscardOutput'
        }

        It 'returns a measured zero score in sequential mode' {
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 0' })
            $score = Get-Av1Vmaf @scoring
            $score.Average | Should -Be 0
            $score.Minimum | Should -Be 0
        }

        It 'stops all remaining active windows even when one Stop-Av1Process fails' {
            $scoring.Mode = 'Full'
            $scoring.Jobs = 3
            $scoring.Partitions = 3
            $stopped = [Collections.Generic.List[object]]::new()
            $results.Enqueue(@{ ExitCode = 1; StdErr = 'window failed' })
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 95' })
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 96' })
            function Stop-Av1Process {
                param($Job)
                $stopped.Add($Job)
                if ($stopped.Count -eq 1) { throw 'stop failed' }
            }

            { Get-Av1Vmaf @scoring } | Should -Throw '*stop failed*'
            $stopped.Count | Should -Be 2
        }

        It 'returns null for a missing or invalid sequential score: <Diagnostic>' -ForEach @(
            @{ Diagnostic = '[other] VMAF score: 97' }
            @{ Diagnostic = '[libvmaf] VMAF score: -1' }
            @{ Diagnostic = '[libvmaf] VMAF score: 100.01' }
        ) {
            $results.Enqueue(@{ ExitCode = 0; StdErr = $Diagnostic })
            $score = Get-Av1Vmaf @scoring
            $null -eq $score | Should -BeTrue
        }

        It 'logs per-window progress in Full mode and keeps -nostats' {
            $scoring.Mode = 'Full'
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 80' })
            $results.Enqueue(@{ ExitCode = 0; StdErr = '[libvmaf] VMAF score: 90.25' })
            $score = Get-Av1Vmaf @scoring
            $score.Average | Should -Be 85.12
            $logged | Should -Contain 'VMAF window 1/2: 80.00'
            $logged | Should -Contain 'VMAF window 2/2: 90.25'
            foreach ($call in $startedArgs) {
                $call.StreamLines | Should -BeFalse
                $call.Arguments | Should -Contain '-nostats'
            }
        }

        It 'streams only frame= progress lines in sequential mode with -stats_period 180' {
            $scoring.Mode = 'Sequential'
            $results.Enqueue(@{
                ExitCode = 0
                StdErr   = "Input #0, matroska, from 'encoded.mkv':`n  Stream #0:0: Video: av1`nframe=   42 fps=20.0 q=-0.0 size=N/A time=00:00:01.68    `n[Parsed_libvmaf_2 @ abc] VMAF score: 95.12"
            })
            $score = Get-Av1Vmaf @scoring
            $score.Average | Should -Be 95.12
            $startedArgs.Count | Should -Be 1
            $startedArgs[0].StreamLines | Should -BeTrue
            $startedArgs[0].Arguments | Should -Contain '-stats'
            $startedArgs[0].Arguments | Should -Contain '-stats_period'
            $startedArgs[0].Arguments | Should -Contain '180'
            $logged | Should -Contain 'VMAF: frame=   42 fps=20.0 q=-0.0 size=N/A time=00:00:01.68'
            @($logged | Where-Object { $_ -like '*Stream #0:0*' -or $_ -like '*Input #0*' }).Count | Should -Be 0
        }
    }

    Context 'Bitrate and estimated size' {
        It 'scales <Codec> at <Rate> bps for <Quality> using the rounded, floored bitrate' -ForEach @(
            @{ Codec = 'h264'; Quality = 'Normal'; Rate = 2000000; Kbps = 1400 }
            @{ Codec = 'h264'; Quality = 'Low';    Rate = 2000000; Kbps = 1200 }
            @{ Codec = 'hevc'; Quality = 'Normal'; Rate = 2000000; Kbps = 1600 }
            @{ Codec = 'hevc'; Quality = 'Low';    Rate = 2000000; Kbps = 1400 }
            @{ Codec = 'h265'; Quality = 'Normal'; Rate = 2000000; Kbps = 1600 }
            @{ Codec = 'vp9';  Quality = 'Low';    Rate = 2000000; Kbps = 1200 }
            @{ Codec = 'h264'; Quality = 'Normal'; Rate = 2015000; Kbps = 1411 }
            @{ Codec = 'h264'; Quality = 'Normal'; Rate = 300000;  Kbps = 250 }
            @{ Codec = 'hevc'; Quality = 'Low';    Rate = 300000;  Kbps = 250 }
        ) {
            $media = [pscustomobject]@{ Codec = $Codec; BitRate = $Rate }
            $target = Get-Av1Target -Media $media -Bytes ($Rate * 100) -Quality $Quality
            $target.TargetKbps | Should -Be $Kbps
            $target.EstimatedBytes | Should -Be ($Kbps * 100000)
        }

        It 'budgets decimal <Quality> over <Duration> seconds after reserving audio' -ForEach @(
            @{ Quality = '1GB'; Duration = 4000;  Kbps = 1808; Limit = 1000000000L }
            @{ Quality = '2GB'; Duration = 4000;  Kbps = 3808; Limit = 2000000000L }
            @{ Quality = '4GB'; Duration = 4000;  Kbps = 7808; Limit = 4000000000L }
            @{ Quality = '1GB'; Duration = 25000; Kbps = 128;  Limit = 1000000000L }
            @{ Quality = '1GB'; Duration = 50000; Kbps = 250;  Limit = 1000000000L }
        ) {
            $media = [pscustomobject]@{ Codec = 'h264'; BitRate = 12000000; AudioBitRate = 192000; Duration = $Duration }
            $target = Get-Av1Target -Media $media -Bytes 6000000000L -Quality $Quality
            $target.TargetKbps | Should -Be $Kbps
            $target.EstimatedBytes | Should -Be $Limit
        }

        It 'retains the normal HEVC target when its estimate is <Estimate> bytes' -ForEach @(
            @{ Size = 1000000000; Estimate = 800000000 }
            @{ Size = 1250000000; Estimate = 1000000000 }
        ) {
            $media = [pscustomobject]@{ Codec = 'hevc'; BitRate = 4000000; AudioBitRate = 128000; Duration = 2000 }
            $target = Get-Av1Target -Media $media -Bytes $Size -Quality '1GB'
            $target.TargetKbps | Should -Be 3200
            $target.EstimatedBytes | Should -Be $Estimate
        }
    }

    Context 'CRF from bits per pixel per frame' {
        It 'selects CRF <Crf> for <Rate> bps at 25.6 million pixels per second' -ForEach @(
            @{ Rate = 1279999; Crf = 32 }
            @{ Rate = 1280000; Crf = 30 }
            @{ Rate = 2047999; Crf = 30 }
            @{ Rate = 2048000; Crf = 28 }
            @{ Rate = 3071999; Crf = 28 }
            @{ Rate = 3072000; Crf = 26 }
            @{ Rate = 5119999; Crf = 26 }
            @{ Rate = 5120000; Crf = 24 }
        ) {
            $media = [pscustomobject]@{ Width = 1280; Height = 800; Fps = 25; BitRate = $Rate }
            Get-Av1Crf -Media $media | Should -Be $Crf
        }

        It 'falls back to CRF 30 when <Field> is unavailable' -ForEach @(
            @{ Field = 'Width' }
            @{ Field = 'Height' }
            @{ Field = 'Fps' }
            @{ Field = 'BitRate' }
        ) {
            $media = [pscustomobject]@{ Width = 1280; Height = 800; Fps = 25; BitRate = 6000000 }
            $media.$Field = 0
            Get-Av1Crf -Media $media | Should -Be 30
        }
    }
}
