Describe 'Convert-VideoToAv1AbAv1' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$null, [ref]$errors)
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }
        $definitions = $ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                ($node.Name -like '*-Av1*' -or $node.Name -in 'Convert-VideoToAv1AbAv1', 'Invoke-And')
        }, $true)
        foreach ($definition in $definitions) {
            . ([scriptblock]::Create($definition.Extent.Text))
        }

        # Keep the Invoke-And error delta free of mocking framework activity.
        function Assert-Av1Tools {
            param([switch]$Auto, [switch]$Filter)
            if ($batch.Mode -eq 'preflight') { throw 'Missing FFmpeg encoder: libopus' }
            'test tools'
        }

        function New-Av1Workspace {
            $dir = Join-Path $batch.Temp ([guid]::NewGuid().ToString())
            [IO.Directory]::CreateDirectory($dir).FullName
        }

        function Invoke-Av1Process {
            param([string]$Exe, [string[]]$Arguments, [string]$WorkingDirectory, [scriptblock]$OnLine)
            $result = [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = '' }
            $file = $Arguments[-1]
            switch ($Exe) {
                'ffprobe' {
                    $contents = [IO.File]::ReadAllText($file)
                    if ($contents -eq 'damaged') {
                        $batch.BadProbes++
                        $result.ExitCode = 1
                        $result.StdErr = 'Invalid data found when processing input'
                        return $result
                    }
                    $codec = if ($contents -eq 'original video') { 'h264' } else { 'av1' }
                    $streams = @(@{ codec_type = 'video'; codec_name = $codec })
                    if ($contents -ne 'no audio') { $streams += @{ codec_type = 'audio'; codec_name = 'opus' } }
                    $result.StdOut = ConvertTo-Json -Depth 4 -InputObject @{
                        streams = $streams; format = @{ duration = '60'; size = $contents.Length }; chapters = @()
                    }
                }
                'ffmpeg' {
                    $batch.Remuxes++
                    $batch.Remux = $file
                    [IO.File]::Copy($Arguments[$Arguments.IndexOf('-i') + 1], $file)
                }
                'ab-av1' {
                    $batch.Inputs += $Arguments[$Arguments.IndexOf('-i') + 1]
                    $target = $Arguments[$Arguments.IndexOf('-o') + 1]
                    if ($WorkingDirectory -ne [IO.Path]::GetDirectoryName($target) -or
                        $WorkingDirectory -ne $Arguments[$Arguments.IndexOf('--temp-dir') + 1]) {
                        throw 'Encoder scratch files must stay in its workspace'
                    }
                    if ($batch.Inputs.Count -eq 1 -and $batch.Mode -in 'crf', 'retry', 'missing', 'failed') {
                        [IO.File]::WriteAllText($target, 'partial')
                        $result.ExitCode = 1
                        $result.StdErr = if ($batch.Mode -eq 'crf') {
                            "search failed`nError: Failed to find a suitable crf (max size exceeded)"
                        } else { "line one`ninvalid timestamps" }
                    } elseif ($batch.Mode -eq 'failed') {
                        $result.ExitCode = 1
                        $result.StdErr = "line one`nencode interrupted"
                        [IO.File]::WriteAllText($target, 'truncated')
                    } elseif ($batch.Mode -ne 'missing') {
                        [IO.File]::WriteAllText($target, $batch.Encoded)
                        $result.StdErr = "encoding sample 1/2 crf 30`nencoding sample 2/2 crf 30"
                        $result.StdOut = 'Encoded 1.00 MiB (50%)'
                    }
                    if ($OnLine) {
                        $batch.Streamed++
                        foreach ($text in $result.StdOut, $result.StdErr) {
                            if ($text) {
                                foreach ($line in ($text -split '\r?\n')) {
                                    & $OnLine $line
                                }
                            }
                        }
                    }
                }
                default { throw "Unexpected native application: $Exe" }
            }
            return $result
        }
    }

    BeforeEach {
        $previousExit = Get-Variable LASTEXITCODE -Scope Global -ErrorAction Ignore
        if ($previousExit) { $savedExit = $previousExit.Value }
        $root = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([guid]::NewGuid().ToString()))).FullName
        $library = [IO.Directory]::CreateDirectory((Join-Path $root 'media [1]')).FullName
        $original = Join-Path $library 'video [2].mp4'
        $destination = Join-Path $library 'video [2].av1.mkv'
        [IO.File]::WriteAllText($original, 'original video')
        $batch = @{
            Temp = [IO.Directory]::CreateDirectory((Join-Path $root 'temp')).FullName
            Mode = 'success'; Encoded = 'fresh'; Inputs = @(); Remuxes = 0; BadProbes = 0; Streamed = 0; Continued = $false
        }
        [IO.File]::WriteAllText((Join-Path $batch.Temp 'unrelated.mkv'), 'keep')
    }

    AfterEach {
        if ($previousExit) { $global:LASTEXITCODE = $savedExit }
        else { Remove-Variable LASTEXITCODE -Scope Global -ErrorAction Ignore }
        $remaining = [IO.Directory]::GetFileSystemEntries($batch.Temp)
        $remaining.Count | Should -Be 1
        [IO.File]::ReadAllText((Join-Path $batch.Temp 'unrelated.mkv')) | Should -BeExactly 'keep'
    }

    It 'does not retry or publish a partial when the CRF search is exhausted' {
        $batch.Mode = 'crf'
        $chain = @(Invoke-And { Convert-VideoToAv1AbAv1 -Path $library -DeleteOriginal } { 'continued' })
        $chain | Should -Contain 'continued'
        $chain[-1] | Should -Be 0
        $batch.Inputs.Count | Should -Be 1
        $batch.Remuxes | Should -Be 0
        [IO.File]::ReadAllText($original) | Should -BeExactly 'original video'
        [IO.File]::Exists($destination) | Should -BeFalse
    }

    It 'retries from a verified remux and replaces the original only with the fresh smaller result' {
        $batch.Mode = 'retry'
        Convert-VideoToAv1AbAv1 -Path $library -DeleteOriginal
        $batch.Remuxes | Should -Be 1
        $batch.Inputs.Count | Should -Be 2
        $batch.Inputs[0] | Should -Be $original
        $batch.Inputs[1] | Should -Be $batch.Remux
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'fresh'
        [IO.File]::Exists($original) | Should -BeFalse
    }

    It 'rejects a <Mode> retry even when the first attempt left a probeable partial' -TestCases @(
        @{ Mode = 'missing' }
        @{ Mode = 'failed' }
    ) {
        param($Mode)
        $batch.Mode = $Mode
        $chain = @(Invoke-And { Convert-VideoToAv1AbAv1 -Path $library -DeleteOriginal } { 'continued' })
        $chain | Should -Contain 'continued'
        $batch.Inputs.Count | Should -Be 2
        $batch.Remuxes | Should -Be 1
        [IO.File]::ReadAllText($original) | Should -BeExactly 'original video'
        [IO.File]::Exists($destination) | Should -BeFalse
    }

    It 'keeps only the original for <Reason> under DeleteOriginal' -TestCases @(
        @{ Reason = 'missing audio'; Payload = 'no audio' }
        @{ Reason = 'equal size'; Payload = 'encoded video!' }
        @{ Reason = 'larger output'; Payload = 'larger encoded video' }
    ) {
        param($Reason, $Payload)
        $batch.Encoded = $Payload
        Convert-VideoToAv1AbAv1 -Path $library -DeleteOriginal
        $batch.Inputs.Count | Should -Be 1
        [IO.File]::ReadAllText($original) | Should -BeExactly 'original video'
        [IO.File]::Exists($destination) | Should -BeFalse
    }

    It 'continues the batch and chain after damaged input and preserves both files by default' {
        $bad = Join-Path $library 'a.mp4'
        [IO.File]::WriteAllText($bad, 'damaged')
        $batch.Encoded = 'larger encoded video'
        $chain = @(Invoke-And { Convert-VideoToAv1AbAv1 -Path $library } { 'continued' })
        $chain | Should -Contain 'continued'
        $chain[-1] | Should -Be 0
        $batch.BadProbes | Should -Be 1
        $batch.Inputs.Count | Should -Be 1
        [IO.File]::ReadAllText($bad) | Should -BeExactly 'damaged'
        [IO.File]::ReadAllText($original) | Should -BeExactly 'original video'
        [IO.File]::ReadAllText($destination) | Should -BeExactly $batch.Encoded
    }

    It 'propagates fatal preflight failure and stops the chain before encoding' {
        $batch.Mode = 'preflight'
        { Invoke-And { Convert-VideoToAv1AbAv1 -Path $library } { $batch.Continued = $true } } |
            Should -Throw '*libopus*'
        $batch.Continued | Should -BeFalse
        $batch.Inputs.Count | Should -Be 0
        [IO.File]::ReadAllText($original) | Should -BeExactly 'original video'
    }

    It 'streams ab-av1 lines with individual timestamp prefixes and without duplication' {
        Convert-VideoToAv1AbAv1 -Path $library
        $batch.Streamed | Should -Be 1
        $logFile = Get-ChildItem -LiteralPath $library -Filter 'convert_av1_ab-av1_*.log' | Select-Object -First 1
        $logFile | Should -Not -BeNullOrEmpty
        $lines = [IO.File]::ReadAllLines($logFile.FullName)
        foreach ($expected in 'encoding sample 1/2 crf 30', 'encoding sample 2/2 crf 30', 'Encoded 1.00 MiB (50%)') {
            $hits = @($lines | Where-Object { $_ -match ('^\[\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} \+\d+\.\d+s\] ' + [regex]::Escape($expected) + '$') })
            $hits.Count | Should -Be 1
        }
    }
}
