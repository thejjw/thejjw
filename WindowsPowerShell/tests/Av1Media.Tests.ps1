Describe 'AV1 media helpers' {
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

    BeforeEach {
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([guid]::NewGuid().ToString()))).FullName
    }

    It 'discovers literal Unicode and bracketed paths recursively without selecting prior outputs' {
        $root = [IO.Directory]::CreateDirectory((Join-Path $folder "[1] $([char]0x6620)")).FullName
        $nested = [IO.Directory]::CreateDirectory((Join-Path $root 'season [2]')).FullName
        $first = Join-Path $root 'clip[3].MP4'
        $second = Join-Path $nested "$([char]0x96EA) [4].mkv"
        foreach ($path in $first, $second) { [IO.File]::WriteAllText($path, 'video') }
        foreach ($name in 'notes.txt', 'clip.av1.mp4', 'clip.av1.mkv', 'clip.av1.r.mkv', 'clip.av1.r.20260501_123456.mkv') {
            [IO.File]::WriteAllText((Join-Path $nested $name), 'skip')
        }

        $files = @(Get-Av1Candidates -Path $root)
        $files.Count | Should -Be 2
        $files.FullName | Should -Contain $first
        $files.FullName | Should -Contain $second
    }

    It 'does not discover videos through a directory junction or file symlink' {
        $outside = [IO.Directory]::CreateDirectory((Join-Path $folder 'outside')).FullName
        $root = [IO.Directory]::CreateDirectory((Join-Path $folder 'library')).FullName
        $target = Join-Path $outside 'external.mp4'
        $inside = Join-Path $root 'inside.mp4'
        foreach ($path in $target, $inside) { [IO.File]::WriteAllText($path, 'video') }
        $junction = Join-Path $root 'junction'
        $link = Join-Path $root 'link.mp4'
        $null = New-Item -ItemType Junction -Path $junction -Value $outside
        try {
            @(Get-Av1Candidates -Path $root).FullName | Should -Be $inside
            # Creating symlinks needs Developer Mode or elevation; junctions do not.
            try { $null = New-Item -ItemType SymbolicLink -Path $link -Value $target -ErrorAction Stop }
            catch { Set-ItResult -Skipped -Because "file symlinks are unavailable: $($_.Exception.Message)" }
            @(Get-Av1Candidates -Path $root).FullName | Should -Be $inside
        }
        finally {
            # Unlink before TestDrive cleanup so it cannot recurse into the target.
            [IO.Directory]::Delete($junction)
            [IO.File]::Delete($link)
        }
    }

    Context 'Publishing verified output' {
        BeforeEach {
            $original = Join-Path $folder 'clip [1].mp4'
            $temp = Join-Path $folder 'encoded.mkv'
            $destination = Join-Path $folder 'clip [1].av1.r.mkv'
            [IO.File]::WriteAllText($original, 'original')
            [IO.File]::WriteAllText($temp, 'small')
            $publish = @{
                Source = Get-Item -LiteralPath $original
                TempFile = $temp
                Destination = $destination
            }
        }

        It 'does not overwrite another publisher or remove the original on collision' {
            [IO.File]::WriteAllText($destination, 'other')
            { Publish-Av1Output @publish -DeleteOriginal } | Should -Throw
            [IO.File]::ReadAllText($destination) | Should -BeExactly 'other'
            [IO.File]::ReadAllText($original) | Should -BeExactly 'original'
        }

        It 'refuses to publish after a same-size source edit' {
            $modified = $publish.Source.LastWriteTimeUtc.AddMinutes(1)
            [IO.File]::WriteAllText($original, 'replaced')
            [IO.File]::SetLastWriteTimeUtc($original, $modified)
            { Publish-Av1Output @publish -DeleteOriginal } | Should -Throw
            [IO.File]::ReadAllText($original) | Should -BeExactly 'replaced'
            [IO.File]::Exists($destination) | Should -BeFalse
        }

        It 'publishes a smaller file and removes the unchanged original when requested' {
            $null = Publish-Av1Output @publish -DeleteOriginal
            [IO.File]::ReadAllText($destination) | Should -BeExactly 'small'
            [IO.File]::Exists($original) | Should -BeFalse
        }

        It 'keeps the original when deletion is not requested' {
            $null = Publish-Av1Output @publish
            [IO.File]::ReadAllText($destination) | Should -BeExactly 'small'
            [IO.File]::ReadAllText($original) | Should -BeExactly 'original'
        }

        It 'keeps the original when the output is <size>' -TestCases @(
            @{ size = 'equal'; content = 'encoded!' }
            @{ size = 'larger'; content = 'encoded larger' }
        ) {
            param($size, $content)
            [IO.File]::WriteAllText($temp, $content)
            $null = Publish-Av1Output @publish -DeleteOriginal
            [IO.File]::ReadAllText($destination) | Should -BeExactly $content
            [IO.File]::ReadAllText($original) | Should -BeExactly 'original'
        }
    }

    It 'captures native stderr and a failing exit code without adding PowerShell errors' {
        $exe = (Get-Command powershell.exe -CommandType Application).Source
        $arguments = @('-NoProfile', '-NonInteractive', '-Command', "[Console]::Out.WriteLine('result'); [Console]::Error.WriteLine('diagnostic'); exit 23")
        $before = $Error.Count
        if ($before) { $previous = $Error[0] }
        $result = Invoke-Av1Process -Exe $exe -Arguments $arguments -WorkingDirectory $folder
        $Error.Count | Should -Be $before
        if ($before) { [object]::ReferenceEquals($previous, $Error[0]) | Should -BeTrue }
        $result.ExitCode | Should -Be 23
        $result.StdOut.Trim() | Should -BeExactly 'result'
        $result.StdErr.Trim() | Should -BeExactly 'diagnostic'
    }

    It 'streams stdout and stderr lines live before process exit without adding PowerShell errors' {
        $exe = (Get-Command powershell.exe -CommandType Application).Source
        $command = "[Console]::Error.WriteLine('err-1'); [Console]::Error.WriteLine(''); [Console]::Out.WriteLine('out-1'); Start-Sleep -Milliseconds 600; [Console]::Error.WriteLine('err-2'); exit 7"
        $arguments = @('-NoProfile', '-NonInteractive', '-Command', $command)
        $events = [Collections.Generic.List[object]]::new()
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $before = $Error.Count
        if ($before) { $previous = $Error[0] }
        $result = Invoke-Av1Process -Exe $exe -Arguments $arguments -WorkingDirectory $folder -OnLine {
            param([string]$line)
            $events.Add([pscustomobject]@{ Line = $line; Ms = $watch.ElapsedMilliseconds })
        }
        $Error.Count | Should -Be $before
        if ($before) { [object]::ReferenceEquals($previous, $Error[0]) | Should -BeTrue }
        $result.ExitCode | Should -Be 7
        $result.StdOut | Should -Match 'out-1'
        $result.StdErr | Should -Match 'err-1'
        $result.StdErr | Should -Match 'err-2'
        @($events.Line) | Should -Contain 'err-1'
        @($events.Line) | Should -Contain ''
        @($events.Line) | Should -Contain 'out-1'
        @($events.Line) | Should -Contain 'err-2'
        $first = ($events | Where-Object Line -eq 'err-1' | Select-Object -First 1).Ms
        $last = ($events | Where-Object Line -eq 'err-2' | Select-Object -First 1).Ms
        ($last - $first) | Should -BeGreaterOrEqual 300
    }

    It 'streams bare-CR progress immediately, collapses CRLF, and flushes trailing text on EOF' {
        $exe = (Get-Command powershell.exe -CommandType Application).Source
        $command = "[Console]::Error.Write('progress-1' + [char]13); Start-Sleep -Milliseconds 600; [Console]::Error.Write('progress-2' + [char]13 + [char]10 + 'trailing')"
        $arguments = @('-NoProfile', '-NonInteractive', '-Command', $command)
        $events = [Collections.Generic.List[object]]::new()
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $before = $Error.Count
        if ($before) { $previous = $Error[0] }
        $result = Invoke-Av1Process -Exe $exe -Arguments $arguments -WorkingDirectory $folder -OnLine {
            param([string]$line)
            $events.Add([pscustomobject]@{ Line = $line; Ms = $watch.ElapsedMilliseconds })
        }
        $Error.Count | Should -Be $before
        if ($before) { [object]::ReferenceEquals($previous, $Error[0]) | Should -BeTrue }
        $result.ExitCode | Should -Be 0
        @($events.Line) | Should -Be @('progress-1', 'progress-2', 'trailing')
        $first = $events[0].Ms
        $second = $events[1].Ms
        ($second - $first) | Should -BeGreaterOrEqual 300
        $result.StdErr | Should -Match 'progress-1'
        $result.StdErr | Should -Match 'progress-2'
        $result.StdErr | Should -Match 'trailing'
    }

    It 'rejects malformed media with real ffprobe' -Skip:(-not (Get-Command ffprobe -CommandType Application -ErrorAction SilentlyContinue)) {
        $invalid = Join-Path $folder 'bad [1].mp4'
        [IO.File]::WriteAllText($invalid, 'not a media container')
        $media = Get-Av1Media -Path $invalid
        ($null -eq $media) | Should -BeTrue
    }
}
