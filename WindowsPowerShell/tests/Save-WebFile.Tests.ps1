Describe 'Save-WebFile chunk resume and Install-Fonts classifier' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            $profilePath,
            [ref]$tokens,
            [ref]$errors
        )
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

        $saveAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Save-WebFile'
        }, $true)
        if (-not $saveAst) { throw 'Could not load Save-WebFile from the profile.' }
        $script:saveText = $saveAst.Extent.Text
        . ([scriptblock]::Create($script:saveText))

        $fontsAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Install-Fonts'
        }, $true)
        if (-not $fontsAst) { throw 'Could not load Install-Fonts from the profile.' }

        $classifierAst = $fontsAst.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$isTransientError'
        }, $true)
        if (-not $classifierAst) { throw 'Could not load isTransientError from Install-Fonts.' }
        # Right extent includes the enclosing braces, which would make the
        # created block return the inner block instead of a bool; unwrap first.
        $raw = $classifierAst.Right.Extent.Text.Trim()
        $raw = $raw.Substring(1, $raw.Length - 2)
        $script:isTransientError = [scriptblock]::Create($raw)
    }

    Context 'Download publication' {
        BeforeAll {
            $script:protocol = [Net.ServicePointManager]::SecurityProtocol
            $script:connectionLimit = [Net.ServicePointManager]::DefaultConnectionLimit
        }
        AfterAll {
            [Net.ServicePointManager]::SecurityProtocol = $script:protocol
            [Net.ServicePointManager]::DefaultConnectionLimit = $script:connectionLimit
        }

        It 'preserves an existing file on a failed forced download' {
            $target = Join-Path $TestDrive 'existing.zip'
            Set-Content -LiteralPath $target -Value 'original'

            { Save-WebFile 'invalid-scheme://example.invalid/file' -OutFile $target -Force -Quiet -ErrorAction Stop } |
                Should -Throw '*Download failed*'

            Get-Content -LiteralPath $target | Should -Be 'original'
        }

        It 'publishes a <Response> response in the shell location only when complete' -ForEach @(
            @{ Response = 'complete'; Length = 3 }
            @{ Response = 'truncated'; Length = 7 }
        ) {
            # A loopback server ignores Range for the probe and serves the body on retry.
            $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
            $server = [powershell]::Create()
            $listener.Start()
            Push-Location $TestDrive
            try {
                $null = $server.AddScript({
                    param($Listener, $Length)
                    foreach ($request in 1..2) {
                        $client = $Listener.AcceptTcpClient()
                        try {
                            $stream = $client.GetStream()
                            $stream.ReadTimeout = 5000
                            $reader = [IO.StreamReader]::new($stream)
                            while ($reader.ReadLine()) {}
                            $response = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nConnection: close`r`nContent-Length: $Length`r`n`r`nnew")
                            $stream.Write($response, 0, $response.Length)
                        }
                        finally { $client.Dispose() }
                    }
                }).AddArgument($listener).AddArgument($Length)
                $task = $server.BeginInvoke()
                Set-Content -LiteralPath 'replace.bin' -Value 'original'
                $uri = "http://127.0.0.1:$($listener.LocalEndpoint.Port)/file"

                $download = { Save-WebFile $uri -OutFile '.\replace.bin' -Force -Quiet -TimeoutSec 5 -ErrorAction Stop }
                if ($Response -eq 'complete') {
                    $result = & $download
                    $result.FullName | Should -Be (Join-Path $TestDrive 'replace.bin')
                    Get-Content -LiteralPath 'replace.bin' -Raw | Should -Be 'new'
                }
                else {
                    $download | Should -Throw '*Download failed*'
                    Get-Content -LiteralPath 'replace.bin' | Should -Be 'original'
                }
                $task.AsyncWaitHandle.WaitOne(5000) | Should -BeTrue
                $server.EndInvoke($task)
            }
            finally {
                Pop-Location
                $listener.Stop()
                $server.Dispose()
            }
        }
    }

    It 'resumes truncated ranges instead of re-fetching from the start' {
        $script:saveText | Should -Match 'long pos = start'
        $script:saveText | Should -Match 'r\.AddRange\(pos, end\)'
        $script:saveText | Should -Match 'StartsWith\("bytes " \+ pos'
    }

    It 'rejects a 200 response that ignores the Range request' {
        $script:saveText | Should -Match 'Expected 206 for range request'
    }

    It 'retries a truncated tail chunk with a bounded resume budget' {
        $script:saveText | Should -Match 'DownloadChunk\(finalUrl, url, path, cs, ce, timeoutMs, 5\)'
    }

    It 'treats the transcript short-read failure as transient' {
        $msg = 'Short read: got 6608436 of 18529485 bytes for range 129706444-148235928'
        & $script:isTransientError $msg | Should -BeTrue
    }

    It 'treats range validation failures as transient' {
        (& $script:isTransientError "Range mismatch: Content-Range '' does not start at 0") | Should -BeTrue
        (& $script:isTransientError 'Expected 206 for range request, got 200') | Should -BeTrue
    }

    It 'does not treat HTTP 4xx statuses as transient' {
        (& $script:isTransientError 'The remote server returned an error: (404) Not Found.') | Should -BeFalse
        (& $script:isTransientError 'The remote server returned an error: (403) Forbidden.') | Should -BeFalse
    }
}
