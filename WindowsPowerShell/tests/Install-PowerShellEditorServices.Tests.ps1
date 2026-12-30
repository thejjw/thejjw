Describe 'PowerShell Editor Services for omp' {
    BeforeAll {
        $file = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$errors)
        if ($errors) { throw ($errors -join '; ') }
        foreach ($node in $ast.EndBlock.Statements) {
            if ($node -is [Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -in 'Install-PowerShellEditorServices', 'Install-OmpSettings') {
                . ([scriptblock]::Create($node.Extent.Text))
            }
        }
    }

    BeforeEach {
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $null = [IO.Directory]::CreateDirectory($dir)
        $script:config = Join-Path $dir 'lsp.json'
        $install = Join-Path $dir 'tools [1]'
        $script:options = @{ OmpDir = $dir; InstallDirectory = $install }
        Mock Invoke-WebRequest { [IO.File]::WriteAllText($OutFile, 'corrupt archive') }
    }

    It 'leaves a preview free of downloads and configuration changes' {
        Install-PowerShellEditorServices @options -WhatIf
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        Test-Path -LiteralPath $config | Should -BeFalse
        Test-Path -LiteralPath $install | Should -BeFalse
    }

    It 'rejects a bad digest before changing any settings' {
        [IO.File]::WriteAllText($config, '{"servers":{}}')
        { Install-PowerShellEditorServices @options } | Should -Throw '*SHA256*'
        [IO.File]::ReadAllText($config) | Should -BeExactly '{"servers":{}}'
        Get-ChildItem -LiteralPath $install -Force | Should -BeNullOrEmpty
    }

    It 'preserves malformed settings without downloading' {
        [IO.File]::WriteAllText($config, '{broken')
        { Install-PowerShellEditorServices @options } | Should -Throw
        [IO.File]::ReadAllText($config) | Should -BeExactly '{broken'
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }

    It 'does not override a custom server' {
        $custom = '{"servers":{"powershell":{"command":"other.exe"}}}'
        [IO.File]::WriteAllText($config, $custom)
        Install-PowerShellEditorServices @options -WarningAction SilentlyContinue
        [IO.File]::ReadAllText($config) | Should -BeExactly $custom
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }

    It 'leaves PowerShell registration in <_> effective' -ForEach @('.lsp.json','lsp.yaml','.lsp.yaml','lsp.yml','.lsp.yml') {
        $sibling = Join-Path $dir $_
        [IO.File]::WriteAllText($sibling, '{"servers":{"powershell":{"command":"mine.exe"}}}')
        Install-PowerShellEditorServices @options -WarningAction SilentlyContinue
        Test-Path -LiteralPath $config | Should -BeFalse
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }

    It 'preserves a custom <Command> invocation of a managed adapter' -ForEach @(
        @{ Command = 'wrapper.exe'; Adapter = 'omp-stdio.ps1' }
        @{ Command = 'node.exe'; Adapter = 'omp-stdio.cjs' }
    ) {
        $custom = @{ command = $Command; args = @((Join-Path $install $Adapter), '-MyExtra', '1') }
        $json = ConvertTo-Json @{ servers = @{ powershell = $custom } } -Depth 10
        [IO.File]::WriteAllText($config, $json)
        Install-PowerShellEditorServices @options -WarningAction SilentlyContinue
        [IO.File]::ReadAllText($config) | Should -BeExactly $json
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }

    It 'merges <Shape> settings without changing other servers or rewriting on rerun' -ForEach @(
        @{ Shape = 'flat'; Json = '{"other":{"args":["one"]},"idleTimeoutMs":42}' }
        @{ Shape = 'wrapped'; Json = '{"servers":{"other":{"args":["one"]}},"idleTimeoutMs":42}' }
    ) {
        $entry = Join-Path $install '4.7.0\PowerShellEditorServices\Start-EditorServices.ps1'
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($entry))
        [IO.File]::WriteAllText($entry, '# cached entry point')
        [IO.File]::WriteAllText($config, $Json)
        Install-PowerShellEditorServices @options
        $parsed = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($config))
        $servers = if ($Shape -eq 'flat') { $parsed } else { $parsed.servers }
        $parsed.idleTimeoutMs | Should -Be 42
        $servers.other.args[0] | Should -BeExactly 'one'
        $servers.powershell.command | Should -Match '\\powershell\.exe$'
        $servers.powershell.fileTypes | Should -Contain '.ps1'
        [IO.File]::SetLastWriteTimeUtc($config, [datetime]'2020-01-01Z')
        $stamp = [IO.File]::GetLastWriteTimeUtc($config)
        Install-PowerShellEditorServices @options
        [IO.File]::GetLastWriteTimeUtc($config) | Should -Be $stamp
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }

    It 'migrates a Node registration and forwards Unicode frames with only full changes normalized' {
        $entry = Join-Path $install '4.7.0\PowerShellEditorServices\Start-EditorServices.ps1'
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($entry))
        [IO.File]::WriteAllText($entry, @'
param($SessionDetailsPath)
if (-not $SessionDetailsPath) { exit 42 }
[IO.File]::WriteAllText($SessionDetailsPath, '{}')
[IO.File]::WriteAllText((Join-Path $PSScriptRoot 'session-path'), $SessionDetailsPath)
[Console]::OpenStandardInput().CopyTo([Console]::OpenStandardOutput())
'@)
        $legacy = Join-Path $install 'omp-stdio.cjs'
        [IO.File]::WriteAllText($legacy, '// locally modified')
        $old = @{ command = 'node.exe'; warmupTimeoutMs = 45000; args = @(
            $legacy, "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe",
            '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
            '-File', $entry, '-Stdio', '-LanguageServiceOnly', '-HostName', 'OMP',
            '-HostProfileId', 'OMP', '-HostVersion', '1.0.0', '-BundledModulesPath', (Join-Path $install '4.7.0')
        ) }
        [IO.File]::WriteAllText($config, (ConvertTo-Json @{ servers = @{ powershell = $old } } -Depth 10))
        Install-PowerShellEditorServices @options
        $server = (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($config))).servers.powershell
        $server.warmupTimeoutMs | Should -Be 45000
        [IO.File]::ReadAllText($legacy) | Should -BeExactly '// locally modified'
        $start = [Diagnostics.ProcessStartInfo]::new($server.command, ('"' + ($server.args -join '" "') + '"'))
        $start.EnvironmentVariables['PATH'] = "$env:SystemRoot\System32"
        $start.UseShellExecute = $false
        $start.RedirectStandardInput = $start.RedirectStandardOutput = $true
        $start.StandardOutputEncoding = [Text.Encoding]::UTF8
        $process = [Diagnostics.Process]::Start($start)
        try {
            $read = $process.StandardOutput.ReadToEndAsync()
            $body = '{"method":"textDocument/didChange","params":{"contentChanges":[{"text":"BODY\r\nx"},{"range":{},"text":"\r\n"}]}}'
            $body = $body.Replace('BODY', ([string][char]0x96EA * 30000))
            $expected = $body.Replace('\r\nx', '\nx')
            $suffix = "Content-Length: 2`r`n`r`n{}"
            $frame = "Content-Type: application/vscode-jsonrpc; charset=utf-8`r`nContent-Length: $([Text.Encoding]::UTF8.GetByteCount($body))`r`n`r`n$body$suffix"
            $bytes = [Text.Encoding]::UTF8.GetBytes($frame)
            # Split the header and UTF-8 payload, then finish with a second frame.
            $process.StandardInput.BaseStream.Write($bytes, 0, 12)
            $process.StandardInput.BaseStream.Write($bytes, 12, 500)
            $process.StandardInput.BaseStream.Write($bytes, 512, $bytes.Length - 512)
            $process.StandardInput.Close()
            $process.WaitForExit(10000) | Should -BeTrue
            $process.ExitCode | Should -Be 0
            $session = [IO.File]::ReadAllText((Join-Path ([IO.Path]::GetDirectoryName($entry)) 'session-path'))
            [IO.File]::Exists($session) | Should -BeFalse
            $read.Result | Should -BeExactly "Content-Length: $([Text.Encoding]::UTF8.GetByteCount($expected))`r`n`r`n$expected$suffix"
        }
        finally {
            if (-not $process.HasExited) { $process.Kill() }
            $process.Dispose()
        }
    }

    It 'reports a server crash with stdin open during <Phase>' -ForEach @(
        @{ Phase = 'idle'; Partial = '' }
        @{ Phase = 'header'; Partial = 'Content-Len' }
        @{ Phase = 'body'; Partial = "Content-Length: 10`r`n`r`n{" }
    ) {
        $entry = Join-Path $install '4.7.0\PowerShellEditorServices\Start-EditorServices.ps1'
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($entry))
        [IO.File]::WriteAllText($entry, 'exit 23')
        Install-PowerShellEditorServices @options
        $server = (ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($config))).servers.powershell
        $start = [Diagnostics.ProcessStartInfo]::new($server.command, ('"' + ($server.args -join '" "') + '"'))
        $start.UseShellExecute = $false
        $start.RedirectStandardInput = $true
        $process = [Diagnostics.Process]::Start($start)
        try {
            $bytes = [Text.Encoding]::ASCII.GetBytes($Partial)
            $process.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
            $process.StandardInput.BaseStream.Flush()
            $process.WaitForExit(10000) | Should -BeTrue
            $process.ExitCode | Should -Be 23
        }
        finally {
            if (-not $process.HasExited) { $process.Kill() }
            $process.Dispose()
        }
    }

    It 'installs the validated tps extension through the repository downloader' {
        function omp { $global:LASTEXITCODE = 0 }
        function Sync-OmpQwenCloudPaygRoster { param($OmpDir) }
        function Get-GitHubFile { param($Uri,$OutFile) }
        $_AiToolsInternal = @{ Urls = @{ OmpTps = 'https://example.invalid/tps.ts' } }
        Mock Install-PowerShellEditorServices {}
        Mock Get-CimInstance { [pscustomobject]@{ TotalPhysicalMemory = 32GB } }
        Mock Get-GitHubFile { [IO.File]::WriteAllText($OutFile, 'export default function tpsExtension() {}') }
        $previousExit = $global:LASTEXITCODE
        try { Install-OmpSettings -OmpDir $dir -NoPrompt -SkipDownload }
        finally { $global:LASTEXITCODE = $previousExit }
        Should -Invoke Get-GitHubFile -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://example.invalid/tps.ts' }
        [IO.File]::ReadAllText("$dir\.tps-extension.hash") | Should -Be (Get-FileHash "$dir\extensions\tps.ts").Hash
    }

    It 'upgrades a previously configured agent without running model setup' {
        [IO.File]::WriteAllText((Join-Path $dir '.config_setup_done'), '')
        Mock Install-PowerShellEditorServices { throw 'offline' }
        Mock Get-CimInstance { throw 'unexpected model setup' }
        Install-OmpSettings -OmpDir $dir -NoPrompt -SkipDownload -WarningAction SilentlyContinue
        Should -Invoke Install-PowerShellEditorServices -Times 1 -Exactly -ParameterFilter { $OmpDir -eq $dir }
        Should -Invoke Get-CimInstance -Times 0 -Exactly
    }
}
