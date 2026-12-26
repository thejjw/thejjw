#Requires -Version 5.1
<#
.SYNOPSIS
    Opt-in smoke test for the pi topic of a prepared recovery tree.
.DESCRIPTION
    Not part of Invoke-Pester (the name does not end in .Tests.ps1): it runs
    the real pi binary from a tree that Prepare-PcRecovery.ps1 has already
    built, so run it by hand after a real run.

    Default checks (no model, about a minute): a stand-in OpenAI-compatible
    server on a random loopback port answers like llamafile. The generated
    pi-local.cmd must forward -Ports and --print to pi-local.ps1, write a
    models.json with the server's context size, and let pi answer a --print
    request; -BaseUrl without /v1 and -ApiKey must work without the key
    landing on disk; pi with PI_OFFLINE=1 must make no request through a
    logging proxy; a bad -BaseUrl must fail with exit 1.

    -WithLlamafile adds the full check with a real model: pi-local.ps1
    -StartLlamafile starts the llamafile engine from the tree, pi reads a file
    through its read tool and must repeat a token from it, and the server must
    be gone afterwards. Off by default: on a CPU-only PC Bonsai-8B needs about
    7 minutes per 3,000 prompt tokens, so one pi task took about 9 minutes
    on the prep PC. Use a PC with a GPU llamafile can drive when possible.

    Everything runs in a scratch folder under %TEMP%; the tree is only read.
    Child processes run hidden with redirected output, never in this console.
.PARAMETER Root
    The prepared tree (the -Root of Prepare-PcRecovery.ps1).
.PARAMETER TestDiscovery
    Also exercise automatic discovery when no other local model servers are
    running. A competing server can win the listening-port scan.
.PARAMETER WithLlamafile
    Also run the slow end-to-end check with a real llamafile model.
.PARAMETER Model
    Model file for -WithLlamafile, relative to content\04-etc\llamafile\.
.PARAMETER LlamafileArgs
    Extra llamafile server arguments for -WithLlamafile (for example '-ngl','999').
.PARAMETER FullTimeoutSec
    Time limit for the -WithLlamafile run.
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Prepare-PcRecovery.PiSmoke.ps1 -Root C:\Temp\pc-recovery-test
.EXAMPLE
    # Full check with a real model (slow; not run by default):
    powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Prepare-PcRecovery.PiSmoke.ps1 -Root C:\Temp\pc-recovery-test -WithLlamafile
#>
[CmdletBinding()]
param(
    [string]$Root = 'C:\Temp\pc-recovery-test',
    [switch]$WithLlamafile,
    [string]$Model = 'Bonsai-8B.llamafile',
    [string[]]$LlamafileArgs = @(),
    [int]$FullTimeoutSec = 3600,
    [switch]$TestDiscovery
)

$ErrorActionPreference = 'Stop'
$script:Failed = 0

# Records one check result.
function Write-Check([string]$Name, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { Write-Host "PASS  $Name" -ForegroundColor Green } else { Write-Host "FAIL  $Name  $Detail" -ForegroundColor Red; $script:Failed++ }
}

# Quotes arguments with whitespace: Start-Process joins its list with spaces
# (a %TEMP% under a user name with a space would split).
function ConvertTo-QuotedArgs([string[]]$Arguments) {
    return @($Arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } })
}

# Starts a hidden PowerShell child for a script file; returns the process.
function Start-HiddenScript([string]$File, [string[]]$Arguments, [string]$OutBase, [string]$StdIn) {
    $all = ConvertTo-QuotedArgs (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $File) + $Arguments)
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $all -WindowStyle Hidden -PassThru -RedirectStandardOutput "$OutBase.out" -RedirectStandardError "$OutBase.err" -RedirectStandardInput $StdIn
    $null = $p.Handle
    return $p
}

# Runs a hidden child to completion; returns @{ Exit; Out; Seconds }.
function Invoke-Hidden([string]$File, [string[]]$Arguments, [string]$OutBase, [string]$StdIn, [int]$TimeoutSec = 300, [hashtable]$Environment = @{}) {
    $saved = @{}
    foreach ($k in $Environment.Keys) { $saved[$k] = [Environment]::GetEnvironmentVariable($k, 'Process'); [Environment]::SetEnvironmentVariable($k, $Environment[$k], 'Process') }
    try {
        $sw = [Diagnostics.Stopwatch]::StartNew()
        if ($File -like '*.cmd') {
            $p = Start-Process -FilePath $File -ArgumentList (ConvertTo-QuotedArgs $Arguments) -WindowStyle Hidden -PassThru -RedirectStandardOutput "$OutBase.out" -RedirectStandardError "$OutBase.err" -RedirectStandardInput $StdIn
            $null = $p.Handle
        } else {
            $p = Start-HiddenScript -File $File -Arguments $Arguments -OutBase $OutBase -StdIn $StdIn
        }
        if (-not $p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch { }; return [pscustomobject]@{ Exit = -1; Out = 'TIMEOUT'; Seconds = $sw.Elapsed.TotalSeconds } }
        $out = ''
        foreach ($f in @("$OutBase.out", "$OutBase.err")) { if (Test-Path -LiteralPath $f) { $out += [IO.File]::ReadAllText($f) } }
        return [pscustomobject]@{ Exit = $p.ExitCode; Out = $out; Seconds = $sw.Elapsed.TotalSeconds }
    } finally {
        foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k], 'Process') }
    }
}

# Stand-in OpenAI-compatible server (llamafile-like /v1/models with meta.n_ctx).
$fakeServer = @'
param([string]$PortFile, [string]$CaptureDir, [int]$NCtx = 12288, [int]$Seconds = 900)
$listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
$listener.Start()
[IO.File]::WriteAllText($PortFile, [string]([Net.IPEndPoint]$listener.LocalEndpoint).Port)
$count = 0
$end = (Get-Date).AddSeconds($Seconds)
function Send-Response($Stream, [int]$Code, [string]$Type, [string]$Body) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($Body)
    $h = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 $Code OK`r`nContent-Type: $Type`r`nContent-Length: $($bytes.Length)`r`nConnection: close`r`n`r`n")
    $Stream.Write($h, 0, $h.Length); $Stream.Write($bytes, 0, $bytes.Length); $Stream.Flush()
}
while ((Get-Date) -lt $end) {
    if (-not $listener.Pending()) { Start-Sleep -Milliseconds 50; continue }
    $client = $listener.AcceptTcpClient()
    try {
        $stream = $client.GetStream(); $stream.ReadTimeout = 5000
        $buf = New-Object byte[] 65536; $ms = New-Object IO.MemoryStream; $headerEnd = -1
        while ($headerEnd -lt 0) {
            $n = $stream.Read($buf, 0, $buf.Length); if ($n -le 0) { break }
            $ms.Write($buf, 0, $n); $headerEnd = [Text.Encoding]::ASCII.GetString($ms.ToArray()).IndexOf("`r`n`r`n")
        }
        if ($headerEnd -lt 0) { continue }
        $all = $ms.ToArray(); $headerText = [Text.Encoding]::ASCII.GetString($all, 0, $headerEnd)
        $length = 0; if ($headerText -match '(?im)^Content-Length:\s*(\d+)') { $length = [int]$Matches[1] }
        while (($all.Length - $headerEnd - 4) -lt $length) { $n = $stream.Read($buf, 0, $buf.Length); if ($n -le 0) { break }; $ms.Write($buf, 0, $n); $all = $ms.ToArray() }
        $body = [Text.Encoding]::UTF8.GetString($all, $headerEnd + 4, $all.Length - $headerEnd - 4)
        $path = (($headerText -split "`r`n")[0] -split ' ')[1]
        if ($path -match '^/v1/models') {
            Send-Response $stream 200 'application/json' ('{"object":"list","data":[{"id":"fake-model","object":"model","meta":{"n_ctx":' + $NCtx + '}}]}')
        } elseif ($path -match '/chat/completions') {
            $count++
            [IO.File]::WriteAllText((Join-Path $CaptureDir "request-$count.json"), $body)
            [IO.File]::WriteAllText((Join-Path $CaptureDir "request-$count.headers"), $headerText)
            $c1 = '{"id":"c","object":"chat.completion.chunk","created":0,"model":"fake-model","choices":[{"index":0,"delta":{"role":"assistant","content":"FAKE-OK"},"finish_reason":null}]}'
            $c2 = '{"id":"c","object":"chat.completion.chunk","created":0,"model":"fake-model","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":1,"total_tokens":11}}'
            Send-Response $stream 200 'text/event-stream' ("data: $c1`n`ndata: $c2`n`ndata: [DONE]`n`n")
        } else {
            Send-Response $stream 404 'application/json' '{"error":"not found"}'
        }
    } catch { } finally { $client.Close() }
}
$listener.Stop()
'@

# Logging proxy: records the first line of every connection pi makes through it.
$proxyLogger = @'
param([string]$PortFile, [string]$Log, [int]$Seconds = 900)
$l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 0)
$l.Start()
[IO.File]::WriteAllText($PortFile, [string]([Net.IPEndPoint]$l.LocalEndpoint).Port)
$end = (Get-Date).AddSeconds($Seconds)
while ((Get-Date) -lt $end) {
    if ($l.Pending()) {
        $c = $l.AcceptTcpClient()
        try { $s = $c.GetStream(); $s.ReadTimeout = 2000; $b = New-Object byte[] 1024; $n = $s.Read($b, 0, 1024); Add-Content -LiteralPath $Log -Value ([Text.Encoding]::ASCII.GetString($b, 0, $n) -split "`r`n")[0] } catch { }
        $c.Close()
    } else { Start-Sleep -Milliseconds 100 }
}
$l.Stop()
'@

# Waits for a child to write its port file; returns the port.
function Wait-PortFile([string]$Path) {
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Test-Path -LiteralPath $Path)) {
        if ((Get-Date) -gt $deadline) { throw "No port file at $Path." }
        Start-Sleep -Milliseconds 200
    }
    return [int]([IO.File]::ReadAllText($Path))
}

$etc = Join-Path (Join-Path $Root 'content') '04-etc'
$treePi = Join-Path $etc 'pi'
$treeLf = Join-Path $etc 'llamafile'
foreach ($need in @('pi-local.ps1', 'pi-local.cmd')) {
    if (-not (Test-Path -LiteralPath (Join-Path $treePi $need))) { throw "$treePi\$need is missing; run Prepare-PcRecovery.ps1 -Root $Root first." }
}
$zip = @(Get-ChildItem -LiteralPath $treePi -Filter 'pi-*-windows-x64.zip' | Sort-Object Name | Select-Object -Last 1)
if ($zip.Count -eq 0) { throw "No pi-*-windows-x64.zip in $treePi." }

$work = Join-Path $env:TEMP ('pi-smoke-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$piDir = Join-Path $work 'pi'
New-Item -ItemType Directory -Path $piDir -Force | Out-Null
foreach ($f in @('pi-local.ps1', 'pi-local.cmd')) { Copy-Item -LiteralPath (Join-Path $treePi $f) -Destination $piDir }
Copy-Item -LiteralPath $zip[0].FullName -Destination $piDir
$empty = Join-Path $work 'empty.txt'
[IO.File]::WriteAllText($empty, '')
[IO.File]::WriteAllText((Join-Path $work 'fake-server.ps1'), $fakeServer)
[IO.File]::WriteAllText((Join-Path $work 'proxy-logger.ps1'), $proxyLogger)
$helper = Join-Path $piDir 'pi-local.ps1'
$capture = Join-Path $work 'capture'
New-Item -ItemType Directory -Path $capture -Force | Out-Null
Write-Host "Scratch folder: $work"

$children = @()
try {
    $fake = Start-HiddenScript -File (Join-Path $work 'fake-server.ps1') -Arguments @('-PortFile', (Join-Path $work 'fake.port'), '-CaptureDir', $capture) -OutBase (Join-Path $work 'fake') -StdIn $empty
    $children += $fake
    $proxy = Start-HiddenScript -File (Join-Path $work 'proxy-logger.ps1') -Arguments @('-PortFile', (Join-Path $work 'proxy.port'), '-Log', (Join-Path $work 'proxy.log')) -OutBase (Join-Path $work 'proxy') -StdIn $empty
    $children += $proxy
    $fakePort = Wait-PortFile (Join-Path $work 'fake.port')
    $proxyPort = Wait-PortFile (Join-Path $work 'proxy.port')
    Write-Host "Stand-in server on 127.0.0.1:$fakePort; logging proxy on 127.0.0.1:$proxyPort"
    $proxyEnv = @{ HTTPS_PROXY = "http://127.0.0.1:$proxyPort"; HTTP_PROXY = "http://127.0.0.1:$proxyPort"; NO_PROXY = '127.0.0.1,localhost' }

    # 1. Exercise the wrapper and the offline request together. Put our server
    # first so a running model on another port cannot receive the test prompt.
    $r = Invoke-Hidden -File (Join-Path $piDir 'pi-local.cmd') -Arguments @('-Ports', "$fakePort,$proxyPort", '--print', 'hi') -OutBase (Join-Path $work 'run1') -StdIn $empty -Environment $proxyEnv
    Write-Check 'pi-local.cmd forwards both ports' ($r.Out -match "ports $fakePort, $proxyPort") $r.Out
    Write-Check 'helper selects the stand-in server' ($r.Out -match [regex]::Escape("127.0.0.1:$fakePort/v1")) $r.Out
    Write-Check 'pi answers through the helper (--print)' (($r.Exit -eq 0) -and ($r.Out -match 'FAKE-OK')) ("exit $($r.Exit): " + $r.Out)
    $modelsPath = Join-Path (Join-Path (Join-Path $piDir 'pi-data') 'agent') 'models.json'
    $modelsOk = $false
    if (Test-Path -LiteralPath $modelsPath) {
        $m = [IO.File]::ReadAllText($modelsPath) | ConvertFrom-Json
        $modelsOk = ($m.providers.local.models[0].contextWindow -eq 12288) -and ($m.providers.local.apiKey -eq '$PI_LOCAL_API_KEY') -and ($m.providers.local.api -eq 'openai-completions')
    }
    Write-Check 'models.json carries the server context size and an env key reference' $modelsOk
    $req = Join-Path $capture 'request-1.json'
    $reqOk = $false
    if (Test-Path -LiteralPath $req) { $body = [IO.File]::ReadAllText($req) | ConvertFrom-Json; $reqOk = (@($body.tools).Count -ge 4) -and ($body.model -eq 'fake-model') }
    Write-Check 'pi sent its tools and the served model id' $reqOk
    $proxyLog = Join-Path $work 'proxy.log'
    # Only proxy-form requests (CONNECT or an absolute URI) count: the helper's
    # listening-port scan also probes the logger's own port with GET /v1/models.
    $proxied = @()
    if (Test-Path -LiteralPath $proxyLog) { $proxied = @(Get-Content -LiteralPath $proxyLog | Where-Object { $_ -match '^(CONNECT \S+|[A-Z]+ https?://)' }) }
    # Positive control: the same pi with a non-loopback server must show up at
    # the proxy, or the check above proves nothing.
    $controlAgent = Join-Path $work 'control-agent'
    New-Item -ItemType Directory -Path $controlAgent -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $controlAgent 'models.json'), '{"providers":{"local":{"baseUrl":"http://198.51.100.7:8080/v1","api":"openai-completions","apiKey":"none","models":[{"id":"m","contextWindow":16384}]}}}')
    $piExe = Join-Path (Join-Path (Join-Path $piDir 'pi-data') ('pi-' + ($zip[0].Name -replace '^pi-|-windows-x64\.zip$', '') + '-windows-x64')) 'pi.exe'
    $controlRunner = Join-Path $work 'control.ps1'
    [IO.File]::WriteAllText($controlRunner, "`$env:PI_OFFLINE = '1'; `$env:PI_CODING_AGENT_DIR = '$controlAgent'`r`n& '$piExe' --model local/m --no-session --print hi`r`nexit `$LASTEXITCODE`r`n")
    $null = Invoke-Hidden -File $controlRunner -Arguments @() -OutBase (Join-Path $work 'control') -StdIn $empty -TimeoutSec 60 -Environment $proxyEnv
    $control = @()
    if (Test-Path -LiteralPath $proxyLog) { $control = @(Get-Content -LiteralPath $proxyLog | Where-Object { $_ -match '^(CONNECT \S+|[A-Z]+ https?://)' }) }
    $controlOk = $control.Count -gt $proxied.Count
    Write-Check 'pi sends non-loopback requests through the proxy (control)' $controlOk 'the control request never reached the proxy, so the offline check is inconclusive'
    Write-Check 'PI_OFFLINE run made no request through the proxy' (($proxied.Count -eq 0) -and $controlOk) ('proxy saw: ' + ($proxied -join '; '))

    # 2. -BaseUrl without /v1 plus -ApiKey.
    $r = Invoke-Hidden -File $helper -Arguments @('-BaseUrl', "127.0.0.1:$fakePort", '-ApiKey', 'smoke-key-123', '--print', 'hi') -OutBase (Join-Path $work 'run2') -StdIn $empty
    $headers = @(Get-ChildItem -LiteralPath $capture -Filter 'request-*.headers' | Sort-Object LastWriteTime | Select-Object -Last 1)
    $authOk = ($headers.Count -eq 1) -and ([IO.File]::ReadAllText($headers[0].FullName) -match '(?m)^Authorization: Bearer smoke-key-123')
    Write-Check '-BaseUrl host:port and -ApiKey reach the server' (($r.Exit -eq 0) -and $authOk) $r.Out
    # Search every settings and session file; an empty list would prove nothing.
    $dataFiles = @(Get-ChildItem -LiteralPath (Join-Path $piDir 'pi-data') -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.json', '.jsonl' })
    $haveModels = @($dataFiles | Where-Object { $_.FullName -like '*\agent\models.json' }).Count -eq 1
    $leak = @($dataFiles | Select-String -SimpleMatch 'smoke-key-123' -List)
    Write-Check 'the API key is not written under pi-data' ($haveModels -and $leak.Count -eq 0) ("files searched: $($dataFiles.Count); found in: " + (($leak | ForEach-Object { $_.Path }) -join ', '))

    # 2b. A proxy set on the PC without a loopback NO_PROXY entry (common on
    # corporate PCs) must not see pi's local requests.
    $before = 0
    if (Test-Path -LiteralPath $proxyLog) { $before = @(Get-Content -LiteralPath $proxyLog).Count }
    $r = Invoke-Hidden -File $helper -Arguments @('-BaseUrl', "http://127.0.0.1:$fakePort/v1", '--print', 'hi') -OutBase (Join-Path $work 'run2b') -StdIn $empty -Environment @{ HTTPS_PROXY = "http://127.0.0.1:$proxyPort"; HTTP_PROXY = "http://127.0.0.1:$proxyPort"; NO_PROXY = $null }
    $after = @()
    if (Test-Path -LiteralPath $proxyLog) { $after = @(Get-Content -LiteralPath $proxyLog | Select-Object -Skip $before) }
    Write-Check 'a proxy without NO_PROXY never sees local requests' (($r.Exit -eq 0) -and ($r.Out -match 'FAKE-OK') -and ($after.Count -eq 0)) ("exit $($r.Exit); proxy saw: " + ($after -join '; '))

    # 3. Bad -BaseUrl fails cleanly.
    $r = Invoke-Hidden -File $helper -Arguments @('-BaseUrl', 'http://127.0.0.1:1/v1', '--version') -OutBase (Join-Path $work 'run3') -StdIn $empty
    Write-Check 'a bad -BaseUrl exits 1 with a message' (($r.Exit -eq 1) -and ($r.Out -match 'did not return a model list')) ("exit $($r.Exit): " + $r.Out)

    # 4. Resolve the endpoint without sending a prompt to an unknown server.
    if ($TestDiscovery) {
        $r = Invoke-Hidden -File $helper -Arguments @('--version') -OutBase (Join-Path $work 'run4') -StdIn $empty
        Write-Check 'listening-port scan finds the stand-in server' (($r.Exit -eq 0) -and ($r.Out -match [regex]::Escape("127.0.0.1:$fakePort/v1"))) $r.Out
    }

    # FULL CHECK (option 2): a real model through -StartLlamafile. Off unless -WithLlamafile.
    if ($WithLlamafile) {
        $engine = Join-Path $treeLf 'llamafile.exe'
        $modelPath = Join-Path $treeLf $Model
        if (-not (Test-Path -LiteralPath $engine) -or -not (Test-Path -LiteralPath $modelPath)) { throw "Need $engine and $modelPath for -WithLlamafile." }
        $project = Join-Path $work 'project'
        New-Item -ItemType Directory -Path $project -Force | Out-Null
        $token = 'PCR-' + [guid]::NewGuid().ToString('N').Substring(0, 8).ToUpperInvariant()
        [IO.File]::WriteAllText((Join-Path $project 'note.txt'), "The secret word is $token.`r`n")
        $runner = Join-Path $work 'full-run.ps1'
        $lfArgs = ''
        if ($LlamafileArgs.Count -gt 0) { $lfArgs = ' -LlamafileArgs ' + (($LlamafileArgs | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ',') }
        $runnerText = "Set-Location -LiteralPath '$project'`r`n& '$helper' -Engine '$engine' -StartLlamafile '$modelPath'$lfArgs --print 'Use your read tool to open note.txt in the current directory, then reply with only the secret word it contains.'`r`nexit `$LASTEXITCODE`r`n"
        [IO.File]::WriteAllText($runner, $runnerText)
        Write-Host "Full check with $Model (slow on CPU; limit $FullTimeoutSec s) ..."
        $r = Invoke-Hidden -File $runner -Arguments @() -OutBase (Join-Path $work 'full') -StdIn $empty -TimeoutSec $FullTimeoutSec
        Write-Host ("Full check took {0:N0} s." -f $r.Seconds)
        Write-Check "pi with $Model read note.txt and repeated its token" (($r.Exit -eq 0) -and ($r.Out -match [regex]::Escape($token))) ("exit $($r.Exit): " + $r.Out)
        Start-Sleep -Seconds 2
        $left = @(Get-CimInstance Win32_Process -Filter "Name like 'llamafile%'" | Where-Object { $_.CommandLine -match [regex]::Escape($modelPath) })
        Write-Check 'the helper stopped the llamafile server it started' ($left.Count -eq 0)
        foreach ($p in $left) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    } else {
        Write-Host 'Full model check skipped (add -WithLlamafile to run it; slow on CPU).'
    }
} finally {
    foreach ($c in $children) { try { if (-not $c.HasExited) { $c.Kill() } } catch { } }
}

if ($script:Failed -gt 0) {
    Write-Host "$($script:Failed) check(s) failed; outputs are in $work." -ForegroundColor Red
    exit 1
}
Write-Host "All checks passed. Scratch folder: $work (delete when done)."
exit 0
