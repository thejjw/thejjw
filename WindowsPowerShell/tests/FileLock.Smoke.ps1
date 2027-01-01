# Run in a fresh 64-bit Windows PowerShell or pwsh. Only the disposable child
# below is eligible for the opt-in forced-close check. Never pass a real path.
[CmdletBinding()]
param([switch]$TestClose, [switch]$TestBatch)
$ErrorActionPreference = 'Stop'
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'), [ref]$null, [ref]$errors)
if ($errors) { throw ($errors -join '; ') }
$ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $n.Name -in 'Initialize-FileLockNative','Get-FileLockHandle','Get-FileLockProcess','Close-FileLockHandle',
        'Start-FileLockWorker','Receive-FileLockWorker','Stop-FileLockWorker',
        'Invoke-MediaBatch','Invoke-And','Test-IsAdministrator'}, $true) | ForEach-Object {
    . ([scriptblock]::Create($_.Extent.Text))
}

# Windows PowerShell can emit an input BOM before the worker request.
$encoding = [Console]::InputEncoding
try {
    [Console]::InputEncoding = [Text.Encoding]::UTF8
    $probe = Start-FileLockWorker { param($text) $text.ToUpperInvariant() } @('folder [a]')
    try {
        if ((Receive-FileLockWorker $probe 10000) -cne 'FOLDER [A]') { throw 'UTF-8 worker request failed.' }
    }
    finally { Stop-FileLockWorker $probe.Process }
}
finally { [Console]::InputEncoding = $encoding }
'PASS: UTF-8 console worker request'

$root = [IO.Directory]::CreateDirectory((Join-Path $env:TEMP ([guid]::NewGuid()))).FullName
$folder = [IO.Directory]::CreateDirectory((Join-Path $root 'media (5)')).FullName
$file = Join-Path $folder '[sample].txt'
$child = $null
Push-Location -LiteralPath $root
try {
    # The child holds the directory as its cwd and a distinct exclusive file.
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = (Get-Process -Id $PID).Path
    $info.WorkingDirectory = $folder
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.CreateNoWindow = $true
    $command = '$stream=[IO.File]::Open("[sample].txt", "CreateNew", "ReadWrite", "None"); if ($stream) { "ready"; Start-Sleep 180 }'
    $info.Arguments = '-NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
    $child = [Diagnostics.Process]::Start($info)
    if ($child.StandardOutput.ReadLine() -ne 'ready') { throw 'Child could not create test file.' }
    $exact = @(Get-FileLockHandle $folder | Where-Object ProcessId -eq $child.Id)
    if (!$exact -or $exact.Path -contains $file) { throw 'Direct directory match failed.' }
    $tree = @(Get-Item -LiteralPath $folder | Get-FileLockHandle -Recurse | Where-Object ProcessId -eq $child.Id)
    if ($tree.Path -notcontains $file -or $tree.Path -notcontains $folder) { throw 'Recursive handle search failed.' }
    $owners = @(Get-FileLockProcess $folder -Recurse | Where-Object ProcessId -eq $child.Id)
    if ($owners.Count -ne 1) { throw 'Expected one unique child process.' }
    $held = @(Get-FileLockHandle -LiteralPath $file | Where-Object ProcessId -eq $child.Id)
    if ($held.Count -ne 1 -or $held[0].Path -cne $file) { throw 'Expected one exact child file handle.' }
    $alias = @(Get-FileLockHandle $folder.ToUpperInvariant() | Where-Object ProcessId -eq $child.Id)
    if (!$alias -or $alias[0].Path -cne $folder) { throw 'Case alias did not resolve to on-disk spelling.' }
    # Keep -WhatIf so that a regression cannot close anything.
    $rejected = $false
    try { $held[0], $exact[0] | Close-FileLockHandle -WhatIf }
    catch { $rejected = $_.Exception.Message -like 'Select exactly one*' }
    if (!$rejected) { throw 'Multiple close inputs were accepted.' }
    $held[0] | Close-FileLockHandle -WhatIf
    try { [IO.File]::Open($file,'Open','ReadWrite','None').Dispose(); throw 'Preview released the file.' }
    catch [IO.IOException] { if ($_.Exception.HResult -ne -2147024864) { throw } }
    'PASS: directory, recursion, process grouping, literal file, case alias, single input and preview'

    # A pending synchronous watch blocks name queries on its own handle.
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Threading;
using Microsoft.Win32.SafeHandles;
public static class FileLockSmokeWatch {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode)]
    static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint mode, uint flags, IntPtr template);
    [DllImport("kernel32.dll")]
    static extern bool ReadDirectoryChangesW(SafeFileHandle file, IntPtr data, int size, bool tree, uint filter, out int got, IntPtr overlapped, IntPtr routine);
    public static Thread Start(string path) {
        var thread = new Thread(() => {
            int got;
            IntPtr data = Marshal.AllocHGlobal(4096);
            using (var file = CreateFile(path, 1, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero))
                ReadDirectoryChangesW(file, data, 4096, false, 1, out got, IntPtr.Zero, IntPtr.Zero);
            Marshal.FreeHGlobal(data);
        });
        thread.IsBackground = true;
        thread.Start();
        return thread;
    }
}
'@
    $watched = [IO.Directory]::CreateDirectory((Join-Path $root 'watched')).FullName
    $watch = [FileLockSmokeWatch]::Start($watched)
    Start-Sleep -Milliseconds 300
    $found = @(Get-FileLockHandle $watched | Where-Object ProcessId -eq $PID)
    $pending = $watch.IsAlive
    [IO.File]::WriteAllText((Join-Path $watched 'wake'), '')
    if (!$pending -or !$watch.Join(5000) -or !$found) { throw 'Pending synchronous watch was not inspected.' }

    # A worker stuck in a native call must be killed promptly.
    $stuck = Start-FileLockWorker { [Threading.Thread]::Sleep(60000) } @()
    $worker = Get-Process -Id $stuck.Process.Id
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try { Receive-FileLockWorker $stuck 1000; throw 'Missing scan timeout.' }
    catch [TimeoutException] { }
    finally { Stop-FileLockWorker $stuck.Process }
    if (!$worker.WaitForExit(5000) -or $timer.ElapsedMilliseconds -gt 5000) { throw 'Stuck worker was not stopped.' }
    'PASS: pending synchronous watch and stuck worker'

    if ($TestBatch) {
        # Simulate an empty external result without contacting Sysinternals
        # Live; run the real native job and filesystem rename.
        function Convert-JpgToJxlCjxl {}
        function Convert-VideoToAv1AbAv1 {}
        function Convert-VideoToAv1 {}
        $startWorker = ${function:Start-FileLockWorker}
        function Start-FileLockWorker($ScriptBlock, $ArgumentList) {
            if ("$ScriptBlock" -match 'FileLocksmith') { $ScriptBlock = { return } }
            & $startWorker $ScriptBlock $ArgumentList
        }
        $attempts = [Collections.Generic.List[long]]::new()
        function Rename-Item($LiteralPath, $NewName) {
            $attempts.Add($timer.ElapsedMilliseconds)
            if ($attempts.Count -eq 3 -and $transient) { $transient.Dispose() }
            Microsoft.PowerShell.Management\Rename-Item -LiteralPath $LiteralPath -NewName $NewName -ErrorAction Stop
        }
        $timer = [Diagnostics.Stopwatch]::StartNew()
        # Only a descendant is locked, until just before the third attempt.
        $nested = [IO.Directory]::CreateDirectory((Join-Path $root 'nested')).FullName
        $transient = [IO.File]::Open((Join-Path $nested 'held'), 'CreateNew', 'ReadWrite', 'None')
        try {
            Set-Location -LiteralPath $nested
            $null = Invoke-MediaBatch
            if ($attempts.Count -ne 3 -or $global:LASTEXITCODE -ne 0 -or
                ![IO.File]::Exists("$nested.cvt\held")) { throw 'Descendant lock was not retried.' }
        }
        finally { $transient.Dispose() }

        # An existing destination must fail at once, even with a locked descendant.
        $attempts.Clear()
        $null = [IO.Directory]::CreateDirectory($nested)
        $transient = [IO.File]::Open((Join-Path $nested 'held'), 'CreateNew', 'ReadWrite', 'None')
        try {
            Set-Location -LiteralPath $nested
            $failed = $false
            try { $null = Invoke-MediaBatch } catch { $failed = $true }
            if (!$failed -or $attempts.Count -ne 1) { throw 'Existing destination was retried.' }
        }
        finally { $transient.Dispose(); $transient = $null }
        'PASS: descendant-only transient lock and existing destination'

        $attempts.Clear()
        Set-Location -LiteralPath $folder
        $timer.Restart()
        try { $null = Invoke-MediaBatch -WarningVariable notes; throw 'Unexpected rename success.' }
        catch { if ($_.Exception.GetBaseException().HResult -ne -2147024864) { throw } }
        if (($notes -join ' ') -notmatch "PID $($child.Id)\)" -or $child.HasExited) { throw 'Native job missed holder.' }
        if (($notes -join "`n") -notmatch "(?m)PID $($child.Id)\): $([regex]::Escape($folder))\r?$") { throw 'Exact folder was not preferred.' }
        if ($attempts.Count -ne 4 -or $global:LASTEXITCODE -ne 1) { throw 'Incorrect rename failure status.' }
        foreach ($n in 1..3) {
            $interval = $attempts[$n] - $attempts[$n - 1]
            if ($interval -lt 980*$n -or $interval -gt 1000*$n + 750) { throw "Retry $n delayed $interval ms." }
        }
        "PASS: native fallback, retry attempts (ms): $attempts"
    }
    if ($TestClose) {
        $fresh = @(Get-FileLockHandle $file | Where-Object ProcessId -eq $child.Id)
        if ($fresh.Count -ne 1 -or $fresh[0].Path -cne $file -or $child.HasExited -or
            $fresh[0].ProcessStartTime -ne $child.StartTime.ToFileTimeUtc()) { throw 'Unexpected target; refusing closure.' }
        if ($child.SessionId -eq 0) {
            try { $fresh[0] | Close-FileLockHandle -Confirm:$false; throw 'Session 0 closure was not rejected.' }
            catch { if ($_.Exception.GetBaseException().Message -notlike 'Refusing current*') { throw } }
            try { [IO.File]::Open($file,'Open','ReadWrite','None').Dispose(); throw 'Protected handle was closed.' }
            catch [IO.IOException] { if ($_.Exception.HResult -ne -2147024864) { throw } }
            'PASS: session 0 closure refused; run from a desktop session to test release'
        }
        else {
            $fresh[0] | Close-FileLockHandle -Confirm:$false
            [IO.File]::Open($file,'Open','ReadWrite','None').Dispose()
            if ($child.HasExited) { throw 'Child did not survive closure.' }
            'PASS: disposable file released without terminating its owner'
        }
    }
}
finally {
    if ($child) {
        if (!$child.HasExited) { $child.Kill(); $child.WaitForExit() }
        $child.Dispose()
    }
    Pop-Location
    [IO.Directory]::Delete($root, $true)
}
