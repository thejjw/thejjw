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
        'Invoke-MediaBatch','Invoke-And','Test-IsAdministrator'}, $true) | ForEach-Object {
    . ([scriptblock]::Create($_.Extent.Text))
}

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
    $command = '$stream=[IO.File]::Open("[sample].txt", "CreateNew", "ReadWrite", "None"); if ($stream) { "ready"; Start-Sleep 60 }'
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
    $held[0] | Close-FileLockHandle -WhatIf
    try { [IO.File]::Open($file,'Open','ReadWrite','None').Dispose(); throw 'Preview released the file.' }
    catch [IO.IOException] { if ($_.Exception.HResult -ne -2147024864) { throw } }
    'PASS: directory, recursion, process grouping, literal file and preview'

    if ($TestBatch) {
        # Simulate an empty external result without contacting Sysinternals
        # Live; run the real native job and filesystem rename.
        function Convert-JpgToJxlCjxl {}
        function Convert-VideoToAv1AbAv1 {}
        function Convert-VideoToAv1 {}
        function Start-Job($ScriptBlock, $ArgumentList) {
            if ($ArgumentList.Count -eq 2) { $ScriptBlock = { return } }
            Microsoft.PowerShell.Core\Start-Job -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList
        }
        $attempts = [Collections.Generic.List[long]]::new()
        function Rename-Item($LiteralPath, $NewName) {
            $attempts.Add($timer.ElapsedMilliseconds)
            Microsoft.PowerShell.Management\Rename-Item -LiteralPath $LiteralPath -NewName $NewName -ErrorAction Stop
        }
        Set-Location -LiteralPath $folder
        $timer = [Diagnostics.Stopwatch]::StartNew()
        try { $null = Invoke-MediaBatch -WarningVariable notes; throw 'Unexpected rename success.' }
        catch { if ($_.Exception.GetBaseException().HResult -ne -2147024864) { throw } }
        if (($notes -join ' ') -notmatch "PID $($child.Id)\)" -or $child.HasExited) { throw 'Native job missed holder.' }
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
