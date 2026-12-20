<#
.SYNOPSIS
    Generates Herdr (hc) templates from the herdr-orchestrate harness and role files.
.DESCRIPTION
    Builds one template per harness and role, named <harness>-<role>.md, from
    harnesses\*.md (launch command and settings) and roles\*.md (description
    and instructions) next to this script. Read-only roles (edits: no) also get
    roles\_read-only.md. Each template is marked with "managed-by:
    herdr-orchestrate"; only marked files are updated or removed, so templates
    you wrote yourself are left alone. Harnesses whose program is not
    installed are skipped unless -IncludeMissing is given.

    Herdr runs a template's command through sh. On Windows sh is usually not on
    PATH; the script warns and prints the fix (add Git's bin folder).
.PARAMETER Destination
    Template folder. Defaults to %APPDATA%\herdr-core\templates, the folder hc
    reads on Windows.
.PARAMETER Harness
    Only these harnesses (e.g. codex, agy). Default: all.
.PARAMETER Role
    Only these roles (e.g. dev, review). Default: all.
.PARAMETER IncludeMissing
    Also write templates for harnesses whose program is not found.
.PARAMETER Force
    Overwrite same-named templates that are not marked as managed.
.PARAMETER SourceRoot
    Folder holding harnesses\ and roles\. Defaults to the skill folder.
.EXAMPLE
    PS C:\> & "$HOME\.claude\skills\herdr-orchestrate\scripts\Install-HerdrTemplates.ps1"
    Installs or updates all templates for the harnesses found on this machine.
.EXAMPLE
    PS C:\> .\Install-HerdrTemplates.ps1 -Harness codex -Role review -WhatIf
    Shows what would change for codex-review only.
.OUTPUTS
    One object per template: Name, Action (Added, Updated, Unchanged, Removed,
    Skipped), Reason, Path.
.NOTES
    Author: jjw(@thejjw)
    Last Edit: 2026-12
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$Destination = (Join-Path $env:APPDATA 'herdr-core\templates'),
    [string[]]$Harness,
    [string[]]$Role,
    [switch]$IncludeMissing,
    [switch]$Force,
    [string]$SourceRoot = (Split-Path -Parent $PSScriptRoot)
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$marker = 'herdr-orchestrate'
# Header keys copied from a harness file into its templates (Herdr template settings).
$passThroughKeys = @('ready', 'submit', 'stop', 'paste_gap_ms')

# Splits a source file into its "key: value" header and its body text.
function Read-SourceFile([string]$Path) {
    $lines = [IO.File]::ReadAllText($Path) -replace "`r`n", "`n" -split "`n"
    $header = [ordered]@{}
    $bodyStart = 0
    if ($lines.Count -gt 0 -and $lines[0].Trim() -eq '---') {
        for ($i = 1; $i -lt $lines.Count; $i++) {
            if ($lines[$i].Trim() -eq '---') { $bodyStart = $i + 1; break }
            $colon = $lines[$i].IndexOf(':')
            if ($colon -gt 0) { $header[$lines[$i].Substring(0, $colon).Trim()] = $lines[$i].Substring($colon + 1).Trim() }
        }
        if ($bodyStart -eq 0) { throw "Unclosed header in $Path" }
    }
    # Guard the range: $a[n..(n-1)] would count backwards instead of being empty.
    $body = if ($bodyStart -lt $lines.Count) { ($lines[$bodyStart..($lines.Count - 1)] -join "`n").Trim() } else { '' }
    [pscustomobject]@{ Name = [IO.Path]::GetFileNameWithoutExtension($Path); Header = $header; Body = $body }
}

# Reads the template header of an existing file; empty when it has none.
function Read-TemplateHeader([string]$Path) {
    try { (Read-SourceFile $Path).Header } catch { [ordered]@{} }
}

function New-Result([string]$Name, [string]$Action, [string]$Reason, [string]$Path) {
    [pscustomobject]@{ Name = $Name; Action = $Action; Reason = $Reason; Path = $Path }
}

$harnessDir = Join-Path $SourceRoot 'harnesses'
$roleDir = Join-Path $SourceRoot 'roles'
foreach ($dir in $harnessDir, $roleDir) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw "Source folder not found: $dir" }
}

$harnesses = @(Get-ChildItem -LiteralPath $harnessDir -Filter '*.md' -File | Sort-Object Name | ForEach-Object { Read-SourceFile $_.FullName })
$roles = @(Get-ChildItem -LiteralPath $roleDir -Filter '*.md' -File | Where-Object { $_.Name -notlike '_*' } | Sort-Object Name | ForEach-Object { Read-SourceFile $_.FullName })
$readOnlyPath = Join-Path $roleDir '_read-only.md'
$readOnlyText = if (Test-Path -LiteralPath $readOnlyPath) { (Read-SourceFile $readOnlyPath).Body } else { '' }

foreach ($h in $harnesses) {
    if (-not $h.Header.Contains('command') -or -not $h.Header['command']) { throw "harnesses\$($h.Name).md has no command" }
}
foreach ($item in @($harnesses) + @($roles)) {
    if ($item.Name -notmatch '^[a-z0-9][a-z0-9-]*$') { throw "Invalid source name '$($item.Name)': use a-z, 0-9 and -" }
}
foreach ($pair in @(@{ Wanted = $Harness; Known = $harnesses; Kind = 'harness' }, @{ Wanted = $Role; Known = $roles; Kind = 'role' })) {
    foreach ($w in @($pair.Wanted | Where-Object { $_ })) {
        if (-not ($pair.Known | Where-Object { $_.Name -eq $w })) { throw "Unknown $($pair.Kind) '$w'" }
    }
}

# Herdr starts templates through sh; Windows rarely has it on PATH. New terminals
# (and Herdr) read the stored PATH, so a folder added there since this shell
# started counts too.
$storedPath = @('User', 'Machine' | ForEach-Object { [Environment]::GetEnvironmentVariable('PATH', $_) }) -join ';'
$shOnStoredPath = @($storedPath -split ';' | Where-Object { $_ } | Where-Object {
        Test-Path -LiteralPath (Join-Path ([Environment]::ExpandEnvironmentVariables($_)) 'sh.exe')
    }).Count -gt 0
if (-not $shOnStoredPath -and -not (Get-Command sh -CommandType Application -ErrorAction SilentlyContinue)) {
    $gitBin = Join-Path $env:ProgramFiles 'Git\bin'
    $fix = if (Test-Path -LiteralPath (Join-Path $gitBin 'sh.exe')) { "Add $gitBin to the user PATH" } else { 'Install Git for Windows, then add its bin folder to the user PATH' }
    Write-Warning "sh is not on PATH, so Herdr cannot start these templates (spawn_failed). $fix, then open a new terminal."
}

if (-not (Test-Path -LiteralPath $Destination)) {
    if ($PSCmdlet.ShouldProcess($Destination, 'Create template folder')) { $null = New-Item -ItemType Directory -Path $Destination -Force }
}

$expected = @{}
foreach ($h in $harnesses) { foreach ($r in $roles) { $expected["$($h.Name)-$($r.Name)"] = $true } }

foreach ($h in $harnesses) {
    if ($Harness -and $Harness -notcontains $h.Name) { continue }
    $probe = if ($h.Header.Contains('probe') -and $h.Header['probe']) { $h.Header['probe'] } else { ($h.Header['command'] -split '\s+')[0] }
    $installed = [bool](Get-Command $probe -ErrorAction SilentlyContinue)

    foreach ($r in $roles) {
        if ($Role -and $Role -notcontains $r.Name) { continue }
        $name = "$($h.Name)-$($r.Name)"
        $path = Join-Path $Destination "$name.md"
        if (-not $installed -and -not $IncludeMissing) { New-Result $name 'Skipped' "$probe not found" $path; continue }

        $readOnly = $r.Header.Contains('edits') -and $r.Header['edits'] -eq 'no'
        $description = "$($h.Name) $($r.Name): $($r.Header['description'])"
        $head = @('---', "description: $description", "command: $($h.Header['command'])")
        foreach ($key in $passThroughKeys) { if ($h.Header.Contains($key)) { $head += "${key}: $($h.Header[$key])" } }
        $head += "managed-by: $marker"
        $head += '---'
        $body = if ($readOnly -and $readOnlyText) { "$readOnlyText`n`n$($r.Body)" } else { $r.Body }
        $content = (($head -join "`n") + "`n" + $body + "`n")

        $action = 'Added'
        if (Test-Path -LiteralPath $path) {
            $existingHeader = Read-TemplateHeader $path
            $managed = $existingHeader.Contains('managed-by') -and $existingHeader['managed-by'] -eq $marker
            if (-not $managed -and -not $Force) { New-Result $name 'Skipped' 'existing template is not managed by herdr-orchestrate (use -Force)' $path; continue }
            if ([IO.File]::ReadAllText($path) -ceq $content) { New-Result $name 'Unchanged' '' $path; continue }
            $action = 'Updated'
        }
        if ($PSCmdlet.ShouldProcess($path, $(if ($action -eq 'Added') { 'Add template' } else { 'Update template' }))) {
            [IO.File]::WriteAllText($path, $content, (New-Object Text.UTF8Encoding $false))
            New-Result $name $action '' $path
        }
    }
}

# Remove managed templates whose harness or role no longer exists in the sources.
if (Test-Path -LiteralPath $Destination) {
    foreach ($file in @(Get-ChildItem -LiteralPath $Destination -Filter '*.md' -File)) {
        $name = $file.BaseName
        if ($expected.ContainsKey($name)) { continue }
        $header = Read-TemplateHeader $file.FullName
        if (-not ($header.Contains('managed-by') -and $header['managed-by'] -eq $marker)) { continue }
        if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove stale template')) {
            Remove-Item -LiteralPath $file.FullName -Force
            New-Result $name 'Removed' 'no longer in the sources' $file.FullName
        }
    }
}
