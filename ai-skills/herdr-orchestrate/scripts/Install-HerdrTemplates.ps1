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
    Only these harnesses (e.g. codex, agy). Default: all. Names are lowercase
    and case-sensitive, matching the sh installer. A filtered run (-Harness or
    -Role) removes no stale templates; run without filters to clean up.
.PARAMETER Role
    Only these roles (e.g. dev, review). Default: all. Same rules as -Harness.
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
    [ValidateNotNullOrEmpty()][string]$Destination = (Join-Path $env:APPDATA 'herdr-core\templates'),
    [string[]]$Harness,
    [string[]]$Role,
    [switch]$IncludeMissing,
    [switch]$Force,
    [ValidateNotNullOrEmpty()][string]$SourceRoot = (Split-Path -Parent $PSScriptRoot)
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
$marker = 'herdr-orchestrate'
# Header keys copied from a harness file into its templates (Herdr template settings).
$passThroughKeys = @('ready', 'submit', 'stop', 'paste_gap_ms')
$utf8 = New-Object Text.UTF8Encoding $false

# Splits a source file into its "key: value" header and its body text. The
# rules match install-herdr-templates.sh byte for byte: keys and values are
# case-sensitive, the first occurrence of a key wins, only spaces and tabs are
# trimmed, and the body loses only its leading and trailing blank lines.
function Read-SourceFile([string]$Path) {
    # ReadAllText drops a UTF-8 BOM; the sh script strips it explicitly.
    $lines = [IO.File]::ReadAllText($Path) -replace "`r`n", "`n" -split "`n"
    $header = New-Object Collections.Specialized.OrderedDictionary ([StringComparer]::Ordinal)
    $blanks = [char[]]" `t"
    $bodyStart = 0
    if ($lines[0] -cmatch '^---[ \t]*$') {
        for ($i = 1; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -cmatch '^---[ \t]*$') { $bodyStart = $i + 1; break }
            $colon = $lines[$i].IndexOf(':')
            if ($colon -gt 0) {
                $key = $lines[$i].Substring(0, $colon).Trim($blanks)
                if (-not $header.Contains($key)) { $header[$key] = $lines[$i].Substring($colon + 1).Trim($blanks) }
            }
        }
        if ($bodyStart -eq 0) { throw "Unclosed header in $Path" }
    }
    $first = $bodyStart
    $last = $lines.Count - 1
    while ($first -le $last -and $lines[$first] -cmatch '^[ \t]*$') { $first++ }
    while ($last -ge $first -and $lines[$last] -cmatch '^[ \t]*$') { $last-- }
    # Guard the range: $a[n..(n-1)] would count backwards instead of being empty.
    $body = if ($first -le $last) { $lines[$first..$last] -join "`n" } else { '' }
    [pscustomobject]@{ Name = [IO.Path]::GetFileNameWithoutExtension($Path); Header = $header; Body = $body }
}

# Value of a header key, or '' when it is missing.
function Get-HeaderValue($Header, [string]$Key) {
    if ($Header.Contains($Key)) { [string]$Header[$Key] } else { '' }
}

# True when an existing template file carries this script's marker.
function Test-Managed([string]$Path) {
    try { $header = (Read-SourceFile $Path).Header } catch { return $false }
    (Get-HeaderValue $header 'managed-by') -ceq $marker
}

function New-Result([string]$Name, [string]$Action, [string]$Reason, [string]$Path) {
    [pscustomobject]@{ Name = $Name; Action = $Action; Reason = $Reason; Path = $Path }
}

# File APIs use the process directory, which can differ from Get-Location.
$SourceRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SourceRoot)
$Destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
$harnessDir = Join-Path $SourceRoot 'harnesses'
$roleDir = Join-Path $SourceRoot 'roles'
foreach ($dir in $harnessDir, $roleDir) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw "Source folder not found: $dir" }
}

$harnesses = @(Get-ChildItem -LiteralPath $harnessDir -Filter '*.md' -File | Sort-Object Name | ForEach-Object { Read-SourceFile $_.FullName })
$roles = @(Get-ChildItem -LiteralPath $roleDir -Filter '*.md' -File | Where-Object { $_.Name -notlike '_*' } | Sort-Object Name | ForEach-Object { Read-SourceFile $_.FullName })
# An empty source set would mark every managed template as stale.
if (-not $harnesses.Count) { throw "No harnesses found in $harnessDir" }
if (-not $roles.Count) { throw "No roles found in $roleDir" }
$readOnlyPath = Join-Path $roleDir '_read-only.md'
$readOnlyText = if (Test-Path -LiteralPath $readOnlyPath -PathType Leaf) { (Read-SourceFile $readOnlyPath).Body } else { '' }

foreach ($item in @($harnesses) + @($roles)) {
    if ($item.Name -cnotmatch '^[a-z0-9][a-z0-9-]*$') { throw "Invalid source name '$($item.Name)': use a-z, 0-9 and -" }
}
foreach ($h in $harnesses) {
    if (-not (Get-HeaderValue $h.Header 'command')) { throw "harnesses\$($h.Name).md has no command" }
}
foreach ($r in $roles) {
    $edits = Get-HeaderValue $r.Header 'edits'
    if ($edits -cnotin 'yes', 'no') { throw "roles\$($r.Name).md must specify edits: yes or edits: no" }
    if ($edits -ceq 'no' -and -not $readOnlyText) { throw "Missing or empty instructions in $readOnlyPath" }
}
$wantedHarnesses = @($Harness | Where-Object { $_ })
$wantedRoles = @($Role | Where-Object { $_ })
foreach ($pair in @(@{ Wanted = $wantedHarnesses; Known = $harnesses; Kind = 'harness' }, @{ Wanted = $wantedRoles; Known = $roles; Kind = 'role' })) {
    foreach ($w in $pair.Wanted) {
        if (-not ($pair.Known | Where-Object { $_.Name -ceq $w })) { throw "Unknown $($pair.Kind) '$w'" }
    }
}

$expected = @{}
foreach ($h in $harnesses) {
    foreach ($r in $roles) {
        $name = "$($h.Name)-$($r.Name)"
        if ($expected.ContainsKey($name)) { throw "Ambiguous template name '$name'" }
        $expected[$name] = $true
    }
}

# Herdr starts templates through sh; Windows rarely has it on PATH. New terminals
# (and Herdr) read the stored PATH, so a folder added there since this shell
# started counts too.
$storedPath = @('User', 'Machine' | ForEach-Object { [Environment]::GetEnvironmentVariable('PATH', $_) }) -join ';'
$shOnStoredPath = @($storedPath -split ';' | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ } | Where-Object {
        try {
            Test-Path -LiteralPath (Join-Path ([Environment]::ExpandEnvironmentVariables($_)) 'sh.exe') -PathType Leaf -ErrorAction SilentlyContinue
        } catch { $false }
    }).Count -gt 0
if (-not $shOnStoredPath -and -not (Get-Command sh -CommandType Application -ErrorAction SilentlyContinue)) {
    $gitBin = Join-Path $env:ProgramFiles 'Git\bin'
    $fix = if (Test-Path -LiteralPath (Join-Path $gitBin 'sh.exe')) { "Add $gitBin to the user PATH" } else { 'Install Git for Windows, then add its bin folder to the user PATH' }
    Write-Warning "sh is not on PATH, so Herdr cannot start these templates (spawn_failed). $fix, then open a new terminal."
}

if (-not (Test-Path -LiteralPath $Destination)) {
    if ($PSCmdlet.ShouldProcess($Destination, 'Create template folder')) { $null = New-Item -ItemType Directory -Path $Destination -Force }
}

foreach ($h in $harnesses) {
    if ($wantedHarnesses.Count -gt 0 -and $wantedHarnesses -notcontains $h.Name) { continue }
    $probe = Get-HeaderValue $h.Header 'probe'
    if (-not $probe) { $probe = ($h.Header['command'] -split ' ')[0] }
    $installed = [bool](Get-Command -Name $probe -CommandType Application -ErrorAction SilentlyContinue)

    foreach ($r in $roles) {
        if ($wantedRoles.Count -gt 0 -and $wantedRoles -notcontains $r.Name) { continue }
        $name = "$($h.Name)-$($r.Name)"
        $path = Join-Path $Destination "$name.md"
        if (-not $installed -and -not $IncludeMissing) { New-Result $name 'Skipped' "$probe not found" $path; continue }

        $out = New-Object Collections.Generic.List[string]
        $out.Add('---')
        $out.Add("description: $($h.Name) $($r.Name): $(Get-HeaderValue $r.Header 'description')")
        $out.Add("command: $($h.Header['command'])")
        foreach ($key in $passThroughKeys) {
            $value = Get-HeaderValue $h.Header $key
            if ($value) { $out.Add("${key}: $value") }
        }
        $out.Add("managed-by: $marker")
        $out.Add('---')
        # Body: the shared read-only rules (read-only roles), a blank line, the role text.
        $parts = @()
        if ((Get-HeaderValue $r.Header 'edits') -ceq 'no' -and $readOnlyText) { $parts += $readOnlyText }
        if ($r.Body) { $parts += $r.Body }
        if ($parts) { $out.Add($parts -join "`n`n") }
        $bytes = $utf8.GetBytes(($out -join "`n") + "`n")

        $action = 'Added'
        if (Test-Path -LiteralPath $path) {
            if (-not (Test-Managed $path) -and -not $Force) { New-Result $name 'Skipped' 'existing template is not managed by herdr-orchestrate (use -Force)' $path; continue }
            # Compare bytes, not text: ReadAllText would hide a BOM or other encoding.
            $existing = [IO.File]::ReadAllBytes($path)
            if ($existing.Length -eq $bytes.Length -and [Convert]::ToBase64String($existing) -ceq [Convert]::ToBase64String($bytes)) { New-Result $name 'Unchanged' '' $path; continue }
            $action = 'Updated'
        }
        if ($PSCmdlet.ShouldProcess($path, $(if ($action -eq 'Added') { 'Add template' } else { 'Update template' }))) {
            [IO.File]::WriteAllBytes($path, $bytes)
            New-Result $name $action '' $path
        }
    }
}

# Remove managed templates whose harness or role no longer exists in the sources
# (skipped on filtered runs so -Harness/-Role only touch matching templates).
if ($wantedHarnesses.Count -eq 0 -and $wantedRoles.Count -eq 0 -and (Test-Path -LiteralPath $Destination -PathType Container)) {
    foreach ($file in @(Get-ChildItem -LiteralPath $Destination -Filter '*.md' -File)) {
        $name = $file.BaseName
        if ($expected.ContainsKey($name)) { continue }
        if (-not (Test-Managed $file.FullName)) { continue }
        if ($PSCmdlet.ShouldProcess($file.FullName, 'Remove stale template')) {
            Remove-Item -LiteralPath $file.FullName -Force
            New-Result $name 'Removed' 'no longer in the sources' $file.FullName
        }
    }
}
