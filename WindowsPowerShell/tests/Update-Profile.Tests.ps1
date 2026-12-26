Describe 'Update-Profile' {
    BeforeAll {
        function Invoke-WebRequest2 {
            [CmdletBinding()]
            param(
                [Parameter(Mandatory = $true, Position = 0)][uri]$Uri,
                [string]$OutFile,
                [switch]$UseBasicParsing,
                [switch]$PassThru
            )
        }

        # Update-Profile writes to $PROFILE. Each test shadows it with a TestDrive
        # path and checks through this probe, which resolves $PROFILE the same
        # way, that the real profile cannot be reached before calling it.
        function Get-ProfileProbe { $PROFILE }

        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            $profilePath,
            [ref]$tokens,
            [ref]$errors
        )
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

        $functionAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Update-Profile'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Update-Profile from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))
        Set-Alias -Name updp -Value Update-Profile
    }

    BeforeEach {
        $script:target = Join-Path $TestDrive ('profile-{0}.ps1' -f [guid]::NewGuid().ToString('N'))
        [IO.File]::WriteAllText($script:target, "'ORIGINAL'", [Text.Encoding]::ASCII)
        $script:downloadText = $null
        $script:tempFiles = [System.Collections.Generic.List[string]]::new()

        Mock Invoke-WebRequest2 {
            $script:tempFiles.Add($OutFile)
            [IO.File]::WriteAllText($OutFile, $script:downloadText, [Text.Encoding]::ASCII)
            [pscustomobject]@{ Headers = @{} }
        }
        Mock Write-Host {}
    }

    It 'replaces the profile with a valid download' {
        $PROFILE = $script:target
        # Not a raw.githubusercontent.com URL, so the git commit lookup is skipped.
        $_ProfileUpdateUrl = 'https://example.invalid/profile.ps1'
        Get-ProfileProbe | Should -Be $script:target
        $script:downloadText = "function Update-Profile { 'NEW' }"

        Update-Profile -Confirm:$false

        # A fresh query prevents stale downloads from the raw content cache.
        Should -Invoke Invoke-WebRequest2 -Times 1 -Exactly -ParameterFilter {
            $Uri.GetLeftPart([UriPartial]::Path) -eq 'https://example.invalid/profile.ps1' -and $Uri.Query.Length -gt 1
        }
        [IO.File]::ReadAllText($script:target) | Should -Be "function Update-Profile { 'NEW' }"
        $script:tempFiles.Count | Should -Be 1
        Test-Path -LiteralPath $script:tempFiles[0] | Should -BeFalse
    }

    It 'updates without executing the download for bare updp' {
        $PROFILE = $script:target
        $_ProfileUpdateUrl = 'https://example.invalid/profile.ps1'
        Get-ProfileProbe | Should -Be $script:target
        $script:downloadText = 'function Update-Profile {} ; $script:ranProfile = $true'
        $script:ranProfile = $false

        updp

        [IO.File]::ReadAllText($PROFILE) | Should -Be $script:downloadText
        $script:ranProfile | Should -BeFalse
    }

    It 'reloads definitions in caller scope with . <command> without leaking updater variables' -ForEach @(
        @{ command = 'updp' }
        @{ command = 'Update-Profile' }
    ) {
        $PROFILE = $script:target
        $_ProfileUpdateUrl = 'https://example.invalid/profile.ps1'
        Get-ProfileProbe | Should -Be $script:target
        $tempFile = 'caller'
        $script:downloadText = @'
function Update-Profile { 'NEW' }
$profileValue = 'loaded'
function Get-ProfileValue { $profileValue }
Set-Alias -Name profileProbeAlias -Value Get-ProfileValue
'@

        . $command -Confirm:$false

        $profileValue | Should -Be 'loaded'
        profileProbeAlias | Should -Be 'loaded'
        Update-Profile | Should -Be 'NEW'
        $tempFile | Should -Be 'caller'
        Get-Variable downloadedAst -Scope Local -ErrorAction SilentlyContinue | Should -BeNullOrEmpty
        Test-Path -LiteralPath $script:tempFiles[0] | Should -BeFalse
    }

    It 'does not run the existing profile after a rejected update or WhatIf' {
        $PROFILE = $script:target
        $_ProfileUpdateUrl = 'https://example.invalid/profile.ps1'
        Get-ProfileProbe | Should -Be $script:target
        $original = '$script:ranProfile = $true'
        [IO.File]::WriteAllText($PROFILE, $original)
        $script:ranProfile = $false
        $script:downloadText = ''

        . updp -ErrorAction SilentlyContinue
        $script:ranProfile | Should -BeFalse

        $script:downloadText = 'function Update-Profile {} ; $script:ranProfile = $true'
        . updp -WhatIf
        $script:ranProfile | Should -BeFalse
        [IO.File]::ReadAllText($PROFILE) | Should -Be $original
    }

    It 'reports a reload failure separately after replacing the file' {
        $PROFILE = $script:target
        $_ProfileUpdateUrl = 'https://example.invalid/profile.ps1'
        Get-ProfileProbe | Should -Be $script:target
        $script:downloadText = "function Update-Profile {} ; throw 'startup failed'"

        { . updp -ErrorAction Stop } | Should -Throw '*updated on disk*reload failed*startup failed*'
        [IO.File]::ReadAllText($PROFILE) | Should -Be $script:downloadText
    }

    It 'keeps the profile when the download is truncated' {
        $PROFILE = $script:target
        $_ProfileUpdateUrl = 'https://example.invalid/profile.ps1'
        Get-ProfileProbe | Should -Be $script:target
        $script:downloadText = "function Update-Profile {`n    if (`$true) {"

        Update-Profile -ErrorVariable updateErrors -ErrorAction SilentlyContinue

        [IO.File]::ReadAllText($script:target) | Should -Be "'ORIGINAL'"
        "$($updateErrors[0])" | Should -BeLike '*syntax errors*'
        Test-Path -LiteralPath $script:tempFiles[0] | Should -BeFalse
    }

    It 'keeps the profile when the download is an HTML page' {
        $PROFILE = $script:target
        $_ProfileUpdateUrl = 'https://example.invalid/profile.ps1'
        Get-ProfileProbe | Should -Be $script:target
        # The PowerShell parser accepts this without errors.
        $script:downloadText = "<!DOCTYPE html>`n<html><body>Error</body></html>"

        Update-Profile -ErrorVariable updateErrors -ErrorAction SilentlyContinue

        [IO.File]::ReadAllText($script:target) | Should -Be "'ORIGINAL'"
        "$($updateErrors[0])" | Should -BeLike '*no Update-Profile function*'
    }

    It 'keeps the profile when the download is empty' {
        $PROFILE = $script:target
        $_ProfileUpdateUrl = 'https://example.invalid/profile.ps1'
        Get-ProfileProbe | Should -Be $script:target
        $script:downloadText = ''

        Update-Profile -ErrorVariable updateErrors -ErrorAction SilentlyContinue

        [IO.File]::ReadAllText($script:target) | Should -Be "'ORIGINAL'"
        "$($updateErrors[0])" | Should -BeLike '*empty*'
    }

    It 'does not replace the profile with -WhatIf' {
        $PROFILE = $script:target
        $_ProfileUpdateUrl = 'https://example.invalid/profile.ps1'
        Get-ProfileProbe | Should -Be $script:target
        $script:downloadText = "function Update-Profile { 'NEW' }"

        Update-Profile -WhatIf

        [IO.File]::ReadAllText($script:target) | Should -Be "'ORIGINAL'"
        Test-Path -LiteralPath $script:tempFiles[0] | Should -BeFalse
    }
}
