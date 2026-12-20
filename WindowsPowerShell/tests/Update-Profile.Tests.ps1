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

        [IO.File]::ReadAllText($script:target) | Should -Be "function Update-Profile { 'NEW' }"
        $script:tempFiles.Count | Should -Be 1
        Test-Path -LiteralPath $script:tempFiles[0] | Should -BeFalse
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
