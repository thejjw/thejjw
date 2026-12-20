Describe 'Get-AAA' {
    BeforeAll {
        function Invoke-WebRequest2 {
            [CmdletBinding()]
            param(
                [Parameter(Mandatory = $true, Position = 0)][uri]$Uri,
                [switch]$UseBasicParsing
            )
        }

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
                $node.Name -eq 'Get-AAA'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Get-AAA from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    BeforeEach {
        # Get-AAA caches word lists in a global; keep the session's copy intact.
        $script:savedCacheExists = Test-Path -LiteralPath 'Variable:Global:getAAA'
        $script:savedCache = $Global:getAAA
        Remove-Variable -Name getAAA -Scope Global -ErrorAction SilentlyContinue

        $script:words = @{
            animals    = "otter`r`nlynx`r`n`r`n"
            adjectives = "brave`r`ncalm`r`n"
        }
        Mock Invoke-WebRequest2 {
            $list = ([string]$Uri).Split('/')[-1]
            [pscustomobject]@{ Content = $script:words[$list] }
        }
    }

    AfterEach {
        if ($script:savedCacheExists) {
            $Global:getAAA = $script:savedCache
        } else {
            Remove-Variable -Name getAAA -Scope Global -ErrorAction SilentlyContinue
        }
    }

    It 'builds names from CRLF word lists without stray carriage returns' {
        $names = @(Get-AAA -Repeat 20)

        $names.Count | Should -Be 20
        foreach ($name in $names) {
            $name | Should -MatchExactly '\A(brave-calm|calm-brave)-(otter|lynx)\z'
        }
    }

    It 'fetches the word lists once and reuses the cache' {
        $null = Get-AAA
        $null = Get-AAA -Repeat 3

        Should -Invoke Invoke-WebRequest2 -Times 2 -Exactly
    }

    It 'reports incomplete word lists instead of looping and does not cache them' {
        $script:words.adjectives = "brave`r`nbrave`r`n"

        $result = Get-AAA -ErrorVariable aaaErrors -ErrorAction SilentlyContinue

        $result | Should -BeNullOrEmpty
        "$($aaaErrors[0])" | Should -BeLike '*incomplete*'
        $Global:getAAA | Should -BeNullOrEmpty
    }

    It 'reports a failed download' {
        Mock Invoke-WebRequest2 { throw 'offline' }

        $result = Get-AAA -ErrorVariable aaaErrors -ErrorAction SilentlyContinue

        $result | Should -BeNullOrEmpty
        # The caught 'offline' record is collected too; the reported one comes last.
        "$($aaaErrors[-1])" | Should -BeLike '*Failed to retrieve words*offline*'
        $Global:getAAA | Should -BeNullOrEmpty
    }
}
