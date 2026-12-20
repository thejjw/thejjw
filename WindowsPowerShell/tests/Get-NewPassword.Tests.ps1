Describe 'Get-NewPassword' {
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

        $functionAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Get-NewPassword'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Get-NewPassword from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    It 'returns a string of the requested length' -TestCases @(
        @{ Length = 1 }
        @{ Length = 16 }
        @{ Length = 64 }
    ) {
        param($Length)

        $password = Get-NewPassword -Length $Length

        $password | Should -BeOfType ([string])
        $password.Length | Should -Be $Length
    }

    It 'uses only characters from the enabled classes' {
        $password = Get-NewPassword -Length 200 -IncludeUpper $false -IncludeSpecial $false

        $password | Should -MatchExactly '\A[a-z0-9]{200}\z'
    }

    It 'includes every enabled class with -MoreSecure even at the minimum length' {
        foreach ($attempt in 1..25) {
            $password = Get-NewPassword -Length 4 -MoreSecure

            $password | Should -MatchExactly '[A-Z]'
            $password | Should -MatchExactly '[a-z]'
            $password | Should -MatchExactly '[0-9]'
            $password | Should -MatchExactly '[^A-Za-z0-9]'
        }
    }

    It 'rejects a length shorter than the required classes with -MoreSecure' {
        { Get-NewPassword -Length 3 -MoreSecure } |
            Should -Throw '*too short*'
    }

    It 'rejects a length of zero' {
        { Get-NewPassword -Length 0 } | Should -Throw
    }

    It 'rejects a MaxConsecutive of zero' {
        { Get-NewPassword -MaxConsecutive 0 } | Should -Throw
    }

    It 'throws when every class is disabled' {
        {
            Get-NewPassword -IncludeUpper $false -IncludeLower $false `
                -IncludeDigit $false -IncludeSpecial $false
        } | Should -Throw '*No character classes*'
    }

    It 'finishes a long single-class password with MaxConsecutive 1 without repeats' {
        # Whole-candidate rejection would need ~1e9 attempts here.
        foreach ($attempt in 1..3) {
            $password = Get-NewPassword -Length 200 -MaxConsecutive 1 -IncludeLower $false `
                -IncludeUpper $false -IncludeSpecial $false

            $password | Should -Not -MatchExactly '(.)\1'
        }
    }

    It 'treats letters that differ only in case as different characters' {
        # A case-insensitive check never returns an adjacent 'aA' pair; a
        # case-sensitive one does in about half of 40-letter passwords.
        $found = $false
        foreach ($attempt in 1..30) {
            $password = Get-NewPassword -Length 40 -MaxConsecutive 1 `
                -IncludeDigit $false -IncludeSpecial $false
            $password | Should -Not -MatchExactly '(.)\1'
            if ($password -cmatch '([a-zA-Z])(?!\1)(?i:\1)') {
                $found = $true
                break
            }
        }

        $found | Should -BeTrue
    }

    It 'keeps every class with -MoreSecure when runs are redrawn' {
        foreach ($attempt in 1..25) {
            $password = Get-NewPassword -Length 4 -MoreSecure -MaxConsecutive 1 `
                -IncludeUpper $false -IncludeLower $false

            $password | Should -MatchExactly '[0-9]'
            $password | Should -MatchExactly '[^0-9]'
            $password | Should -Not -MatchExactly '(.)\1'
        }
    }

    It 'does not use Get-Random' {
        Mock Get-Random { throw 'Get-Random is not a cryptographic generator.' }

        $password = Get-NewPassword -Length 32 -MoreSecure

        $password.Length | Should -Be 32
        Should -Invoke Get-Random -Times 0 -Exactly
    }
}
