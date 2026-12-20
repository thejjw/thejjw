Describe 'Get-WhoisInfo' {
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
                $node.Name -eq 'Get-WhoisInfo'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Get-WhoisInfo from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    BeforeEach {
        $script:savedKey = $Global:WhoisKisaApiKey
        $script:savedKeyExists = Test-Path -LiteralPath 'Variable:Global:WhoisKisaApiKey'
        Remove-Variable -Name WhoisKisaApiKey -Scope Global -ErrorAction SilentlyContinue

        $script:requestedUri = $null
        Mock Invoke-WebRequest2 {
            $script:requestedUri = $Uri
            [pscustomobject]@{
                Content = '{"whois":{"query":"192.0.2.1","countryCode":"KR"}}'
            }
        }
    }

    AfterEach {
        if ($script:savedKeyExists) {
            $Global:WhoisKisaApiKey = $script:savedKey
        } else {
            Remove-Variable -Name WhoisKisaApiKey -Scope Global -ErrorAction SilentlyContinue
        }
    }

    It 'reports a missing key instead of sending an empty one' {
        $result = Get-WhoisInfo -DomainOrIp '192.0.2.1' -ErrorVariable whoisErrors -ErrorAction SilentlyContinue

        $result | Should -BeNullOrEmpty
        $whoisErrors | Should -Not -BeNullOrEmpty
        "$($whoisErrors[0])" | Should -BeLike '*API key*not set*'
        Should -Invoke Invoke-WebRequest2 -Times 0 -Exactly
    }

    It 'rejects a blank query without a request' {
        $result = Get-WhoisInfo -DomainOrIp '   ' -WhoisKisaApiKey 'key' -ErrorVariable whoisErrors -ErrorAction SilentlyContinue

        $result | Should -BeNullOrEmpty
        $whoisErrors | Should -Not -BeNullOrEmpty
        Should -Invoke Invoke-WebRequest2 -Times 0 -Exactly
    }

    It 'uses the global key and returns the whois object' {
        $Global:WhoisKisaApiKey = 'global-key'

        $result = Get-WhoisInfo -DomainOrIp ' 192.0.2.1 '

        $result.countryCode | Should -Be 'KR'
        $script:requestedUri.Query | Should -Be '?query=192.0.2.1&key=global-key&answer=json'
    }

    It 'escapes query and key values' {
        $null = Get-WhoisInfo -DomainOrIp 'a&b c' -WhoisKisaApiKey 'k+y#1'

        $script:requestedUri.AbsoluteUri |
            Should -Be 'http://whois.kisa.or.kr/openapi/whois.jsp?query=a%26b%20c&key=k%2By%231&answer=json'
    }
}
