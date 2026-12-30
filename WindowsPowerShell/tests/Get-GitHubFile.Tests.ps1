Describe 'Get-GitHubFile' {
    BeforeAll {
        . (& "$PSScriptRoot\Get-TestProfileFunctions.ps1" -Name Get-GitHubFile,Save-GitHubApiFile)
        function Invoke-WebRequest2 { param($Uri,$TimeoutSec,$OutFile,[switch]$UseBasicParsing) }
        function Invoke-TestGh {
            $global:LASTEXITCODE = 0
            if ($args[0] -eq 'auth') { $global:LASTEXITCODE = $script:authExit; return }
            if ($args[-1] -like '*/git/blobs/*') { return '{"encoding":"base64","content":"AP8=","size":2}' }
            $args[-1] | Should -BeExactly 'repos/org/project/contents/a%20b/file?ref=v1'
            $script:reply
        }
        $params = @{ Repository='org/project'; Ref='v1'; Path='a b/file' }
    }
    BeforeEach {
        $script:authExit = 0
        $script:reply = '{"type":"file","encoding":"base64","content":"7ZWc","size":3}'
        Mock Get-Command { [pscustomobject]@{ Source='Invoke-TestGh' } } -ParameterFilter { $Name -eq 'gh' }
        Mock Invoke-WebRequest2 { throw 'offline' }
    }
    It 'saves exact bytes without checking gh on primary success' {
        Mock Invoke-WebRequest2 {
            $Uri | Should -BeExactly 'https://raw.githubusercontent.com/org/project/v1/a%20b/file'
            [IO.File]::WriteAllBytes($OutFile, @(0,255))
        }
        Get-GitHubFile @params -OutFile "$TestDrive\file"
        [IO.File]::ReadAllBytes("$TestDrive\file") -join ',' | Should -Be '0,255'
        Should -Invoke Get-Command -Times 0 -ParameterFilter { $Name -eq 'gh' }
    }
    It 'decodes authenticated UTF-8 content' {
        Get-GitHubFile @params | Should -BeExactly ([string][char]0xd55c)
    }
    It 'uses the blob for omitted content' {
        $script:reply = '{"type":"file","encoding":"none","sha":"0123456789012345678901234567890123456789"}'
        Get-GitHubFile @params -OutFile "$TestDrive\blob"
        [IO.File]::ReadAllBytes("$TestDrive\blob") -join ',' | Should -Be '0,255'
    }
    It 'reports both failures without gh' {
        Mock Get-Command { $null } -ParameterFilter { $Name -eq 'gh' }
        { Get-GitHubFile @params } | Should -Throw '*offline*unavailable*'
    }
    It 'stops before API access when logged out' {
        $script:authExit = 1
        { Get-GitHubFile @params } | Should -Throw '*active gh account*'
    }
    It 'keeps the destination when the API returns incomplete data' {
        $script:reply = '{"type":"file","encoding":"base64","content":"","size":1}'
        [IO.File]::WriteAllText("$TestDrive\old",'original')
        { Get-GitHubFile @params -OutFile "$TestDrive\old" } | Should -Throw '*offline*Incomplete*'
        [IO.File]::ReadAllText("$TestDrive\old") | Should -Be 'original'
    }
}
