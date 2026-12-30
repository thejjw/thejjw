Describe 'Get-GitHubFile' {
    BeforeAll {
        . (& "$PSScriptRoot\Get-TestProfileFunctions.ps1" -Name Get-GitHubFile,Save-GitHubApiFile)
        function Invoke-WebRequest2 { param($Uri,$TimeoutSec,$OutFile,[switch]$UseBasicParsing,[switch]$PassThru) }
        function Save-WebFile { param($Uri,$TimeoutSec,$OutFile,[switch]$Force) }
        function Invoke-TestGh {
            $global:LASTEXITCODE = 0
            if ($args[0] -eq 'auth') { $global:LASTEXITCODE = $script:authExit; return }
            if ($args[-1] -like '*/git/blobs/*') { return '{"encoding":"base64","content":"AP8=","size":2}' }
            $args[-1] | Should -BeExactly $script:expectedEndpoint
            $script:reply
        }
        $params = @{ Repository='org/project'; Ref='v1'; Path='a b/file' }
    }
    BeforeEach {
        $script:authExit = 0
        $script:expectedEndpoint = 'repos/org/project/contents/a%20b/file?ref=v1'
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
    It 'keeps the ref namespace and excludes cache parameters from gh' {
        $script:expectedEndpoint = 'repos/org/project/contents/a%20b/file?ref=refs%2Fheads%2Fmain'
        $url = 'https://raw.githubusercontent.com/org/project/refs/heads/main/a%20b/file'
        $result = Get-GitHubFile -Uri $url -Fresh -OutFile "$TestDrive\profile" -PassThru
        $result.Source | Should -Be 'gh api'
        $result.Headers.Count | Should -Be 0
        Should -Invoke Invoke-WebRequest2 -Times 1 -Exactly -ParameterFilter { $Uri -match '\?cb=[a-f0-9]{32}$' }
    }
    It 'retains existing queries and reports HTTP response headers' {
        Mock Invoke-WebRequest2 {
            [IO.File]::WriteAllText($OutFile, 'contents')
            if ($PassThru) { [pscustomobject]@{ Headers = @{ 'Content-Length' = '8' } } }
        }
        $result = Get-GitHubFile -Uri 'https://example.invalid/a?q=1' -Fresh -OutFile "$TestDrive\http" -PassThru
        $result.Headers['Content-Length'] | Should -Be '8'
        Should -Invoke Invoke-WebRequest2 -Times 1 -Exactly -ParameterFilter { $Uri -match '\?q=1&cb=' }
    }
    It 'never calls gh for an unrelated URL' {
        { Get-GitHubFile -Uri 'https://raw.githubusercontent.com.example.invalid/org/project/v1/file' } | Should -Throw '*offline*'
        Should -Invoke Get-Command -Times 0 -Exactly -ParameterFilter { $Name -eq 'gh' }
    }
    It 'retains chunking and falls back after a partial archive download' {
        Mock Save-WebFile { [IO.File]::WriteAllText($OutFile, 'partial'); throw 'interrupted' }
        Get-GitHubFile -Uri 'https://raw.githubusercontent.com/org/project/v1/a%20b/file' -Chunked -TimeoutSec 1800 -OutFile "$TestDrive\archive"
        Should -Invoke Save-WebFile -Times 1 -Exactly -ParameterFilter { $Force -and $TimeoutSec -eq 1800 }
        [IO.File]::ReadAllBytes("$TestDrive\archive").Length | Should -Be 3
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
