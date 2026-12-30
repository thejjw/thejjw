Describe 'Set-HerdrKeyBindings' {
    BeforeAll {
        . (& "$PSScriptRoot\Get-TestProfileFunctions.ps1" -Name Get-HerdrAppHome,Set-HerdrKeyBindings,Set-HerdrTelemetry)
        $original = $env:HERDR_APP_HOME
        $xdg = $env:XDG_CONFIG_HOME
        $oldExit = $global:LASTEXITCODE
        function herdr-app { $global:LASTEXITCODE = 0; 'herdr-app 0.1.21' }
        function Get-GitHubFile { param($Repository,$Ref,$Path) }
    }
    BeforeEach {
        $env:HERDR_APP_HOME = Join-Path $TestDrive ([IO.Path]::GetRandomFileName())
        $path = Join-Path $env:HERDR_APP_HOME 'keys.json'
        $null = [IO.Directory]::CreateDirectory($env:HERDR_APP_HOME)
        Mock Write-Host {}
        Mock Get-GitHubFile { '{"global":{"alt-up":"agent.prev","alt-down":"agent.next"},"terminal":{"ctrl-left":"send:\u001bb"}}' }
    }
    AfterEach {
        $env:HERDR_APP_HOME = $original
        $env:XDG_CONFIG_HOME = $xdg
        $global:LASTEXITCODE = $oldExit
    }
    It 'resolves the same home for telemetry and keys' {
        $env:XDG_CONFIG_HOME = $TestDrive
        Set-HerdrTelemetry -Enabled $false
        [IO.File]::Exists("$env:HERDR_APP_HOME\settings.json") | Should -BeTrue
        $env:HERDR_APP_HOME = $null
        Get-HerdrAppHome | Should -Be (Join-Path $TestDrive 'herdr-app')
        $env:XDG_CONFIG_HOME = $null
        Get-HerdrAppHome | Should -Be (Join-Path $HOME '.config\herdr-app')
    }
    It 'seeds once using the installed tag and keeps escaped actions' {
        Set-HerdrKeyBindings
        Set-HerdrKeyBindings
        Should -Invoke Get-GitHubFile -Times 1 -Exactly -ParameterFilter {
            $Ref -eq 'v0.1.21' -and $Repository -eq 'herdrdev/herdr-app' -and $Path -eq 'defaults/keys.json'
        }
        $text = [IO.File]::ReadAllText($path)
        $text.Contains('send:\u001bb') | Should -BeTrue
        $map = ($text | ConvertFrom-Json).global
        $map.'alt-up' | Should -Be 'agent.prev'
        $map.'ctrl-alt-shift-down' | Should -Be 'agent.next'
        $map.'ctrl-alt-shift-up' | Should -Be 'agent.prev'
        @(Get-ChildItem $env:HERDR_APP_HOME).Count | Should -Be 1
    }
    It 'preserves UTF-8, CRLF and existing bindings and backs up only once' {
        $before = "{`r`n  `"global`": {`r`n    `"ctrl-alt-shift-up`": `"agent.prev`", `"x`": `"send:$([char]0xd55c)`"`r`n  }`r`n}"
        [IO.File]::WriteAllText($path,$before)
        Set-HerdrKeyBindings
        Set-HerdrKeyBindings
        $backup = @(Get-ChildItem "$path.bak-*")
        $backup.Count | Should -Be 1
        [IO.File]::ReadAllText($backup[0].FullName) | Should -BeExactly $before
        [IO.File]::ReadAllBytes($path)[0] | Should -Be 123
        [IO.File]::ReadAllText($path) | Should -BeExactly $before.Insert($before.IndexOf('{',1)+1,"`r`n    `"ctrl-alt-shift-down`": `"agent.next`",")
        Should -Invoke Get-GitHubFile -Times 0
    }
    It 'handles an empty global section' {
        [IO.File]::WriteAllText($path,'{"global":{}}')
        Set-HerdrKeyBindings
        [IO.File]::ReadAllText($path) | Should -Not -Match ',\s*}'
    }
    It 'preserves conflicts and invalid input' {
        foreach ($bad in '{broken','{}','{"global":[]}','{"global":{"ctrl-alt-shift-down":"other"}}') {
            [IO.File]::WriteAllText($path,$bad)
            { Set-HerdrKeyBindings } | Should -Throw
            [IO.File]::ReadAllText($path) | Should -BeExactly $bad
        }
        @(Get-ChildItem $env:HERDR_APP_HOME).Count | Should -Be 1
    }
    It 'leaves no file on version detection failure' {
        Mock herdr-app { 'unknown' }
        { Set-HerdrKeyBindings } | Should -Throw '*version*'
        Should -Invoke Get-GitHubFile -Times 0
        Test-Path $path | Should -BeFalse
    }
    It 'rejects incomplete defaults or a failed download' {
        Mock Get-GitHubFile { '{"global":{}}' }
        { Set-HerdrKeyBindings } | Should -Throw '*default keymap*'
        Mock Get-GitHubFile { throw 'offline' }
        { Set-HerdrKeyBindings } | Should -Throw '*offline*'
        Test-Path $path | Should -BeFalse
    }
}
