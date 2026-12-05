Describe 'Install-GrokCli' {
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
                $node.Name -eq 'Install-GrokCli'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Install-GrokCli from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))

        # Persistent PATH writes are mocked in every test; this stub only gives Mock a target.
        function Add-UserPathEntry { param([string]$Path) }
        $script:originalGrokBinDir = $env:GROK_BIN_DIR
        # tests/AGENTS.md: the persistent User PATH must be unchanged after these tests.
        $script:userPathBefore = [Environment]::GetEnvironmentVariable('Path', 'User')
    }

    AfterAll {
        $env:GROK_BIN_DIR = $script:originalGrokBinDir
    }

    AfterEach {
        [Environment]::GetEnvironmentVariable('Path', 'User') | Should -Be $script:userPathBefore
    }

    BeforeEach {
        $script:binDir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $env:GROK_BIN_DIR = $script:binDir
        $script:_AiToolsInternal = @{ Urls = @{ GrokCli = 'https://example.invalid/install.ps1' } }
        $script:calls = [System.Collections.Generic.List[string]]::new()

        Mock Write-Host {}
        Mock Add-UserPathEntry { $script:calls.Add("path:$Path"); return $true }
        Mock powershell {
            $script:calls.Add("installer:$($args -join ' ')")
            $global:LASTEXITCODE = 0
        }
    }

    It 'does nothing when grok.exe is already installed' {
        $null = New-Item -ItemType Directory -Path $script:binDir -Force
        $null = New-Item -ItemType File -Path (Join-Path $script:binDir 'grok.exe') -Force

        Install-GrokCli

        Should -Invoke Add-UserPathEntry -Times 0 -Exactly
        Should -Invoke powershell -Times 0 -Exactly
    }

    It 'registers the bin directory on PATH before running the installer' {
        Install-GrokCli

        $script:calls.Count | Should -Be 2
        $script:calls[0] | Should -Be "path:$script:binDir"
        $script:calls[1] | Should -BeLike 'installer:*https://example.invalid/install.ps1*'
        Should -Invoke Write-Host -Times 0 -Exactly -ParameterFilter { $Object -like 'Failed to install Grok CLI*' }
    }

    It 'falls back to ~\.grok\bin when GROK_BIN_DIR is unset' {
        $env:GROK_BIN_DIR = $null
        # Ignore any real install on this machine so the default path is exercised.
        Mock Test-Path { return $false }

        Install-GrokCli

        $script:calls[0] | Should -Be ('path:' + (Join-Path $env:USERPROFILE '.grok\bin'))
    }

    It 'reports a failed installer exit code' {
        Mock powershell { $global:LASTEXITCODE = 1 }

        Install-GrokCli

        Should -Invoke Write-Host -Times 1 -Exactly -ParameterFilter { $Object -eq 'Failed to install Grok CLI (exit 1).' }
    }
}
