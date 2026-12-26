Describe 'Install-AbAv1' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(
            $profilePath, [ref]$null, [ref]$null)
        $installerAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq 'Install-AbAv1'
        }, $true)
        if (-not $installerAst) { throw 'Could not load Install-AbAv1 from the profile.' }
        . ([scriptblock]::Create($installerAst.Extent.Text))
        function Get-AbAv1Version { param([string]$Path) [version]'0.11.0' }
        function Add-UserPathEntry { param([string]$Path) throw 'Unexpected user PATH change.' }
    }

    BeforeEach {
        Mock Invoke-RestMethod {
            [pscustomobject]@{
                tag_name = 'v0.12.0'
                assets = @([pscustomobject]@{
                    name = 'ab-av1.exe'
                    browser_download_url = 'https://github.com/alexheretic/ab-av1/releases/download/v0.12.0/ab-av1.exe'
                    digest = 'sha256:' + ('0' * 64)
                })
            }
        }
        Mock Invoke-WebRequest {
            [System.IO.File]::WriteAllText($OutFile, 'corrupt download')
        }
    }

    It 'rejects a SHA256 mismatch without replacing the installed executable' {
        $exe = Join-Path $TestDrive 'ab-av1.exe'
        [System.IO.File]::WriteAllText($exe, 'previous installation')

        { Install-AbAv1 -InstallDirectory $TestDrive } | Should -Throw '*SHA256*'

        Should -Invoke Invoke-WebRequest -Times 1 -Exactly
        [System.IO.File]::ReadAllText($exe) | Should -BeExactly 'previous installation'
    }

    It 'does not download or create the install directory under WhatIf' {
        $directory = Join-Path $TestDrive 'preview'

        Install-AbAv1 -InstallDirectory $directory -WhatIf

        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
        Test-Path -LiteralPath $directory | Should -BeFalse
    }
}
