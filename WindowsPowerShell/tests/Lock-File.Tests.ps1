Describe 'Lock-File' {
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
                $node.Name -eq 'Lock-File'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Lock-File from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))
    }

    BeforeEach {
        $script:folder = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $script:folder -Force
        $script:targetFile = Join-Path $script:folder 'secret[1].txt'
        [IO.File]::WriteAllText($script:targetFile, 'sensitive', [Text.Encoding]::ASCII)

        $script:mockAcl = [System.Security.AccessControl.FileSecurity]::new()
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            'BUILTIN\Users',
            'ReadAndExecute',
            'Allow'
        )
        $script:mockAcl.AddAccessRule($rule)
        $script:appliedAcl = $null
        $script:appliedLiteralPath = $null

        Mock Get-Acl { return $script:mockAcl }
        Mock Set-Acl {
            $script:appliedLiteralPath = $LiteralPath
            $script:appliedAcl = $AclObject
        }
        $Error.Clear()
    }

    It 'leaves ACL untouched under WhatIf' {
        Lock-File -Path $script:targetFile -WhatIf

        Should -Invoke Get-Acl -Times 0 -Exactly
        Should -Invoke Set-Acl -Times 0 -Exactly
    }

    It 'handles bracketed literal filenames and strips access rules via Set-Acl -LiteralPath' {
        $output = Lock-File -Path $script:targetFile

        Should -Invoke Get-Acl -Times 2 -Exactly -ParameterFilter { $LiteralPath -eq $script:targetFile }
        Should -Invoke Set-Acl -Times 1 -Exactly -ParameterFilter { $LiteralPath -eq $script:targetFile }
        $script:appliedLiteralPath | Should -BeExactly $script:targetFile
        $script:appliedAcl.AreAccessRulesProtected | Should -BeTrue
        $script:appliedAcl.GetAccessRules($true, $true, [System.Security.Principal.NTAccount]).Count | Should -Be 0
        ($output -join "`n") | Should -BeLike '*locked down*'
        ($output -join "`n") | Should -BeLike '*expected result*'
    }

    It 'reports an error and does not print success when Set-Acl fails' {
        Mock Set-Acl { throw 'Access denied' }

        $output = Lock-File -Path $script:targetFile -ErrorAction SilentlyContinue

        $output | Should -BeNullOrEmpty
        $Error[0].Exception.Message | Should -BeLike '*Failed to lock down file*Access denied*'
    }

    It 'writes an error when the target file does not exist' {
        $missing = Join-Path $script:folder 'does-not-exist[2].txt'

        Lock-File -Path $missing -ErrorAction SilentlyContinue

        $Error[0].Exception.Message | Should -BeLike '*does not exist*'
        Should -Invoke Set-Acl -Times 0 -Exactly
    }
}
