# Exercise the actual Windows client without loading the profile or touching a user's .ssh.
BeforeDiscovery {
    $skipSsh = !(Test-Path "$env:SystemRoot\System32\OpenSSH\ssh.exe") -or
               !(Test-Path "$env:SystemRoot\System32\OpenSSH\ssh-keygen.exe")
}

Describe 'SSH private helpers' {
    BeforeAll {
        $path = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "Profile parse failure: $($errors -join '; ')" }
        foreach ($helper in 'InvokeSshTool','ReadSshText','ResolveSshClientTools','WriteSshIdentityConfig','ReadSshIdentityConfig','AssertSshPath') {
            $node = $ast.Find({
                param($n)
                $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $helper
            }, $true)
            if (!$node) { throw "Missing private helper $helper" }
            . ([scriptblock]::Create($node.Extent.Text))
        }
    }

    It 'reports the missing executable during preflight' {
        { ResolveSshClientTools @('nonexistent-test-client') } | Should -Throw '*nonexistent-test-client*'
    }

    It 'rejects an unsupported encoding without replacing bytes' {
        $file = Join-Path $TestDrive 'unsupported'
        [IO.File]::WriteAllBytes($file, [byte[]](239,187,191,65))
        { ReadSshText $file } | Should -Throw
        ([IO.File]::ReadAllBytes($file) -join ',') | Should -Be '239,187,191,65'
        [IO.File]::WriteAllBytes($file, [byte[]](255,255))
        { ReadSshText $file } | Should -Throw
    }

    It 'passes empty arguments and paths with spaces to ssh-keygen' -Skip:$skipSsh {
        $keygen = (ResolveSshClientTools @('ssh-keygen'))['ssh-keygen']
        $file = Join-Path $TestDrive 'temporary key'
        $null = InvokeSshTool $keygen @('-q','-t','ed25519','-N','','-f',$file)
        InvokeSshTool $keygen @('-y','-P','','-f',$file) | Should -Match '^ssh-ed25519 '
    }

    It 'fails a noninteractive empty passphrase check on an encrypted key' -Skip:$skipSsh {
        $keygen = (ResolveSshClientTools @('ssh-keygen'))['ssh-keygen']
        $file = Join-Path $TestDrive 'encrypted'
        $null = InvokeSshTool $keygen @('-q','-t','ed25519','-N','fixture','-f',$file)
        { InvokeSshTool $keygen @('-y','-P','','-f',$file) } | Should -Throw '*failed*'
    }

    It 'refuses to overwrite a concurrent edit during candidate validation' -Skip:$skipSsh {
        $file = Join-Path $TestDrive 'config'
        [IO.File]::WriteAllText($file,"# concurrent edit")
        $ctx = @{Root=$TestDrive; Config=$file; Text='# before'; Exists=$true; Tools=(ResolveSshClientTools 'ssh')}
        { WriteSshIdentityConfig $ctx '# replacement' } | Should -Throw '*changed during*'
        [IO.File]::ReadAllText($file) | Should -BeExactly '# concurrent edit'
        @(Get-ChildItem -LiteralPath $TestDrive -Filter '*.bak').Count | Should -Be 0
    }
}
