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
        foreach ($helper in 'InvokeSshTool','ReadSshText','ResolveSshClientTools','WriteSshIdentityConfig','ReadSshIdentityConfig','AssertSshPath','GetSshNormalizedSddl') {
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

    It 'ignores DACL auto-inherit provenance when comparing ACLs' {
        $base = 'O:S-1-5-21-1G:S-1-5-21-2D:(A;ID;FA;;;SY)'
        GetSshNormalizedSddl 'O:S-1-5-21-1G:S-1-5-21-2D:AI(A;ID;FA;;;SY)' | Should -BeExactly $base
        GetSshNormalizedSddl 'O:S-1-5-21-1G:S-1-5-21-2D:AR(A;ID;FA;;;SY)' | Should -BeExactly $base
        GetSshNormalizedSddl 'O:S-1-5-21-1G:S-1-5-21-2D:PAI(A;ID;FA;;;SY)' | Should -BeExactly 'O:S-1-5-21-1G:S-1-5-21-2D:P(A;ID;FA;;;SY)'
        GetSshNormalizedSddl 'O:S-1-5-21-1G:S-1-5-21-2D:AI(A;ID;FA;;;SY)' | Should -Not -BeExactly 'O:S-1-5-21-1G:S-1-5-21-2D:(A;ID;FA;;;BA)'
        # Empty DACL followed by a SACL must not strip flags from the SACL.
        GetSshNormalizedSddl 'O:S-1-5-21-1G:S-1-5-21-2D:AIS:AI(AU;FA;;;WD)' | Should -BeExactly 'O:S-1-5-21-1G:S-1-5-21-2D:S:AI(AU;FA;;;WD)'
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

    It 'accepts an empty file and refuses live or dangling links' {
        $empty = Join-Path $TestDrive 'empty'
        [IO.File]::WriteAllBytes($empty, [byte[]]@())
        ReadSshText $empty | Should -BeExactly ''
        { AssertSshPath (Join-Path $TestDrive 'absent\child') } | Should -Not -Throw
        $target = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'link target')
        $junction = Join-Path $TestDrive 'junction'
        $null = New-Item -ItemType Junction -Path $junction -Target $target.FullName
        { AssertSshPath $junction } | Should -Throw '*linked*'
        Remove-Item -LiteralPath $target.FullName
        { AssertSshPath $junction } | Should -Throw '*linked*'
    }

    It 'stages a replacement privately before validation and preserves the destination ACL' {
        $root = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'private-stage')).FullName
        $file = Join-Path $root 'existing'
        [IO.File]::WriteAllText($file,'# before')
        $acl = Get-Acl -LiteralPath $file
        $ctx = @{Root=$root; Config=$file; Snapshot='# before'; Exists=$true; Acl=$acl.Sddl; Tools=@{ssh='fixture'}}
        # Observe the temp file at the validation boundary, before ReplaceFile merges ACLs.
        Mock InvokeSshTool {
            $stage = Get-Acl -LiteralPath $Arguments[3]
            $stage.AreAccessRulesProtected | Should -BeTrue
            $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
            $grants = @($stage.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
            $grants.Count | Should -Be 1
            $grants[0].IdentityReference.Value | Should -BeExactly $sid.Value
        }
        WriteSshIdentityConfig $ctx '# after'
        Should -Invoke InvokeSshTool -Times 1 -Exactly
        GetSshNormalizedSddl (Get-Acl -LiteralPath $file).Sddl | Should -BeExactly (GetSshNormalizedSddl $acl.Sddl)
    }

    It 'restores the original after a partial ReplaceFile failure' -Skip:$skipSsh {
        $file = Join-Path $TestDrive 'partial'
        [IO.File]::WriteAllText($file,'# original')
        $ctx = @{Root=$TestDrive; Config=$file; Snapshot='# original'; Exists=$true
            Acl=(Get-Acl -LiteralPath $file).Sddl; Tools=(ResolveSshClientTools 'ssh')}
        # Inject Win32 1177 after the original was renamed, using only disposable files.
        $body = (Get-Command WriteSshIdentityConfig).Definition.Replace(
            '[IO.File]::Replace($tmp,$file,$Context.Backup)',
            '[IO.File]::Move($file,$Context.Backup); throw "simulated 1177"')
        { & ([scriptblock]::Create($body)) $ctx '# replacement' } | Should -Throw '*simulated 1177*'
        [IO.File]::ReadAllText($file) | Should -BeExactly '# original'
        $ctx.Committed | Should -Not -BeTrue
    }
    It 'refuses to overwrite a concurrent edit during candidate validation' -Skip:$skipSsh {
        $file = Join-Path $TestDrive 'config'
        [IO.File]::WriteAllText($file,"# concurrent edit")
        $ctx = @{Root=$TestDrive; Config=$file; Snapshot='# before'; Exists=$true; Tools=(ResolveSshClientTools 'ssh')}
        { WriteSshIdentityConfig $ctx '# replacement' } | Should -Throw '*changed during*'
        [IO.File]::ReadAllText($file) | Should -BeExactly '# concurrent edit'
        @(Get-ChildItem -LiteralPath $TestDrive -Filter '*.bak').Count | Should -Be 0
    }
}

Describe 'Windows OpenSSH client identities' -Tag Integration -Skip:$skipSsh {
    BeforeAll {
        $path = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "Profile parse failure: $($errors -join '; ')" }
        $module = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_ProfileHelpers'
        }, $true)
        if (!$module) { throw 'Missing profile helpers' }
        # Isolate the system configuration guard as well as the user profile.
        $sandbox = "'" + $TestDrive.Replace("'", "''") + "'"
        . ([scriptblock]::Create($module.Extent.Text.Replace('$env:ProgramData', $sandbox)))
        $definitions = foreach ($command in 'Import-SshIdentity','Get-SshIdentity','Set-SshIdentity','Remove-SshIdentity') {
            $functionAst = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $command
            }, $true)
            if (!$functionAst -or !$functionAst.Extent.Text.Contains('$env:USERPROFILE')) {
                throw "Cannot redirect $command to TestDrive. Refusing to run."
            }
            $functionAst.Extent.Text.Replace('$env:ProgramData', $sandbox)
        }

        $ssh = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
        $keygen = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh-keygen.exe'
        $sources = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'key sources')
        $pem = Join-Path $sources.FullName 'sample.pem'
        $other = Join-Path $sources.FullName 'second'
        # PowerShell 5.1 drops an unquoted empty native argument for -N.
        & $keygen -q -t rsa -b 2048 -m PEM -f $pem -N '""'
        if ($LASTEXITCODE) { throw 'Cannot generate disposable RSA key.' }
        & $keygen -q -t ed25519 -f $other -N '""'
        if ($LASTEXITCODE) { throw 'Cannot generate disposable OpenSSH key.' }
        $keyId = (Get-FileHash -LiteralPath $pem -Algorithm SHA256).Hash
        $identity = "~/.ssh/import-$keyId.pem"
        $defaults = @(& $ssh -G -F none check.invalid | Where-Object { $_ -like 'identityfile *' })
        if ($LASTEXITCODE -or !$defaults.Count) { throw 'Cannot read OpenSSH client defaults.' }

        # Never invoke the client's default config search, even for negative matches.
        function Get-FixtureOrder([string]$Target) {
            $options = & $ssh -G -F $config $Target
            if ($LASTEXITCODE) { throw "Fixture configuration failed for $Target" }
            ($options -like 'identityfile *') -join '|'
        }

        # Catch new files and backup churn as well as changes to existing content.
        function Get-FixtureSnapshot {
            $rows = Get-ChildItem -LiteralPath $dir -File -Force | Sort-Object Name | ForEach-Object {
                $_.Name + '=' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
            }
            $rows -join '|'
        }
    }

    BeforeEach {
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $dir = Join-Path $root '.ssh'
        $config = Join-Path $dir 'config'
        $copy = Join-Path $dir "import-$keyId.pem"
        $null = New-Item -ItemType Directory -Path $dir -Force
        $quotedRoot = "'" + $root.Replace("'", "''") + "'"
        foreach ($definition in $definitions) {
            . ([scriptblock]::Create($definition.Replace('$env:USERPROFILE', $quotedRoot)))
        }
    }

    It 'imports a PEM with restricted ACL and preserves the original and default identities' {
        $imported = Import-SshIdentity -Path $pem
        $imported.IdentityFile | Should -BeExactly $copy
        $cfgAcl = Get-Acl -LiteralPath $config
        $cfgAcl.AreAccessRulesProtected | Should -BeTrue
        $cfgOwner = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $cfgAllowed = @($cfgAcl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
            Where-Object AccessControlType -eq Allow)
        $cfgAllowed.Count | Should -Be 1
        $cfgAllowed[0].IdentityReference.Value | Should -Be $cfgOwner.Value
        $rule = Get-SshIdentity -Verify
        $rule.Name | Should -Be 'sample'
        $rule.Managed | Should -BeTrue
        $rule.Status | Should -Be 'Ready'
        $rule.HostName[0] | Should -Be '*'
        $rule.UserName[0] | Should -Be '*'
        $rule.IdentityFile | Should -Be $copy
        $rule.KeyId | Should -Be $keyId
        $rule.Fingerprint | Should -Match '^SHA256:'
        (Get-FileHash -LiteralPath $pem).Hash | Should -Be $keyId
        (Get-FileHash -LiteralPath $copy).Hash | Should -Be $keyId
        $acl = Get-Acl -LiteralPath $copy
        $acl.AreAccessRulesProtected | Should -BeTrue
        $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $allowed = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) |
            Where-Object AccessControlType -eq Allow)
        $allowed.Count | Should -Be 1
        $allowed[0].IdentityReference.Value | Should -Be $owner.Value
        Get-FixtureOrder 'alice@unrelated.invalid' | Should -Be ((@("identityfile $identity") + $defaults) -join '|')
    }

    It 'uses the alias, its configured remote user, and case-sensitive user matching' {
        $prefix = "Host demo`n    HostName real.invalid`n    User Alice`n"
        [IO.File]::WriteAllText($config, $prefix)
        $null = Import-SshIdentity -Path $pem -HostName demo,other -UserName Alice,bob
        [IO.File]::ReadAllText($config).StartsWith($prefix) | Should -BeTrue
        foreach ($target in 'demo','bob@other','Alice@demo') {
            Get-FixtureOrder $target | Should -Match $keyId
        }
        foreach ($target in 'alice@demo','Alice@real.invalid','bob@unrelated.invalid') {
            Get-FixtureOrder $target | Should -Not -Match $keyId
        }
    }

    It 'preserves a BOMless UTF-8 prefix, line endings, ACL and backup on replace' {
        $name = [string][char]0xd55c + [char]0xae00
        $prefix = "# $name`r`nHost foo`r`n    User bob`r`n"
        [IO.File]::WriteAllText($config, $prefix, [Text.UTF8Encoding]::new($false))
        $before = (Get-FileHash -LiteralPath $config).Hash
        $sddl = (Get-Acl -LiteralPath $config).Sddl
        $null = Import-SshIdentity -Path $pem -Name $name
        (Get-SshIdentity -Name $name).Name | Should -BeExactly $name
        $bytes = [IO.File]::ReadAllBytes($config)
        ($bytes[0..2] -join ',') | Should -Not -Be '239,187,191'
        $actual = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
        $actual.StartsWith($prefix, [StringComparison]::Ordinal) | Should -BeTrue
        $actual | Should -Not -Match '(?<!\r)\n'
        (Get-Acl -LiteralPath $config).Sddl | Should -Be $sddl
        $backups = @(Get-ChildItem -LiteralPath $dir -Filter '*.bak')
        $backups.Count | Should -Be 1
        (Get-FileHash -LiteralPath $backups[0].FullName).Hash | Should -Be $before
    }

    It 'skips duplicate sets and narrower requests without touching config or backups' {
        $null = Import-SshIdentity -Path $pem -HostName a,b -UserName bob,Alice
        $snapshot = Get-FixtureSnapshot
        $null = Import-SshIdentity -Path $pem -HostName b,a -UserName Alice,bob
        $null = Import-SshIdentity -Path $pem -HostName a -UserName Alice
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'replaces an adjacent literal subset, then consolidates to global' {
        $null = Import-SshIdentity -Path $pem -HostName a -UserName alice
        $null = Import-SshIdentity -Path $pem -HostName a,b -UserName alice,bob
        @(Get-SshIdentity).Count | Should -Be 1
        Get-FixtureOrder 'bob@b' | Should -Match $keyId
        Get-FixtureOrder 'bob@c' | Should -Not -Match $keyId
        $null = Import-SshIdentity -Path $pem
        @(Get-SshIdentity).Count | Should -Be 1
        Get-FixtureOrder 'bob@c' | Should -Match $keyId
    }

    It 'keeps independent pairs separate and rejects an ambiguous name update' {
        $null = Import-SshIdentity -Path $pem -HostName a -UserName alice
        $null = Import-SshIdentity -Path $pem -HostName b -UserName bob
        $rules = @(Get-SshIdentity -Name sample)
        $rules.Count | Should -Be 2
        Get-FixtureOrder 'bob@a' | Should -Not -Match $keyId
        Get-FixtureOrder 'alice@b' | Should -Not -Match $keyId
        { Set-SshIdentity -Name sample -HostName '*' -ErrorAction Stop } | Should -Throw
        $null = Set-SshIdentity -Name sample -NewName renamed
        @(Get-SshIdentity -Name renamed).Count | Should -Be 2
        $null = Set-SshIdentity -RuleId $rules[0].RuleId -UserName admin
        (Get-SshIdentity -RuleId $rules[0].RuleId).UserName[0] | Should -Be 'admin'
    }

    It 'keeps the original key priority when a second key intervenes' {
        $null = Import-SshIdentity -Path $pem -HostName a
        $null = Import-SshIdentity -Path $other -Name second
        $old = Get-FixtureOrder 'alice@a'
        $null = Import-SshIdentity -Path $pem
        Get-FixtureOrder 'alice@a' | Should -BeExactly $old
        $otherId = (Get-FileHash -LiteralPath $other).Hash
        Get-FixtureOrder 'alice@b' | Should -Match "$otherId.*$keyId"
    }

    It 'updates only the supplied dimension and accepts an unambiguous GUID prefix' {
        $null = Import-SshIdentity -Path $pem -HostName a -UserName alice
        $id = [string](Get-SshIdentity).RuleId
        $null = Set-SshIdentity -RuleId $id.Substring(0,8) -HostName b
        Get-FixtureOrder 'alice@b' | Should -Match $keyId
        Get-FixtureOrder 'bob@b' | Should -Not -Match $keyId
        Get-FixtureOrder 'alice@a' | Should -Not -Match $keyId
        $null = Set-SshIdentity -Name sample -UserName '*'
        Get-FixtureOrder 'bob@b' | Should -Match $keyId
    }

    It 'migrates both adjacent prototype blocks, preserving all five identity orders' {
        $null = Import-SshIdentity -Path $pem
        $lines = foreach ($scope in 'originalhost demo user alice', 'originalhost * user *') {
            ''
            "Match final $scope"
            "    IdentityFile $identity"
            foreach ($option in $defaults) { "    IdentityFile $($option.Substring(13)) # Import-SshPem" }
        }
        [IO.File]::WriteAllText($config, ($lines -join "`r`n") + "`r`n")
        $snapshot = Get-FixtureSnapshot
        @(Get-SshIdentity | Where-Object Status -eq 'Legacy').Count | Should -Be 2
        $targets = 'alice@demo','bob@demo','alice@elsewhere.invalid','bob@elsewhere.invalid','elsewhere.invalid'
        $orders = foreach ($target in $targets) { Get-FixtureOrder $target }
        $null = Import-SshIdentity -Path $pem -WhatIf
        Get-FixtureSnapshot | Should -BeExactly $snapshot
        $null = Import-SshIdentity -Path $pem
        $rules = @(Get-SshIdentity)
        $rules.Count | Should -Be 1
        $rules[0].Status | Should -Be 'Ready'
        for ($i = 0; $i -lt $targets.Count; $i++) {
            Get-FixtureOrder $targets[$i] | Should -BeExactly $orders[$i]
        }
        @(Get-ChildItem -LiteralPath $dir -Filter 'import-*.pem').Count | Should -Be 1
    }

    It 'imports into an existing empty configuration file' {
        [IO.File]::WriteAllBytes($config, [byte[]]@())
        $null = Import-SshIdentity -Path $pem
        (Get-SshIdentity).Status | Should -Be 'Ready'
        Get-FixtureOrder 'alice@a' | Should -Match $keyId
    }

    It 'rejects name collisions across keys without changing files' {
        $null = Import-SshIdentity -Path $pem
        $null = Import-SshIdentity -Path $other -Name second
        $snapshot = Get-FixtureSnapshot
        { Set-SshIdentity -Name second -NewName sample -ErrorAction Stop } | Should -Throw
        { Import-SshIdentity -Path $pem -Name second -ErrorAction Stop } | Should -Throw
        { Import-SshIdentity -Path $pem -Name renamed -ErrorAction Stop } | Should -Throw '*NewName*'
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'leaves an untagged prototype pair unmanaged' {
        $text = "Match final originalhost * user *`r`n    IdentityFile $identity`r`n"
        [IO.File]::WriteAllText($config, $text)
        @(Get-SshIdentity | Where-Object Status -eq 'Legacy').Count | Should -Be 0
        @(Get-SshIdentity -IncludeUnmanaged | Where-Object { !$_.Managed -and $_.IdentityFile -eq $identity }).Count | Should -Be 1
    }

    It 'reuses an existing identity when only the source encoding changes' {
        $null = Import-SshIdentity -Path $pem
        $alternate = Join-Path $root 'sample.pem'
        [IO.File]::WriteAllText($alternate, [IO.File]::ReadAllText($pem).Replace("`r`n","`n").Replace("`n","`r`n"))
        (Get-FileHash -LiteralPath $alternate).Hash | Should -Not -Be $keyId
        $null = Import-SshIdentity -Path $alternate
        @(Get-SshIdentity).Count | Should -Be 1
        @(Get-ChildItem -LiteralPath $dir -Filter 'import-*.pem').Count | Should -Be 1
        (Get-FileHash -LiteralPath $copy).Hash | Should -Be $keyId
    }

    It 'keeps every write operation free of file changes under WhatIf' {
        $null = Import-SshIdentity -Path $pem -WhatIf
        @(Get-ChildItem -LiteralPath $dir -Force).Count | Should -Be 0
        $null = Import-SshIdentity -Path $pem
        $snapshot = Get-FixtureSnapshot
        $null = Set-SshIdentity -Name sample -HostName a -WhatIf
        $null = Remove-SshIdentity -Name sample -DeleteKey -WhatIf
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'rejects configuration injection and incomplete pattern lists before writing' {
        foreach ($bad in "a`n    User root",'a,b','a b','!a','x#comment','"a"','') {
            { Import-SshIdentity -Path $pem -HostName $bad -ErrorAction Stop } | Should -Throw
            { Import-SshIdentity -Path $pem -UserName $bad -ErrorAction Stop } | Should -Throw
        }
        { Import-SshIdentity -Path $pem -Name "name`nHost evil" -ErrorAction Stop } | Should -Throw
        @(Get-ChildItem -LiteralPath $dir -Force).Count | Should -Be 0
    }

    It 'rejects invalid key files and preserves the previous configuration' {
        $bad = Join-Path $root 'broken.pem'
        [IO.File]::WriteAllText($bad, 'invalid private key')
        [IO.File]::WriteAllText($config, "# comment`n")
        $snapshot = Get-FixtureSnapshot
        { Import-SshIdentity -Path $bad -ErrorAction Stop } | Should -Throw
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'rolls back key and staging files when candidate validation fails' {
        [IO.File]::WriteAllText($config, "BadFixtureDirective yes`n")
        $snapshot = Get-FixtureSnapshot
        { Import-SshIdentity -Path $pem -ErrorAction Stop } | Should -Throw
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'reports a manual IdentityFile and requires explicit opt-in for custom config' {
        $prefix = "Host example`n    IdentityFile ~/.ssh/manual`n"
        [IO.File]::WriteAllText($config, $prefix)
        $manual = @(Get-SshIdentity -IncludeUnmanaged | Where-Object { !$_.Managed })
        $manual.Count | Should -Be 1
        # Regression: without -ErrorAction Stop the failure must still terminate with
        # the -AllowCustomConfig explanation, not cascade into ImportSshCopy with a null context.
        { Import-SshIdentity -Path $pem } | Should -Throw '*no implicit defaults*AllowCustomConfig*'
        { Import-SshIdentity -Path $pem -ErrorAction Stop } | Should -Throw '*AllowCustomConfig*'
        [IO.File]::ReadAllText($config) | Should -BeExactly $prefix
        $null = Import-SshIdentity -Path $pem -AllowCustomConfig -WarningAction SilentlyContinue
        [IO.File]::ReadAllText($config).StartsWith($prefix) | Should -BeTrue
        Get-FixtureOrder 'alice@example' | Should -Match "manual.*$keyId"
    }

    It 'protects an unmanaged directive still governed by the managed Match' {
        $null = Import-SshIdentity -Path $pem -HostName a
        $id = (Get-SshIdentity).RuleId
        [IO.File]::AppendAllText($config, "`n# still under Match`n    IdentityFile ~/.ssh/foreign`n")
        $snapshot = Get-FixtureSnapshot
        (Get-SshIdentity -RuleId $id).Status | Should -Be 'Modified'
        { Remove-SshIdentity -RuleId $id -Confirm:$false -ErrorAction Stop } | Should -Throw
        { Set-SshIdentity -RuleId $id -HostName '*' -ErrorAction Stop } | Should -Throw
        Get-FixtureSnapshot | Should -BeExactly $snapshot
        Get-FixtureOrder 'alice@b' | Should -Not -Match 'foreign'
    }

    It 'reports missing keys without changing configuration' {
        $null = Import-SshIdentity -Path $pem
        Remove-Item -LiteralPath $copy
        $snapshot = Get-FixtureSnapshot
        (Get-SshIdentity -Name sample).Status | Should -Be 'MissingKey'
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'removes only the selected rule via pipeline and keeps the key by default' {
        $null = Import-SshIdentity -Path $pem -HostName a
        $null = Import-SshIdentity -Path $pem -HostName b
        $selected = Get-SshIdentity | Where-Object { $_.HostName -contains 'a' }
        $null = $selected | Remove-SshIdentity -Confirm:$false
        Test-Path -LiteralPath $copy | Should -BeTrue
        Get-FixtureOrder 'alice@a' | Should -Not -Match $keyId
        Get-FixtureOrder 'alice@b' | Should -Match $keyId
        $null = Remove-SshIdentity -Name sample -Confirm:$false
        Test-Path -LiteralPath $copy | Should -BeTrue
        @(Get-SshIdentity | Where-Object Status -eq 'Orphaned').Count | Should -Be 1
    }

    It 'deletes the managed copy only on explicit request, leaving the original intact' {
        $null = Import-SshIdentity -Path $pem
        $null = Remove-SshIdentity -Name sample -DeleteKey -Confirm:$false
        Test-Path -LiteralPath $copy | Should -BeFalse
        (Get-FileHash -LiteralPath $pem).Hash | Should -BeExactly $keyId
    }

    It 'refuses deletion when a second rule still depends on the key' {
        $null = Import-SshIdentity -Path $pem -HostName a
        $null = Import-SshIdentity -Path $pem -HostName b
        $id = @(Get-SshIdentity)[0].RuleId
        { Remove-SshIdentity -RuleId $id -DeleteKey -Confirm:$false -ErrorAction Stop } | Should -Throw
        Test-Path -LiteralPath $copy | Should -BeTrue
        Get-FixtureOrder 'alice@b' | Should -Match $keyId
    }

    It 'rejects a tampered installed file both on reimport and on deletion' {
        $null = Import-SshIdentity -Path $pem
        [IO.File]::AppendAllText($copy, 'tampered')
        $snapshot = Get-FixtureSnapshot
        (Get-SshIdentity -Verify).Status | Should -Be 'IntegrityMismatch'
        { Import-SshIdentity -Path $pem -ErrorAction Stop } | Should -Throw
        { Remove-SshIdentity -Name sample -DeleteKey -Confirm:$false -ErrorAction Stop } | Should -Throw
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'refuses to delete a hard-linked key' {
        $null = Import-SshIdentity -Path $pem
        $link = Join-Path $root 'hardlinked.pem'
        $null = New-Item -ItemType HardLink -Path $link -Target $copy
        { Remove-SshIdentity -Name sample -DeleteKey -Confirm:$false -ErrorAction Stop } | Should -Throw
        Test-Path -LiteralPath $copy | Should -BeTrue
        Test-Path -LiteralPath $link | Should -BeTrue
    }

    It 'renames all rules by identity and preserves membership, IDs and scopes' {
        $null = Import-SshIdentity $pem -HostName a -UserName alice
        $null = Import-SshIdentity $pem -HostName b -UserName bob
        $before = @(Get-SshIdentity -Name sample)
        $null = Set-SshIdentity -Name sample -NewName changed
        $after = @(Get-SshIdentity -Name changed -Verify)
        $after.Count | Should -Be 2
        ($after.RuleId -join ',') | Should -BeExactly ($before.RuleId -join ',')
        @(Get-SshIdentity -Name sample).Count | Should -Be 0
        (Get-SshIdentity -HostName a -UserName alice).Name | Should -Be 'changed'
        @(Get-SshIdentity -HostName b -UserName alice).Count | Should -Be 0
        $null = Import-SshIdentity $other -Name another
        { Set-SshIdentity -Name changed -NewName another } | Should -Throw
    }

    It 'does not trust a scope edited inside the markers or duplicate rule IDs' {
        $null = Import-SshIdentity $pem -HostName a
        $original = [IO.File]::ReadAllText($config)
        foreach ($changed in @($original.Replace('originalhost a ', 'originalhost * '), ($original + $original))) {
            [IO.File]::WriteAllText($config,$changed)
            $snapshot = Get-FixtureSnapshot
            @(Get-SshIdentity | Where-Object Status -eq Modified).Count | Should -BeGreaterThan 0
            { Remove-SshIdentity -Name sample -DeleteKey -Confirm:$false } | Should -Throw
            Get-FixtureSnapshot | Should -BeExactly $snapshot
        }
    }

    It 'blocks key deletion with a config include and leaves all files intact' {
        $null = Import-SshIdentity $pem
        [IO.File]::AppendAllText($config,"`nHost dependency`n    Include missing-*`n")
        $snapshot = Get-FixtureSnapshot
        { Remove-SshIdentity -Name sample -DeleteKey -Confirm:$false } | Should -Throw
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'keeps the existing identity on a name collision and leaves no stray key' {
        $null = Import-SshIdentity $pem
        $snapshot = Get-FixtureSnapshot
        { Import-SshIdentity $other -Name sample } | Should -Throw
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }


    It 'checks all piped IDs together before deleting the shared copy' {
        $null = Import-SshIdentity $pem -HostName a
        $null = Import-SshIdentity $pem -HostName b
        $null = Get-SshIdentity -Name sample | Remove-SshIdentity -DeleteKey -Confirm:$false
        Test-Path -LiteralPath $copy | Should -BeFalse
        [IO.File]::ReadAllText($config).Length | Should -Be 0
    }

    It 'guards rename and removal when validation would evaluate Include' {
        $null = Import-SshIdentity $pem
        [IO.File]::AppendAllText($config,"`nHost demo`n    Include missing-*`n")
        $snapshot = Get-FixtureSnapshot
        { Set-SshIdentity -Name sample -NewName other } | Should -Throw '*Include*'
        { Remove-SshIdentity -Name sample -Confirm:$false } | Should -Throw '*Include*'
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'rejects a BOM-prefixed PEM upfront with an encoding error without writing files' {
        $bomPem = Join-Path $root 'bom.pem'
        [IO.File]::WriteAllBytes($bomPem, [byte[]](239,187,191) + [IO.File]::ReadAllBytes($pem))
        $snapshot = Get-FixtureSnapshot
        { Import-SshIdentity -Path $bomPem } | Should -Throw '*BOM-free*'
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'accepts a trailing comment at EOF without a final newline' {
        $null = Import-SshIdentity -Path $pem -HostName a
        [IO.File]::AppendAllText($config, '# trailing note without newline')
        (Get-SshIdentity).Status | Should -Be 'Ready'
        $null = Set-SshIdentity -Name sample -HostName b
        Get-FixtureOrder 'alice@b' | Should -Match $keyId
    }

    It 'places a newly imported scoped rule ahead of a trailing global rule' {
        $null = Import-SshIdentity -Path $pem
        $null = Import-SshIdentity -Path $other -Name second -HostName '*.corp.invalid'
        $otherId = (Get-FileHash -LiteralPath $other).Hash
        Get-FixtureOrder 'alice@app.corp.invalid' | Should -Match "$otherId.*$keyId"
        Get-FixtureOrder 'alice@elsewhere.invalid' | Should -Not -Match $otherId
        Get-FixtureOrder 'alice@elsewhere.invalid' | Should -Match $keyId
    }

    It 'recovers a MissingKey identity from a backup with different line endings' {
        $null = Import-SshIdentity -Path $pem -HostName a -UserName alice
        $origRuleId = (Get-SshIdentity).RuleId
        Remove-Item -LiteralPath $copy
        (Get-SshIdentity -Name sample).Status | Should -Be 'MissingKey'
        $crlfBackup = Join-Path $root 'backup-crlf.pem'
        [IO.File]::WriteAllText($crlfBackup, [IO.File]::ReadAllText($pem).Replace("`r`n","`n").Replace("`n","`r`n"))
        $backupId = (Get-FileHash -LiteralPath $crlfBackup).Hash
        $backupId | Should -Not -Be $keyId
        $result = Import-SshIdentity -Path $crlfBackup -HostName a -UserName alice
        $result.Action | Should -Be 'Recovered'
        $result.KeyId | Should -Be $backupId
        $result.IdentityFile | Should -Be (Join-Path $dir "import-$backupId.pem")
        $recovered = Get-SshIdentity -Verify
        $recovered.Status | Should -Be 'Ready'
        $recovered.RuleId | Should -Be $origRuleId
        $recovered.Name | Should -Be 'sample'
        Get-FixtureOrder 'alice@a' | Should -Match $backupId
    }

    It 'deduplicates repeated piped RuleIds during DeleteKey removal' {
        $null = Import-SshIdentity -Path $pem -HostName a
        $rule = Get-SshIdentity
        $result = @($rule, $rule) | Remove-SshIdentity -DeleteKey -Confirm:$false
        @($result.RuleId).Count | Should -Be 1
        Test-Path -LiteralPath $copy | Should -BeFalse
    }

    It 'rejects a trailing newline on Get-SshIdentity -RuleId' {
        $null = Import-SshIdentity -Path $pem
        $id = (Get-SshIdentity).RuleId
        { Get-SshIdentity -RuleId "$id`n" } | Should -Throw
    }

    It 'reports recovery of an identical missing copy without changing the configuration' {
        $null = Import-SshIdentity $pem
        $before = Get-FixtureSnapshot
        Remove-Item -LiteralPath $copy
        (Import-SshIdentity $pem).Action | Should -Be 'Recovered'
        Get-FixtureSnapshot | Should -BeExactly $before
        (Import-SshIdentity $pem).Action | Should -Be 'Reused'
    }

    It 'consolidates scoped rules before global rules without disturbing comments' {
        $null = Import-SshIdentity $pem
        [IO.File]::AppendAllText($config, '# trailing comment')
        $null = Import-SshIdentity $other -HostName demo
        $first = Get-SshIdentity -Name second
        $otherId = $first.KeyId
        Get-FixtureOrder 'alice@demo' | Should -Match "$otherId.*$keyId"
        $global = Get-SshIdentity -Name sample
        $text = [IO.File]::ReadAllText($config).Insert($global.Offset,"  # keep this`r`n")
        [IO.File]::WriteAllText($config,$text)
        (Import-SshIdentity $other -HostName demo,other).Action | Should -Be 'Consolidated'
        $rules = @(Get-SshIdentity -Name second)
        $rules.Count | Should -Be 1
        $rules[0].RuleId | Should -Be $first.RuleId
        Get-FixtureOrder 'alice@other' | Should -Match "$otherId.*$keyId"
        [IO.File]::ReadAllText($config).EndsWith('# trailing comment') | Should -BeTrue
        [IO.File]::ReadAllText($config).Contains("  # keep this`r`n") | Should -BeTrue
    }

    It 'orders scoped, global and default identities across updates and removals' {
        $null = Import-SshIdentity $pem
        $scoped = Import-SshIdentity $other -HostName a
        $second = "identityfile ~/.ssh/import-$($scoped.KeyId).pem"
        $both = (@($second,"identityfile $identity") + $defaults) -join '|'
        Get-FixtureOrder 'alice@a' | Should -BeExactly $both
        Get-FixtureOrder 'alice@b' | Should -BeExactly ((@("identityfile $identity") + $defaults) -join '|')
        $before = Get-FixtureSnapshot
        $null = Import-SshIdentity $other -HostName a
        Get-FixtureSnapshot | Should -BeExactly $before
        $null = Set-SshIdentity -Name second -UserName alice
        Get-FixtureOrder 'alice@a' | Should -BeExactly $both
        $null = Remove-SshIdentity -Name sample -Confirm:$false
        Get-FixtureOrder 'alice@a' | Should -BeExactly ((@($second) + $defaults) -join '|')
        Get-FixtureOrder 'bob@a' | Should -BeExactly ($defaults -join '|')
    }

    It 'keeps defaults last for overlapping scopes and validates generated fallbacks' {
        $null = Import-SshIdentity $pem -HostName a,b
        $scoped = Import-SshIdentity $other -UserName alice
        $second = "identityfile ~/.ssh/import-$($scoped.KeyId).pem"
        Get-FixtureOrder 'alice@a' | Should -BeExactly ((@("identityfile $identity",$second) + $defaults) -join '|')
        Get-FixtureOrder 'bob@a' | Should -BeExactly ((@("identityfile $identity") + $defaults) -join '|')
        Get-FixtureOrder 'alice@c' | Should -BeExactly ((@($second) + $defaults) -join '|')
        $null = Set-SshIdentity -Name sample -HostName '*'
        Get-FixtureOrder 'alice@a' | Should -BeExactly ((@($second,"identityfile $identity") + $defaults) -join '|')
        $text = [IO.File]::ReadAllText($config)
        [IO.File]::WriteAllText($config,$text.Replace('# Deferred defaults','# Unexpected'))
        { Remove-SshIdentity -Name sample -Confirm:$false } | Should -Throw '*Modified*'
    }

    It 'preserves custom directives between groups and never adds fallback paths to custom rules' {
        $null = Import-SshIdentity $pem
        $divider = "Host manual`n    IdentityFile ~/.ssh/manual`n"
        [IO.File]::AppendAllText($config,$divider)
        $original = [IO.File]::ReadAllText($config)
        $null = Import-SshIdentity $other -HostName a -AllowCustomConfig
        [IO.File]::ReadAllText($config).StartsWith($original,[StringComparison]::Ordinal) | Should -BeTrue
        @(Get-SshIdentity -IncludeUnmanaged | Where-Object Status -eq Unmanaged).Count | Should -Be 1
        (Get-SshIdentity -Name second).Defaults.Count | Should -Be 0
        $null = Remove-SshIdentity -Name sample -Confirm:$false
        Get-FixtureOrder 'alice@manual' | Should -BeExactly 'identityfile ~/.ssh/manual'
    }

    It 'does not rewrite a mixed line ending configuration for a no-op reimport or update' {
        $null = Import-SshIdentity $pem
        $scoped = Import-SshIdentity $other -HostName a
        # A single CRLF line selects CRLF rendering while the managed group stays LF.
        $text = "# note`r`n" + [IO.File]::ReadAllText($config).Replace("`r`n","`n")
        [IO.File]::WriteAllText($config,$text)
        $order = Get-FixtureOrder 'alice@a'
        $before = Get-FixtureSnapshot
        (Import-SshIdentity $pem).Action | Should -Be 'Reused'
        (Import-SshIdentity $other -HostName a).Action | Should -Be 'Reused'
        $null = Set-SshIdentity -Name second -HostName a
        Get-FixtureSnapshot | Should -BeExactly $before
        $null = Set-SshIdentity -Name second -HostName b
        @(Get-SshIdentity | Where-Object Status -ne 'Ready').Count | Should -Be 0
        Get-FixtureOrder 'alice@b' | Should -BeExactly $order
        Get-FixtureOrder 'alice@a' | Should -Not -Match $scoped.KeyId
    }

    It 'reports Normalized once when upgrading separate managed rules to deferred defaults' {
        # Construct two valid older blocks with their own inline defaults.
        $null = Import-SshIdentity $pem
        $globalBlock = [IO.File]::ReadAllText($config)
        $null = Remove-SshIdentity -Name sample -Confirm:$false
        $null = Import-SshIdentity $other -HostName a
        [IO.File]::AppendAllText($config,$globalBlock)
        $oldHash = (Get-FileHash -LiteralPath $config).Hash
        $oldOrder = Get-FixtureOrder 'alice@a'
        $result = Import-SshIdentity $pem
        $result.Action | Should -Be 'Normalized'
        (Get-FileHash -LiteralPath $result.Backup).Hash | Should -BeExactly $oldHash
        Get-FixtureOrder 'alice@a' | Should -Not -BeExactly $oldOrder
        $snapshot = Get-FixtureSnapshot
        $again = Import-SshIdentity $pem
        $again.Action | Should -Be 'Reused'
        $again.Backup | Should -BeNullOrEmpty
        Get-FixtureSnapshot | Should -BeExactly $snapshot
    }

    It 'explains how to move a manual section out of linked rules without writing' {
        $null = Import-SshIdentity $pem
        $null = Import-SshIdentity $other -HostName a
        $globalRule = Get-SshIdentity -Name sample
        $text = [IO.File]::ReadAllText($config)
        $manual = "Host manual`n    User bob`n"
        [IO.File]::WriteAllText($config,$text.Insert($globalRule.Offset,$manual))
        $before = Get-FixtureSnapshot
        $reason = (Get-SshIdentity | Where-Object Status -eq Modified).Reason
        $reason | Should -Match 'Move the entire manual section'
        # Effective resolution requires a target; the hint must be runnable as written.
        $reason | Should -Match 'Get-SshIdentity -Effective -HostName [a-zA-Z0-9._-]+ '
        { Import-SshIdentity $pem } | Should -Throw '*before or after the linked group*'
        { Set-SshIdentity -Name sample -HostName c } | Should -Throw '*before or after the linked group*'
        { Remove-SshIdentity -Name second -Confirm:$false } | Should -Throw '*before or after the linked group*'
        Get-FixtureSnapshot | Should -BeExactly $before
        [IO.File]::WriteAllText($config,$text+$manual)
        (Import-SshIdentity $pem).Action | Should -Be 'Reused'
    }

    It 'keeps generic guidance when headerless directives also split linked rules' {
        $null = Import-SshIdentity $pem
        $null = Import-SshIdentity $other -HostName a
        $globalRule = Get-SshIdentity -Name sample
        $text = [IO.File]::ReadAllText($config)
        # A bare directive belongs to the preceding managed Match; there is no section to move.
        [IO.File]::WriteAllText($config,$text.Insert($globalRule.Offset,"    User bob`n"))
        $before = Get-FixtureSnapshot
        $reason = (Get-SshIdentity | Where-Object Name -eq 'Review SSH configuration').Reason
        $reason | Should -Match 'Modified SSH block'
        $reason | Should -Not -Match 'Move the entire manual section'
        { Import-SshIdentity $pem } | Should -Throw '*Modified SSH block*'
        Get-FixtureSnapshot | Should -BeExactly $before
    }

    It 'refuses inherited permission drift on a moved config and accepts a protected ACL' {
        $origin = Join-Path $root 'old'
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $security = [Security.AccessControl.DirectorySecurity]::new()
        $security.SetAccessRuleProtection($true,$false)
        $security.SetOwner($sid)
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
        $null = [IO.Directory]::CreateDirectory($origin)
        [IO.Directory]::SetAccessControl($dir,$security)
        # Define both parents explicitly so the test does not depend on TEMP permissions.
        $systemSid = [Security.Principal.SecurityIdentifier]::new([Security.Principal.WellKnownSidType]::LocalSystemSid,$null)
        $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($systemSid,'Read','ContainerInherit,ObjectInherit','None','Allow'))
        [IO.Directory]::SetAccessControl($origin,$security)
        $old = Join-Path $origin 'config'
        [IO.File]::WriteAllText($old,'# moved')
        [IO.File]::Move($old,$config)
        $before = Get-Acl -LiteralPath $config
        $before.Access[0].IsInherited | Should -BeTrue
        $snapshot = Get-FixtureSnapshot
        { Import-SshIdentity $pem } | Should -Throw '*inherited permissions*original config*'
        Get-FixtureSnapshot | Should -BeExactly $snapshot
        (Get-Acl -LiteralPath $config).Sddl | Should -BeExactly $before.Sddl

        # Simulate an operator choosing to preserve the original grants explicitly.
        $before.SetAccessRuleProtection($true,$true)
        [IO.File]::SetAccessControl($config,$before)
        $before = Get-Acl -LiteralPath $config
        $result = Import-SshIdentity $pem
        (Get-Acl -LiteralPath $config).Sddl | Should -BeExactly $before.Sddl
        [IO.File]::ReadAllText($result.Backup) | Should -BeExactly '# moved'
    }
}
