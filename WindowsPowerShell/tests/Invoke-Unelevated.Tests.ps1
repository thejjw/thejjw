Describe 'Invoke-Unelevated' -Skip:($env:OS -ne 'Windows_NT') {
    BeforeAll {
        $path = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }
        $definition = $ast.Find({
            param($node)
            $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Invoke-Unelevated'
        }, $true)
        . ([scriptblock]::Create($definition.Extent.Text))
        $savedExitCode = $global:LASTEXITCODE
    }

    AfterAll { $global:LASTEXITCODE = $savedExitCode }

    It 'keeps the user and working directory but removes admin access and caps integrity' {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $admin = [Security.Principal.WindowsBuiltInRole]::Administrator
        $wasAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole($admin)
        $result = Join-Path $TestDrive 'child.json'
        Invoke-Unelevated -NoProfile {
            param($path)
            $me = [Security.Principal.WindowsIdentity]::GetCurrent()
            $groups = whoami.exe /groups /fo csv /nh
            if ($LASTEXITCODE -ne 0) { exit 2 }
            $label = [regex]::Match(($groups -join "`n"), 'S-1-16-(\d+)')
            if (-not $label.Success) { exit 3 }
            [pscustomobject]@{
                Sid = $me.User.Value
                Admin = ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
                Integrity = [int]$label.Groups[1].Value
                Directory = $PWD.ProviderPath
            } | ConvertTo-Json | Set-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop
        } $result
        $LASTEXITCODE | Should -Be 0
        $child = Get-Content -LiteralPath $result -Raw | ConvertFrom-Json
        $child.Sid | Should -Be $identity.User.Value
        $child.Admin | Should -BeFalse
        $child.Integrity | Should -BeLessOrEqual 8192
        $child.Directory | Should -Be $ExecutionContext.SessionState.Path.CurrentFileSystemLocation.ProviderPath
        ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole($admin) | Should -Be $wasAdmin
    }

    It 'passes block arguments as data and propagates a nonzero native exit code' {
        Invoke-Unelevated -NoProfile {
            param($first, $second)
            if ($first -ne 'a''b; exit 8' -or $second -ne '') { exit 7 }
            cmd.exe /d /c exit 42
        } 'a''b; exit 8' ''
        $LASTEXITCODE | Should -Be 42
    }

    It 'forwards common parameter names unchanged to a script file' {
        $script = Join-Path $TestDrive 'argument check.ps1'
        Set-Content -LiteralPath $script -Value 'if (($args -join ",") -eq "-Verbose,-Debug,-NoProfile") { exit 42 }; exit 1'
        Invoke-Unelevated -NoProfile $script -Verbose -Debug -NoProfile
        $LASTEXITCODE | Should -Be 42
    }

    It 'distinguishes a missing executable from a child failure' {
        { Invoke-Unelevated Get-Process } | Should -Throw '*Wrap PowerShell commands in braces*'
        Invoke-Unelevated cmd.exe /d /c exit 1
        $LASTEXITCODE | Should -Be 1
    }
}
