Describe 'Install-ServerCertificateTrust' {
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
                $node.Name -eq 'Install-ServerCertificateTrust'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Install-ServerCertificateTrust from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))

        $helperAssignment = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_ProfileHelpers'
        }, $true)
        if (-not $helperAssignment) { throw 'Could not load the profile helper module.' }
        . ([scriptblock]::Create($helperAssignment.Extent.Text))

        function Test-IsAdministrator { return $false }

        $script:rootKey = [System.Security.Cryptography.RSA]::Create(2048)
        $rootReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=Test Root CA',
            $script:rootKey,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $rootReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($true, $false, 0, $true)
        )
        $script:rootCert = $rootReq.CreateSelfSigned(
            [DateTimeOffset]::UtcNow.AddDays(-1),
            [DateTimeOffset]::UtcNow.AddDays(30)
        )

        $script:leafKey = [System.Security.Cryptography.RSA]::Create(2048)
        $leafReq = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
            'CN=leaf.example.invalid',
            $script:leafKey,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1
        )
        $leafReq.CertificateExtensions.Add(
            [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true)
        )
        $serial = [byte[]]@(1, 2, 3, 4)
        $script:leafCert = $leafReq.Create(
            $script:rootCert,
            [DateTimeOffset]::UtcNow.AddDays(-1),
            [DateTimeOffset]::UtcNow.AddDays(10),
            $serial
        )
    }

    AfterAll {
        if ($script:leafCert) { $script:leafCert.Dispose() }
        if ($script:rootCert) { $script:rootCert.Dispose() }
        if ($script:leafKey) { $script:leafKey.Dispose() }
        if ($script:rootKey) { $script:rootKey.Dispose() }
    }

    BeforeEach {
        $script:outDir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $script:hostMessages = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { [void]$script:hostMessages.Add([string]$Object) }
        Mock Test-IsAdministrator { return $false }
    }

    It 'returns existing exported paths and real subjects/thumbprints for Certutil WhatIfOnly' {
        $provider = {
            param($targetHost, $targetPort, $sniHost)
            return @($script:leafCert, $script:rootCert)
        }

        $plan = @(Install-ServerCertificateTrust `
            -Url 'https://leaf.example.invalid' `
            -WhatToInstall All `
            -InstallMethod Certutil `
            -SaveToFiles `
            -OutDir $script:outDir `
            -WhatIfOnly `
            -ChainProvider $provider)

        $plan.Count | Should -Be 2
        foreach ($item in $plan) {
            Test-Path -LiteralPath $item.Path | Should -BeTrue
            $item.Path | Should -BeLike "*$($item.Thumbprint)*"
        }

        $joined = $script:hostMessages -join "`n"
        $joined | Should -BeLike "*$($script:leafCert.Subject)*"
        $joined | Should -BeLike "*$($script:leafCert.Thumbprint)*"
        $joined | Should -BeLike "*$($script:rootCert.Subject)*"
        $joined | Should -BeLike "*$($script:rootCert.Thumbprint)*"
        $joined | Should -Not -Match '\[\]'
    }

    It 'exports root certificate with its real thumbprint for X509Store WhatIfOnly' {
        $provider = {
            param($targetHost, $targetPort, $sniHost)
            return @($script:leafCert, $script:rootCert)
        }

        Install-ServerCertificateTrust `
            -Url 'https://leaf.example.invalid' `
            -WhatToInstall Root `
            -InstallMethod X509Store `
            -SaveToFiles `
            -OutDir $script:outDir `
            -WhatIfOnly `
            -ChainProvider $provider

        $exported = @(Get-ChildItem -LiteralPath $script:outDir -Filter '*.cer')
        $exported.Count | Should -Be 1
        $exported[0].Name | Should -BeLike "*$($script:rootCert.Thumbprint)*"
        $exportedBytes = [IO.File]::ReadAllBytes($exported[0].FullName)
        $expectedBytes = $script:rootCert.Export('Cert')
        [Convert]::ToBase64String($exportedBytes) | Should -BeExactly ([Convert]::ToBase64String($expectedBytes))

        $joined = $script:hostMessages -join "`n"
        $joined | Should -BeLike "*$($script:leafCert.Subject)*"
        $joined | Should -BeLike "*$($script:leafCert.Thumbprint)*"
        $joined | Should -BeLike "*$($script:rootCert.Subject)*"
        $joined | Should -BeLike "*$($script:rootCert.Thumbprint)*"
        $joined | Should -Not -Match '\[\]'
    }

    It 'throws when MachineStore is requested without administrator rights' {
        $provider = {
            param($targetHost, $targetPort, $sniHost)
            return @($script:leafCert, $script:rootCert)
        }

        {
            Install-ServerCertificateTrust `
                -Url 'https://leaf.example.invalid' `
                -MachineStore `
                -WhatIfOnly `
                -ChainProvider $provider
        } | Should -Throw '*Must run PowerShell as Administrator*'
    }
}
