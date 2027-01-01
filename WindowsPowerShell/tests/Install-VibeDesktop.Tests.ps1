BeforeAll {
    . (& "$PSScriptRoot\Get-TestProfileFunctions.ps1" -Name @('Install-VibeDesktop'))
    function Save-WebFile { param($Uri, $OutFile, [switch]$Quiet) }
}

Describe 'Install-VibeDesktop' {
    BeforeEach {
        $script:_AiToolsInternal = @{ VibeDesktop = @{
            FeedRoot           = 'https://example.invalid/feed'
            SignerPattern      = '(^|,\s*)O=Mistral AI SAS(,|$)'
            DisplayNamePattern = '^Vibe(\s+v?\d[\w.+-]*)?$'
            Publisher          = 'Mistral AI'
        } }
        $payload = [Text.Encoding]::ASCII.GetBytes('installer')
        $sha = [Security.Cryptography.SHA512]::Create()
        $script:hash = [Convert]::ToBase64String($sha.ComputeHash($payload))
        $script:file = 'vibe-1.2.3-setup.exe'
        $script:entry = $null
        $script:signature = [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Mistral AI SAS, O=Mistral AI SAS, C=FR' } }
        $script:exitCode = 0
        $script:saved = $null

        Mock Write-Host {}
        # Registry reads are faked so a real install on this machine does not matter.
        Mock Get-ChildItem { if ($script:entry) { [pscustomobject]@{ PSPath = 'fake' } } }
        Mock Get-ItemProperty { $script:entry }
        Mock Invoke-RestMethod { "version: 1.2.3`npath: $script:file`nsha512: $script:hash`nreleaseNotes: `"x`"`n" }
        Mock Save-WebFile { $script:saved = $OutFile; [IO.File]::WriteAllText($OutFile, 'installer') }
        Mock Get-AuthenticodeSignature { $script:signature }
        Mock Start-Process { [pscustomobject]@{ ExitCode = $script:exitCode } }
    }

    It 'downloads, verifies, installs silently and removes the download' {
        Install-VibeDesktop

        Should -Invoke Save-WebFile -Times 1 -Exactly -ParameterFilter { $Uri -eq 'https://example.invalid/feed/vibe-1.2.3-setup.exe' }
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $FilePath -eq $script:saved -and $ArgumentList -eq '/S' -and $Wait }
        Test-Path -LiteralPath (Split-Path -Parent $script:saved) | Should -BeFalse
    }

    It 'does nothing when the app is installed' {
        $script:entry = [pscustomobject]@{ DisplayName = 'Vibe 1.0.0'; Publisher = 'Mistral AI' }
        Install-VibeDesktop
        Should -Invoke Invoke-RestMethod -Times 0 -Exactly
    }

    It 'ignores an unrelated app named Vibe' {
        $script:entry = [pscustomobject]@{ DisplayName = 'Vibe'; Publisher = 'Someone Else' }
        Install-VibeDesktop
        Should -Invoke Start-Process -Times 1 -Exactly
    }

    It 'never runs the installer when <Reason>' -ForEach @(
        @{ Reason = 'the feed names another path'; Setup = { $script:file = '../evil.exe' }; Message = '*feed format*' }
        @{ Reason = 'the hash differs'; Setup = { $script:hash = 'A' * 86 + '==' }; Message = '*SHA-512 mismatch*' }
        @{ Reason = 'the signature is invalid'; Setup = { $script:signature.Status = 'HashMismatch' }; Message = '*not validly signed*' }
        @{ Reason = 'another publisher signed it'; Setup = { $script:signature.SignerCertificate.Subject = 'CN=X, O=Other' }; Message = '*not validly signed*' }
    ) {
        . $Setup
        { Install-VibeDesktop } | Should -Throw $Message
        Should -Invoke Start-Process -Times 0 -Exactly
        if ($script:saved) { Test-Path -LiteralPath (Split-Path -Parent $script:saved) | Should -BeFalse }
    }

    It 'throws when the installer fails' {
        $script:exitCode = 2
        { Install-VibeDesktop } | Should -Throw '*exited with code 2*'
    }
}
