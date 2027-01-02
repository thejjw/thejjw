Describe 'Install-Fonts archive handling and catalog' {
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

        $helpersAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_ProfileHelpers'
        }, $true)
        $configAst = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $node.Left.Extent.Text -eq '$_FontInstallInternal'
        }, $true)
        if (-not $helpersAst -or -not $configAst) {
            throw 'Could not load profile helpers and font configuration from the profile.'
        }

        . ([scriptblock]::Create($helpersAst.Extent.Text))
        . ([scriptblock]::Create($configAst.Extent.Text))
        . (& "$PSScriptRoot\Get-TestProfileFunctions.ps1" -Ast $ast -Name Install-Fonts,Get-GitHubFile)
    }

    It 'keeps parallel downloads and retries for repository-hosted JuliaMono' {
        $pack = $_FontInstallInternal.Packs | Where-Object Name -eq 'JuliaMono'
        $_FontInstallInternal = @{ Packs = @($pack); UserFontsDir = $TestDrive; UserRegPath = $TestDrive }
        function Save-WebFile { throw 'Unexpected direct download' }
        Mock Read-Host { 'y' }
        Mock Write-Host {}
        Mock Write-Warning {}
        Mock Start-Sleep {}
        Mock Get-GitHubFile { throw 'Connection timed out' }
        Install-Fonts -Name JuliaMono -Retries 1
        Should -Invoke Get-GitHubFile -Times 2 -Exactly -ParameterFilter {
            $Chunked -and $TimeoutSec -eq 1800 -and $Uri.AbsoluteUri -eq $pack.Url
        }
    }

    It 'extracts only matching files through the 7z helper' -Skip:(-not (Get-Command tar.exe -ErrorAction SilentlyContinue)) {
        $source = Join-Path $TestDrive 'source'
        $destination = Join-Path $TestDrive 'destination'
        $archive = Join-Path $TestDrive 'fixture.7z'
        New-Item -ItemType Directory -Path $source | Out-Null
        Set-Content -LiteralPath (Join-Path $source 'Match-Regular.ttf') -Value 'font'
        Set-Content -LiteralPath (Join-Path $source 'ignore.txt') -Value 'ignore'

        & tar.exe -caf $archive -C $source 'Match-Regular.ttf' 'ignore.txt'
        $LASTEXITCODE | Should -Be 0

        $result = @($_ProfileHelpers.Expand7ZipArchive(
            $archive,
            $destination,
            '(?i)^Match-[^/]+\.ttf$'
        ))

        $result.Count | Should -Be 1
        Split-Path -Path $result[0] -Leaf | Should -Be 'Match-Regular.ttf'
        Test-Path -LiteralPath (Join-Path $destination 'ignore.txt') | Should -BeFalse
    }

    It 'fails when no 7z entries match the requested filter' -Skip:(-not (Get-Command tar.exe -ErrorAction SilentlyContinue)) {
        $source = Join-Path $TestDrive 'empty-match-source'
        $archive = Join-Path $TestDrive 'empty-match.7z'
        New-Item -ItemType Directory -Path $source | Out-Null
        Set-Content -LiteralPath (Join-Path $source 'ignore.txt') -Value 'ignore'
        & tar.exe -caf $archive -C $source 'ignore.txt'
        $LASTEXITCODE | Should -Be 0

        {
            $_ProfileHelpers.Expand7ZipArchive($archive, (Join-Path $TestDrive 'empty-match-out'), '\.ttf$')
        } | Should -Throw '*No 7z archive entries matched*'
    }

    It 'returns an actionable error when tar.exe is unavailable' {
        $archive = Join-Path $TestDrive 'unsupported.7z'
        Set-Content -LiteralPath $archive -Value 'not used'
        $originalPath = $env:Path
        try {
            $env:Path = $TestDrive
            {
                $_ProfileHelpers.Expand7ZipArchive($archive, (Join-Path $TestDrive 'unsupported-out'), $null)
            } | Should -Throw '*Windows tar.exe was not found*'
        } finally {
            $env:Path = $originalPath
        }
    }

    It 'selects the two Korean Sarasa packs as standard 7z downloads' {
        $packs = @($_FontInstallInternal.Packs | Where-Object Name -like 'Sarasa*')
        ($packs.Name | Sort-Object) | Should -Be @('SarasaGothicK', 'SarasaMonoK')
        foreach ($pack in $packs) {
            $pack.Kind | Should -Be '7z'
            $pack.Extended | Should -BeFalse
            $pack.Fonts | Should -Be 10
            $pack.Bytes | Should -BeGreaterThan 0
            $pack.Probe | Should -Be "$($pack.Name)-Regular.ttf"
            $pack.Url | Should -Match ('^https://github\.com/be5invis/Sarasa-Gothic/releases/download/v([\d.]+)/' + $pack.Name + '-TTF-\1\.7z$')
        }
    }

    It 'selects the standard <Name> archive and probe' -ForEach @(
        # Keep upstream and asset selection stable across version and size changes.
        @{ Name = 'MapleMonoNFKR'; Fonts = 2; Probe = 'MapleMono-NF-KR[wght].ttf'
           Asset = 'subframe7536/maple-font/releases/download/v[\d.]+/MapleMono-NF-KR-VF\.zip' }
        @{ Name = 'MonoplexCJKNerd'; Fonts = 16; Probe = 'MonoplexCJKNerdFont-Regular.ttf'
           Asset = 'y-kim/monoplex/releases/download/monoplex-cjk-nerd-font-([\d.]+)/MonoplexCJKNerdFont_v\1\.zip' }
        @{ Name = 'IosevkaFixed'; Fonts = 4; Probe = 'IosevkaFixed-Regular.ttf'
           Asset = 'be5invis/Iosevka/releases/download/v([\d.]+)/PkgTTF-IosevkaFixed-\1\.zip' }
        @{ Name = 'IntelOneMono'; Fonts = 8; Probe = 'IntelOneMono-Regular.ttf'
           Asset = 'intel/intel-one-mono/releases/download/V[\d.]+/intel-one-mono-ttf\.zip' }
        @{ Name = 'Camelana'; Fonts = 4; Probe = 'Camelana-Regular.ttf'
           Asset = 'ericfortis/camelana/archive/refs/tags/v[\d.]+\.zip' }
        @{ Name = 'LucioleMono'; Fonts = 4; Probe = 'LucioleMono-Regular.ttf'
           Asset = 'scriptor-pro/luciole-mono/archive/[a-f0-9]{40}\.zip' }
        @{ Name = 'AtkinsonHyperlegibleMono'; Fonts = 14; Probe = 'AtkinsonHyperlegibleMono-Regular.otf'
           Asset = 'googlefonts/atkinson-hyperlegible-next-mono/archive/[a-f0-9]{40}\.zip' }
    ) {
        # Older Monoplex releases used different names but installed competing glyphs.
        $pattern = if ($Name -eq 'MonoplexCJKNerd') { 'Monoplex*' } else { $Name }
        $packs = @($_FontInstallInternal.Packs | Where-Object Name -like $pattern)
        $packs.Count | Should -Be 1
        $pack = $packs[0]
        $pack.Name | Should -Be $Name
        $pack.Kind | Should -Be 'Zip'
        $pack.Extended | Should -BeFalse
        $pack.Fonts | Should -Be $Fonts
        $pack.Bytes | Should -BeGreaterThan 0
        $pack.Probe | Should -Be $Probe
        $pack.Url | Should -Match ('^https://github\.com/' + $Asset + '$')
    }

    It 'matches ten expected styles per Sarasa family and rejects other variants' {
        $styles = @(
            'ExtraLight', 'ExtraLightItalic', 'Light', 'LightItalic', 'Regular',
            'Italic', 'SemiBold', 'SemiBoldItalic', 'Bold', 'BoldItalic'
        )

        foreach ($pack in @($_FontInstallInternal.Packs | Where-Object Name -like 'Sarasa*')) {
            @($styles | Where-Object { "$($pack.Name)-$_.ttf" -match $pack.Include }).Count | Should -Be 10
            "SarasaGothicJ-Regular.ttf" -match $pack.Include | Should -BeFalse
            "SarasaMonoSC-Regular.ttf" -match $pack.Include | Should -BeFalse
        }
    }

    It 'matches the sixteen Monoplex CJK Nerd styles and rejects non-TTF entries' {
        $pack = $_FontInstallInternal.Packs | Where-Object Name -eq 'MonoplexCJKNerd'
        # Real archive members. The Regular weight's italic is named
        # 'MonoplexCJKNerdFont-Italic.ttf' upstream, not '-RegularItalic.ttf',
        # so list the sixteen actual filenames rather than deriving them.
        $styles = @(
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-Thin.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-ExtraLight.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-Light.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-Regular.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-Text.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-Medium.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-SemiBold.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-Bold.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-ThinItalic.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-ExtraLightItalic.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-LightItalic.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-Italic.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-TextItalic.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-MediumItalic.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-SemiBoldItalic.ttf'
            'MonoplexCJKNerdFont/MonoplexCJKNerdFont-BoldItalic.ttf'
        )
        @($styles | Where-Object { $_ -match $pack.Include }).Count | Should -Be 16

        # The archive also ships a LICENSE.md next to the fonts; it must not install.
        'MonoplexCJKNerdFont/LICENSE.md' -match $pack.Include | Should -BeFalse
        # A sibling release's fonts live in their own directory and must be excluded.
        'MonoplexCJKNerdFontPropo/MonoplexCJKNerdFontPropo-Regular.ttf' -match $pack.Include | Should -BeFalse
    }

    It 'matches only the four Normal-width Iosevka Fixed styles' {
        $pack = $_FontInstallInternal.Packs | Where-Object Name -eq 'IosevkaFixed'
        # Real archive members at the zip root (verified against the v34.9.0
        # central directory: 54 root-level entries, no ttf/ prefix).
        $styles = @(
            'IosevkaFixed-Regular.ttf'
            'IosevkaFixed-Bold.ttf'
            'IosevkaFixed-Italic.ttf'
            'IosevkaFixed-BoldItalic.ttf'
        )
        @($styles | Where-Object { $_ -match $pack.Include }).Count | Should -Be 4
        $pack.Probe -match $pack.Include | Should -BeTrue

        # Normal width only: Extended companions must not install.
        'IosevkaFixed-Extended.ttf' -match $pack.Include | Should -BeFalse
        'IosevkaFixed-ExtendedBold.ttf' -match $pack.Include | Should -BeFalse
        # Italic slope only: Oblique variants must not install.
        'IosevkaFixed-Oblique.ttf' -match $pack.Include | Should -BeFalse
        'IosevkaFixed-BoldOblique.ttf' -match $pack.Include | Should -BeFalse
        # Other weights in the same asset must not install.
        'IosevkaFixed-Light.ttf' -match $pack.Include | Should -BeFalse
        'IosevkaFixed-MediumItalic.ttf' -match $pack.Include | Should -BeFalse
        # Sibling sub-packages live in their own assets and must be excluded.
        'IosevkaFixedSlab-Regular.ttf' -match $pack.Include | Should -BeFalse
        'IosevkaTerm-Regular.ttf' -match $pack.Include | Should -BeFalse
        'IosevkaFixedSS09-Regular.ttf' -match $pack.Include | Should -BeFalse
        'IosevkaAile-Regular.ttf' -match $pack.Include | Should -BeFalse
        'IosevkaEtoile-Regular.ttf' -match $pack.Include | Should -BeFalse
    }

    It 'selects only the four Iosevka Fixed fonts from a synthesized archive' {
        Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
        $pack = $_FontInstallInternal.Packs | Where-Object Name -eq 'IosevkaFixed'
        $source = Join-Path $TestDrive 'iosevka-source'
        $archive = Join-Path $TestDrive 'iosevka-fixed.zip'
        New-Item -ItemType Directory -Path $source | Out-Null
        $members = @(
            'IosevkaFixed-Regular.ttf'
            'IosevkaFixed-Bold.ttf'
            'IosevkaFixed-Italic.ttf'
            'IosevkaFixed-BoldItalic.ttf'
            'IosevkaFixed-Extended.ttf'
            'IosevkaFixed-Oblique.ttf'
        )
        foreach ($member in $members) {
            Set-Content -LiteralPath (Join-Path $source $member) -Value 'stub'
        }
        Compress-Archive -Path (Join-Path $source '*') -DestinationPath $archive -Force

        $zip = [System.IO.Compression.ZipFile]::OpenRead($archive)
        try {
            $selected = @($zip.Entries | Where-Object {
                $_.Name -and $_.FullName -notlike '*__MACOSX*' -and $_.Name -notlike '._*' -and $_.FullName -match $pack.Include
            } | ForEach-Object { $_.FullName } | Sort-Object -Unique)
            $selected.Count | Should -Be 4
            $selected | Should -Contain 'IosevkaFixed-Regular.ttf'
            $selected | Should -Contain 'IosevkaFixed-Bold.ttf'
            $selected | Should -Contain 'IosevkaFixed-Italic.ttf'
            $selected | Should -Contain 'IosevkaFixed-BoldItalic.ttf'
        } finally {
            $zip.Dispose()
        }
    }

    It 'matches only the eight TTFs under the V1.5.0 Intel One Mono folder' {
        $pack = $_FontInstallInternal.Packs | Where-Object Name -eq 'IntelOneMono'
        # Real archive members (verified against the V1.5.0 central directory:
        # eight files under intel-one-mono-ttf/; V1.4.0 used ttf/).
        $styles = @(
            'intel-one-mono-ttf/IntelOneMono-Light.ttf'
            'intel-one-mono-ttf/IntelOneMono-LightItalic.ttf'
            'intel-one-mono-ttf/IntelOneMono-Regular.ttf'
            'intel-one-mono-ttf/IntelOneMono-Italic.ttf'
            'intel-one-mono-ttf/IntelOneMono-Medium.ttf'
            'intel-one-mono-ttf/IntelOneMono-MediumItalic.ttf'
            'intel-one-mono-ttf/IntelOneMono-Bold.ttf'
            'intel-one-mono-ttf/IntelOneMono-BoldItalic.ttf'
        )
        @($styles | Where-Object { $_ -match $pack.Include }).Count | Should -Be 8
        # The retired V1.4.0 layout must not match, so a stale pin fails loudly.
        'ttf/IntelOneMono-Regular.ttf' -match $pack.Include | Should -BeFalse
    }

    It 'matches only the four v2 Camelana fonts inside the source archive' {
        $pack = $_FontInstallInternal.Packs | Where-Object Name -eq 'Camelana'
        # Real archive members (verified against the v2.6 zip: the tag root is
        # camelana-2.6/ and the fonts sit in v2_camelana/).
        $styles = @(
            'camelana-2.6/v2_camelana/Camelana-Regular.ttf'
            'camelana-2.6/v2_camelana/Camelana-Italic.ttf'
            'camelana-2.6/v2_camelana/Camelana-SemiBold.ttf'
            'camelana-2.6/v2_camelana/Camelana-SemiBoldItalic.ttf'
        )
        @($styles | Where-Object { $_ -match $pack.Include }).Count | Should -Be 4
        # The Verdana-derived v1 fonts ship in the same archive and must not install.
        'camelana-2.6/v1_verdanacamel/VerdanaCamel.ttf' -match $pack.Include | Should -BeFalse
        'camelana-2.6/v1_verdanacamel/Verdana Camel Bold.ttf' -match $pack.Include | Should -BeFalse
    }

    It 'matches only the four Luciole Mono weights and not the proportional originals' {
        $pack = $_FontInstallInternal.Packs | Where-Object Name -eq 'LucioleMono'
        # Real archive members (verified against the pinned commit zip: the root
        # is luciole-mono-<sha>/ and the fonts sit in dist/).
        $root = 'luciole-mono-512adfb2f48a622e1f4bc60232d93486e3c29ceb'
        $styles = @(
            "$root/dist/LucioleMono-Regular.ttf"
            "$root/dist/LucioleMono-Bold.ttf"
            "$root/dist/LucioleMono-Italic.ttf"
            "$root/dist/LucioleMono-BoldItalic.ttf"
        )
        @($styles | Where-Object { $_ -match $pack.Include }).Count | Should -Be 4
        # The proportional Luciole originals ship in the same archive and must not install.
        "$root/sources/luciole/Luciole_Regular.ttf" -match $pack.Include | Should -BeFalse
        "$root/sources/luciole/Luciole_Bold.ttf" -match $pack.Include | Should -BeFalse
    }

    It 'matches only the fourteen static OTF styles and not variable or TTF builds' {
        $pack = $_FontInstallInternal.Packs | Where-Object Name -eq 'AtkinsonHyperlegibleMono'
        # Real archive members (verified against the pinned commit zip: the root
        # is atkinson-hyperlegible-next-mono-<sha>/ and the static OTFs sit in fonts/otf/).
        $root = 'atkinson-hyperlegible-next-mono-154d50362016cc3e873eb21d242cd0772384c8f9'
        $styles = @(
            'AtkinsonHyperlegibleMono-ExtraLight.otf'
            'AtkinsonHyperlegibleMono-ExtraLightItalic.otf'
            'AtkinsonHyperlegibleMono-Light.otf'
            'AtkinsonHyperlegibleMono-LightItalic.otf'
            'AtkinsonHyperlegibleMono-Regular.otf'
            'AtkinsonHyperlegibleMono-Italic.otf'
            'AtkinsonHyperlegibleMono-Medium.otf'
            'AtkinsonHyperlegibleMono-MediumItalic.otf'
            'AtkinsonHyperlegibleMono-SemiBold.otf'
            'AtkinsonHyperlegibleMono-SemiBoldItalic.otf'
            'AtkinsonHyperlegibleMono-Bold.otf'
            'AtkinsonHyperlegibleMono-BoldItalic.otf'
            'AtkinsonHyperlegibleMono-ExtraBold.otf'
            'AtkinsonHyperlegibleMono-ExtraBoldItalic.otf'
        ) | ForEach-Object { "$root/fonts/otf/$_" }
        @($styles | Where-Object { $_ -match $pack.Include }).Count | Should -Be 14
        # The variable build defaults to ExtraLight (legacy family "Atkinson Hyperlegible
        # Mono ExtraLight") and the TTF set must not install alongside the OTF set.
        "$root/fonts/variable/AtkinsonHyperlegibleMono[wght].ttf" -match $pack.Include | Should -BeFalse
        "$root/fonts/variable/AtkinsonHyperlegibleMono-Italic[wght].ttf" -match $pack.Include | Should -BeFalse
        "$root/fonts/ttf/AtkinsonHyperlegibleMono-Regular.ttf" -match $pack.Include | Should -BeFalse
        "$root/fonts/webfonts/AtkinsonHyperlegibleMono-Regular.woff2" -match $pack.Include | Should -BeFalse
    }
}
