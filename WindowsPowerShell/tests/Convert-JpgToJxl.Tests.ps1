Describe 'Convert-JpgToJxl' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$null, [ref]$errors)
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }
        foreach ($name in 'Invoke-ImageConversion', 'Invoke-JxlBatchConversion', 'Convert-JpgToJxl', 'Convert-JpgToJxlCjxl') {
            $definition = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
            }, $true)
            . ([scriptblock]::Create($definition.Extent.Text))
        }

        function cjxl.exe {
            Set-Variable -Scope 1 -Name LASTEXITCODE -Value 0
            if ($args[0] -eq '--version') { return 'cjxl v0.13.0' }
            if ($script:failCjxl) {
                Set-Variable -Scope 1 -Name LASTEXITCODE -Value 1
                [IO.File]::WriteAllText($args[1], 'partial')
                return 'unsupported JPEG'
            }
            $encoded = if ($args -contains '--lossless_jpeg=1') { 'recon' } else { 'pixels' }
            [IO.File]::WriteAllText($args[1], $encoded)
        }

        # Emulate only the native command so file publication and cleanup are real.
        function magick.exe {
            Set-Variable -Scope 1 -Name LASTEXITCODE -Value 0
            if ($args[0] -eq '-list') { return $script:format }
            if ($args[0] -eq 'identify') { return $script:frames }
            $script:called = $true
            [IO.File]::WriteAllText($args[1], 'jxl')
        }
    }

    BeforeEach {
        $script:called = $false
        $script:failCjxl = $false
        $script:format = '   JXL* JXL rw+ JPEG XL'
        $script:frames = 'WEBP:1'
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([guid]::NewGuid().ToString()))).FullName
        $source = Join-Path $folder 'photo[1].jpg'
        $destination = Join-Path $folder 'photo[1].jxl'
        [IO.File]::WriteAllText($source, 'original')
        Mock Write-Host {}
    }

    It 'uses reversible JPEG mode, routes WebP to ImageMagick and logs actual savings' {
        [IO.File]::WriteAllBytes($source, [byte[]](255,216,1,2,3,4,5,6))
        [IO.File]::WriteAllText((Join-Path $folder 'still.webp'), 'original')
        Convert-JpgToJxlCjxl -Path $folder -IncludeWebP -Log -ThrottleLimit 1
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'recon'
        [IO.File]::ReadAllText((Join-Path $folder 'still.jxl')) | Should -BeExactly 'jxl'
        [IO.File]::Exists($source) | Should -BeFalse
        $log = [IO.File]::ReadAllText([IO.Directory]::GetFiles($folder, 'convert_jpegxl_cjxl_*.log')[0])
        $log | Should -Match 'Space saved: 8 B'
    }

    It 'preserves the source without fallback on <failure>' -TestCases @(
        @{ failure = 'mislabeled JPEG'; header = 0 }
        @{ failure = 'encoder failure'; header = 255 }
    ) {
        param($failure, $header)
        $script:failCjxl = $true
        $bytes = [byte[]]($header,216,1,2,3,4,5,6)
        [IO.File]::WriteAllBytes($source, $bytes)
        Convert-JpgToJxlCjxl -Path $folder -ThrottleLimit 1 -WarningAction SilentlyContinue
        [BitConverter]::ToString([IO.File]::ReadAllBytes($source)) | Should -BeExactly ([BitConverter]::ToString($bytes))
        $script:called | Should -BeFalse
        [IO.Directory]::GetFiles($folder).Count | Should -Be 1
    }

    It 'discards equal-sized results without requiring ImageMagick' {
        $script:format = 'JXL JXL r--'
        [IO.File]::WriteAllBytes($source, [byte[]](255,216,1,2,3))
        Convert-JpgToJxlCjxl -Path $folder -ThrottleLimit 1
        [IO.File]::Exists($destination) | Should -BeFalse
        [IO.File]::Exists($source) | Should -BeTrue
    }

    It 'does not start jobs, convert or create logs under WhatIf' {
        Mock Start-Job { throw 'Unexpected job' }
        Convert-JpgToJxl -Path $folder -Log -WhatIf
        $script:called | Should -BeFalse
        [IO.File]::ReadAllText($source) | Should -BeExactly 'original'
        [IO.Directory]::GetFiles($folder).Count | Should -Be 1
        Should -Invoke Start-Job -Times 0 -Exactly
    }

    It 'rejects a read-only JXL delegate before converting anything' {
        $script:format = '   JXL* JXL r-- JPEG XL'
        { Convert-JpgToJxl -Path $folder -ThrottleLimit 1 } | Should -Throw '*write support*'
        [IO.File]::ReadAllText($source) | Should -BeExactly 'original'
        $script:called | Should -BeFalse
    }

    It 'converts a literal filename sequentially without touching wildcard matches or logging by default' {
        $neighbor = Join-Path $folder 'photo1.jpg'
        [IO.File]::WriteAllText($neighbor, 'neighbor')
        [IO.File]::WriteAllText((Join-Path $folder 'photo1.jxl'), 'existing')
        Mock Start-Job { throw 'Unexpected job' }
        Convert-JpgToJxl -Path $folder -ThrottleLimit 1
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'jxl'
        [IO.File]::Exists($source) | Should -BeFalse
        [IO.File]::ReadAllText($neighbor) | Should -BeExactly 'neighbor'
        [IO.Directory]::GetFiles($folder, '*.log').Count | Should -Be 0
    }

    It 'counts only actual replacements in savings and preserves equal and larger sources' {
        $sub = [IO.Directory]::CreateDirectory((Join-Path $folder 'nested')).FullName
        [IO.File]::WriteAllText((Join-Path $sub 'equal.JPEG'), '123')
        [IO.File]::WriteAllText((Join-Path $sub 'larger.jpg'), '12')
        [IO.File]::WriteAllText((Join-Path $sub 'bad.png'), 'invalid')
        [IO.File]::WriteAllText((Join-Path $sub 'ignored.webp'), 'original')
        Convert-JpgToJxl -Path $folder -ThrottleLimit 1 -Log -WarningAction SilentlyContinue
        [IO.Directory]::GetFiles($sub, '*.jxl').Count | Should -Be 0
        [IO.Directory]::GetFiles($sub).Count | Should -Be 4
        $log = [IO.File]::ReadAllText([IO.Directory]::GetFiles($folder, 'convert_jpegxl_*.log')[0])
        $log | Should -Match 'Candidates: 4; Converted: 1; Discarded: 2; Skipped: 0; Failed: 1'
        $log | Should -Match 'Original: 8 B; Converted: 3 B'
        $log | Should -Match 'Space saved: 5 B'
    }

    It 'converts static WebP only when requested and leaves animations intact' {
        $webp = Join-Path $folder 'still.webp'
        [IO.File]::WriteAllText($webp, 'original')
        Convert-JpgToJxl -Path $folder -ThrottleLimit 1
        [IO.File]::Exists($webp) | Should -BeTrue
        Convert-JpgToJxl -Path $folder -ThrottleLimit 1 -IncludeWebP
        [IO.File]::ReadAllText((Join-Path $folder 'still.jxl')) | Should -BeExactly 'jxl'
        [IO.File]::Exists($webp) | Should -BeFalse

        $animated = Join-Path $folder 'animated.webp'
        [IO.File]::WriteAllText($animated, 'animation')
        $script:frames = @('WEBP:2', 'WEBP:2')
        Convert-JpgToJxl -Path $folder -ThrottleLimit 1 -IncludeWebP
        [IO.File]::ReadAllText($animated) | Should -BeExactly 'animation'
        [IO.File]::Exists((Join-Path $folder 'animated.jxl')) | Should -BeFalse
    }

    It 'reports retained output as extra space if deleting the source fails' {
        Mock Remove-Item { throw 'Access denied' } -ParameterFilter { $LiteralPath -eq $source }
        Convert-JpgToJxl -Path $folder -ThrottleLimit 1 -Log -WarningAction SilentlyContinue
        [IO.File]::ReadAllText($source) | Should -BeExactly 'original'
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'jxl'
        $log = [IO.File]::ReadAllText([IO.Directory]::GetFiles($folder, '*.log')[0])
        $log | Should -Match 'Failed: 1'
        $log | Should -Match 'Space saved: -3 B'
    }

    It 'applies the same size gate when draining multiple batches of background jobs' {
        # Finish the newest job first to exercise out-of-order collection.
        function Start-Job($Name, $ScriptBlock, $ArgumentList) {
            [pscustomobject]@{ Name = $Name; Result = (& $ScriptBlock @ArgumentList) }
        }
        function Wait-Job($Job) { $Job[-1] }
        function Receive-Job($Job) { $Job.Result }
        function Remove-Job($Job) {}

        [IO.File]::WriteAllText((Join-Path $folder 'small.jpeg'), 'x')
        [IO.File]::WriteAllText((Join-Path $folder 'medium.jpg'), '123')
        [IO.File]::WriteAllText((Join-Path $folder 'large.jpeg'), '12345')
        Convert-JpgToJxl -Path $folder -ThrottleLimit 2 -Log
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'jxl'
        [IO.File]::Exists($source) | Should -BeFalse
        [IO.File]::ReadAllText((Join-Path $folder 'small.jpeg')) | Should -BeExactly 'x'
        [IO.File]::ReadAllText((Join-Path $folder 'medium.jpg')) | Should -BeExactly '123'
        $log = [IO.File]::ReadAllText([IO.Directory]::GetFiles($folder, '*.log')[0])
        $log | Should -Match 'Candidates: 4; Converted: 2; Discarded: 2; Skipped: 0; Failed: 0'
        $log | Should -Match 'Space saved: 7 B'
    }
}
