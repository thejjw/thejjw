Describe 'Invoke-ImageConversion' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$null, [ref]$errors)
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }
        foreach ($name in 'Invoke-ImageConversion') {
            $definition = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
            }, $true)
            . ([scriptblock]::Create($definition.Extent.Text))
        }

        function magick.exe {
            param($sourceFile, $outputFile)
            $script:called = $true
            Set-Variable -Scope 1 -Name LASTEXITCODE -Value $script:exitCode
            if ($script:race) { [IO.File]::WriteAllText($destination, 'other') }
            if ($null -ne $script:outputText) { [IO.File]::WriteAllText($outputFile, $script:outputText) }
        }
    }

    BeforeEach {
        $folder = [IO.Directory]::CreateDirectory((Join-Path $TestDrive ([guid]::NewGuid().ToString()))).FullName
        $script:called = $false
        $source = Join-Path $folder 'photo[1].jpeg'
        $destination = Join-Path $folder 'photo[1].jxl'
        [IO.File]::WriteAllText($source, 'original')
        $script:exitCode = 0
        $script:outputText = 'converted'
        $script:race = $false
    }

    It 'leaves files untouched under WhatIf' {
        Invoke-ImageConversion -Source $source -WhatIf
        $script:called | Should -BeFalse
        [IO.File]::ReadAllText($source) | Should -BeExactly 'original'
        [IO.File]::Exists($destination) | Should -BeFalse
    }

    It 'keeps the original and cleans up after <failure>' -TestCases @(
        @{ failure = 'partial output'; code = 1; content = 'partial' }
        @{ failure = 'empty output'; code = 0; content = '' }
        @{ failure = 'missing output'; code = 0; content = $null }
    ) {
        param($failure, $code, $content)
        $script:exitCode = $code
        $script:outputText = $content
        (Invoke-ImageConversion -Source $source).Status | Should -Be 'Error'
        $script:called | Should -BeTrue
        [IO.File]::ReadAllText($source) | Should -BeExactly 'original'
        [IO.Directory]::GetFiles($folder).Count | Should -Be 1
    }

    It 'skips an existing destination before running ImageMagick' {
        [IO.File]::WriteAllText($destination, 'old')
        (Invoke-ImageConversion -Source $source).Status | Should -Be 'Error'
        $script:called | Should -BeFalse
        [IO.File]::ReadAllText($source) | Should -BeExactly 'original'
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'old'
    }

    It 'skips APNG before encoding even if a decoder would return only one frame' {
        $png = Join-Path $folder 'animation.png'
        # PNG signature, IHDR, then acTL: the probe must skip intervening chunks.
        [byte[]]$header = 137,80,78,71,13,10,26,10, 0,0,0,13,73,72,68,82
        [byte[]]$animation = 0,0,0,8,97,99,84,76, 0,0,0,2,0,0,0,0
        [IO.File]::WriteAllBytes($png, ($header + [byte[]]::new(17) + $animation + [byte[]]::new(4)))
        (Invoke-ImageConversion -Source $png -Optimize $true).Status | Should -Be 'Skipped'
        $script:called | Should -BeFalse
        [IO.File]::Exists($png) | Should -BeTrue
    }

    It 'preserves both files if another job publishes first' {
        $script:race = $true
        $script:outputText = 'jxl'
        (Invoke-ImageConversion -Source $source -Optimize $true).Status | Should -Be 'Error'
        [IO.File]::ReadAllText($source) | Should -BeExactly 'original'
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'other'
        [IO.Directory]::GetFiles($folder).Count | Should -Be 2
    }
}
