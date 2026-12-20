Describe 'Convert-JpgToJxl' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$null, [ref]$errors)
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }
        foreach ($name in 'Invoke-ImageConversion', 'Convert-JpgToJxl') {
            $definition = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
            }, $true)
            . ([scriptblock]::Create($definition.Extent.Text))
        }

        function magick.exe {
            param($sourceFile, $outputFile)
            $script:called = $true
            Set-Variable -Scope 1 -Name LASTEXITCODE -Value 0
            [IO.File]::WriteAllText($outputFile, 'converted')
        }
    }

    BeforeEach {
        $script:called = $false
        $source = Join-Path $TestDrive 'photo[1].jpg'
        $destination = Join-Path $TestDrive 'photo[1].jxl'
        [IO.File]::WriteAllText($source, 'original')
        Mock Start-Job {
            $script:jobResult = & $ScriptBlock @ArgumentList
            return @()
        }
    }

    It 'leaves files untouched under WhatIf' {
        Convert-JpgToJxl -Path $TestDrive -WhatIf
        $script:called | Should -BeFalse
        [IO.File]::ReadAllText($source) | Should -BeExactly 'original'
        [IO.File]::Exists($destination) | Should -BeFalse
        Should -Invoke Start-Job -Times 0 -Exactly
    }

    It 'converts a literal filename and preserves wildcard matches' {
        $neighbor = Join-Path $TestDrive 'photo1.jpg'
        [IO.File]::WriteAllText($neighbor, 'neighbor')
        Mock Get-ChildItem {}
        Mock Get-ChildItem { Get-Item -LiteralPath $source } -ParameterFilter { $Filter -eq '*.jpg' }
        Convert-JpgToJxl -Path $TestDrive
        [IO.File]::ReadAllText($destination) | Should -BeExactly 'converted'
        [IO.File]::Exists($source) | Should -BeFalse
        [IO.File]::ReadAllText($neighbor) | Should -BeExactly 'neighbor'
    }
}
