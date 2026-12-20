Describe 'Save-Download' {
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
                $node.Name -eq 'Save-Download'
        }, $true)
        if (-not $functionAst) { throw 'Could not load Save-Download from the profile.' }
        . ([scriptblock]::Create($functionAst.Extent.Text))

        function New-FakeWebResponse {
            param(
                [type]$ResponseType = [Microsoft.PowerShell.Commands.WebResponseObject],
                [hashtable]$Headers = @{},
                [byte[]]$RawBytes = [byte[]]@(),
                [object]$Content = $null,
                [long]$RawContentLength = -1
            )
            $obj = [System.Runtime.Serialization.FormatterServices]::GetUninitializedObject($ResponseType)
            $baseType = [Microsoft.PowerShell.Commands.WebResponseObject]
            $ms = [System.IO.MemoryStream]::new($RawBytes)
            $baseType.GetField('_rawContentStream', 'NonPublic,Instance').SetValue($obj, $ms)
            if ($ResponseType -eq $baseType) {
                $baseType.GetField('<Content>k__BackingField', 'NonPublic,Instance').SetValue($obj, [byte[]]$Content)
            }
            else {
                $ResponseType.GetField('<Content>k__BackingField', 'NonPublic,Instance').SetValue($obj, [string]$Content)
            }
            $dict = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
            foreach ($k in $Headers.Keys) { $dict[$k] = [string]$Headers[$k] }
            $obj | Add-Member -MemberType NoteProperty -Name Headers -Value $dict -Force
            $obj | Add-Member -MemberType NoteProperty -Name RawContentLength -Value $RawContentLength -Force
            return $obj
        }
    }

    BeforeEach {
        $script:outDir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
    }

    It 'saves binary content when RawContentLength is chunked (-1) or mismatched without leaking output' {
        $bytes = [byte[]]@(0x00, 0x01, 0x02, 0xFE, 0xFF)
        $response = New-FakeWebResponse `
            -Headers @{ 'content-disposition' = 'attachment; filename="chunked.bin"' } `
            -RawBytes $bytes `
            -Content $bytes `
            -RawContentLength -1

        $output = @($response | Save-Download -Directory $script:outDir)

        $output.Count | Should -Be 0
        $savedPath = Join-Path $script:outDir 'chunked.bin'
        Test-Path -LiteralPath $savedPath | Should -BeTrue
        $actual = [IO.File]::ReadAllBytes($savedPath)
        [Convert]::ToBase64String($actual) | Should -BeExactly ([Convert]::ToBase64String($bytes))

        $mismatchDir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $mismatch = New-FakeWebResponse `
            -Headers @{ 'Content-Disposition' = 'attachment; filename="gzipped.bin"' } `
            -RawBytes $bytes `
            -Content $bytes `
            -RawContentLength 2

        $mismatch | Save-Download -Directory $mismatchDir

        $actualMismatch = [IO.File]::ReadAllBytes((Join-Path $mismatchDir 'gzipped.bin'))
        [Convert]::ToBase64String($actualMismatch) | Should -BeExactly ([Convert]::ToBase64String($bytes))
    }

    It 'saves text BasicHtmlWebResponseObject without throwing' {
        $text = 'hello-' + [char]0x00E9
        $rawBytes = [Text.Encoding]::UTF8.GetBytes($text)
        $response = New-FakeWebResponse `
            -ResponseType ([Microsoft.PowerShell.Commands.BasicHtmlWebResponseObject]) `
            -Headers @{ 'Content-Disposition' = 'attachment; filename="hello.txt"' } `
            -RawBytes $rawBytes `
            -Content $text `
            -RawContentLength $rawBytes.Length

        $response | Save-Download -Directory $script:outDir

        $savedPath = Join-Path $script:outDir 'hello.txt'
        Test-Path -LiteralPath $savedPath | Should -BeTrue
        ([IO.File]::ReadAllText($savedPath) -ceq $text) | Should -BeTrue
    }

    It 'resolves relative Directory against PowerShell PWD instead of Environment CurrentDirectory' {
        $targetDir = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path $targetDir -Force
        $bytes = [Text.Encoding]::ASCII.GetBytes('pwd-check')
        $response = New-FakeWebResponse `
            -Headers @{ 'Content-Disposition' = 'attachment; filename="rel.txt"' } `
            -RawBytes $bytes `
            -Content $bytes `
            -RawContentLength $bytes.Length

        Push-Location -LiteralPath $targetDir
        try {
            $response | Save-Download -Directory '.'
        }
        finally {
            Pop-Location
        }

        Test-Path -LiteralPath (Join-Path $targetDir 'rel.txt') | Should -BeTrue
        [IO.File]::ReadAllText((Join-Path $targetDir 'rel.txt')) | Should -BeExactly 'pwd-check'
    }

    It 'strips path traversal segments and rejects invalid filenames' {
        $parent = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $child = Join-Path $parent 'sub'
        $bytes = [byte[]]@(1, 2, 3)
        $traversal = New-FakeWebResponse `
            -Headers @{ 'Content-Disposition' = 'attachment; filename="../../evil.bin"' } `
            -RawBytes $bytes `
            -Content $bytes `
            -RawContentLength 3

        $traversal | Save-Download -Directory $child

        Test-Path -LiteralPath (Join-Path $child 'evil.bin') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $parent 'evil.bin') | Should -BeFalse

        $dotdot = New-FakeWebResponse `
            -Headers @{ 'Content-Disposition' = 'attachment; filename=".."' } `
            -RawBytes $bytes `
            -Content $bytes `
            -RawContentLength 3

        { $dotdot | Save-Download -Directory $child } | Should -Throw '*Cannot determine filename*'
    }

    It 'saves multiple piped responses' {
        $b1 = [Text.Encoding]::ASCII.GetBytes('first')
        $b2 = [Text.Encoding]::ASCII.GetBytes('second')
        $r1 = New-FakeWebResponse `
            -Headers @{ 'Content-Disposition' = 'attachment; filename="one.txt"' } `
            -RawBytes $b1 `
            -Content $b1 `
            -RawContentLength $b1.Length
        $r2 = New-FakeWebResponse `
            -Headers @{ 'Content-Disposition' = 'attachment; filename="two.txt"' } `
            -RawBytes $b2 `
            -Content $b2 `
            -RawContentLength $b2.Length

        @($r1, $r2) | Save-Download -Directory $script:outDir

        [IO.File]::ReadAllText((Join-Path $script:outDir 'one.txt')) | Should -BeExactly 'first'
        [IO.File]::ReadAllText((Join-Path $script:outDir 'two.txt')) | Should -BeExactly 'second'
    }

    It 'respects WhatIf without creating directory or file' {
        $bytes = [byte[]]@(9, 8, 7)
        $response = New-FakeWebResponse `
            -Headers @{ 'Content-Disposition' = 'attachment; filename="skip.bin"' } `
            -RawBytes $bytes `
            -Content $bytes `
            -RawContentLength 3

        $response | Save-Download -Directory $script:outDir -WhatIf

        Test-Path -LiteralPath $script:outDir | Should -BeFalse
    }
}
