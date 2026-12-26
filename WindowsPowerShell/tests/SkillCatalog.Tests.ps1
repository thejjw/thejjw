Describe 'Bundled skill scripts' {
    It 'parses all PowerShell helpers without invoking them' {
        $files = @(Get-ChildItem -Path "$PSScriptRoot\..\..\ai-skills\*\scripts\*.ps1" -File)
        $files.Count | Should -BeGreaterThan 0
        foreach ($file in $files) {
            $errors = $null
            $null = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
            if ($errors) { throw "$($file.FullName) failed to parse. $($errors -join ', ')" }
        }
    }
}
