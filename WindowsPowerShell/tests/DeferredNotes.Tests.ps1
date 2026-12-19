Describe 'Deferred notes' {
    BeforeAll {
        $profilePath = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($profilePath, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }

        foreach ($functionName in @('Enter-DeferredNoteScope', 'Add-DeferredNote', 'Exit-DeferredNoteScope')) {
            $functionAst = $ast.Find({
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $functionName
            }, $true)
            if (-not $functionAst) { throw "Could not load $functionName from the profile." }
            . ([scriptblock]::Create($functionAst.Extent.Text))
        }
        $script:originalNotes = $global:_DeferredNotes
    }

    AfterAll {
        $global:_DeferredNotes = $script:originalNotes
    }

    BeforeEach {
        $global:_DeferredNotes = $null
        $script:printed = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $script:printed.Add("$Object") }
    }

    It 'prints a note immediately when no scope is open' {
        Add-DeferredNote -Message 'now'

        $script:printed | Should -Be @('now')
    }

    It 'holds notes until the outermost scope exits' {
        Enter-DeferredNoteScope
        Add-DeferredNote -Message 'outer'
        Enter-DeferredNoteScope
        Add-DeferredNote -Message 'inner'
        Exit-DeferredNoteScope

        $script:printed.Count | Should -Be 0

        Exit-DeferredNoteScope

        $script:printed | Should -Contain 'Notes (2):'
        $script:printed | Should -Contain ' - outer'
        $script:printed | Should -Contain ' - inner'
        $global:_DeferredNotes.Items.Count | Should -Be 0
    }

    It 'prints nothing for a scope without notes' {
        Enter-DeferredNoteScope
        Exit-DeferredNoteScope

        $script:printed.Count | Should -Be 0
    }

    It 'drops leftovers from a run that never exited its scope' {
        $global:_DeferredNotes = @{ Depth = 0; Items = [System.Collections.Generic.List[object]]::new() }
        $global:_DeferredNotes.Items.Add([pscustomobject]@{ Message = 'stale'; Color = 'Yellow' })

        Enter-DeferredNoteScope
        Add-DeferredNote -Message 'fresh'
        Exit-DeferredNoteScope

        $script:printed | Should -Contain ' - fresh'
        $script:printed | Should -Not -Contain ' - stale'
    }

    It 'ignores an unbalanced exit' {
        { Exit-DeferredNoteScope } | Should -Not -Throw
        $script:printed.Count | Should -Be 0
    }
}
