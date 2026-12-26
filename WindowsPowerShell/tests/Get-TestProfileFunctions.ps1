# Return only the requested top-level definitions for dot-sourcing in BeforeAll.
# Profile startup and nested functions must never run during test setup.
param(
    [Parameter(Mandatory)][string[]]$Name,
    [System.Management.Automation.Language.ScriptBlockAst]$Ast
)

if (-not $Ast) {
    $path = Join-Path $PSScriptRoot '..\Microsoft.PowerShell_profile.ps1'
    $errors = $null
    $Ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$errors)
    if ($errors) { throw "Profile contains parse errors: $($errors -join '; ')" }
}

# Index once instead of recursively visiting every statement for each name.
$functions = @{}
foreach ($statement in $Ast.EndBlock.Statements) {
    if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
        $functions[$statement.Name] = $statement
    }
}
$definitions = foreach ($key in $Name) {
    if (-not $functions.ContainsKey($key)) { throw "Missing profile function: $key" }
    $functions[$key].Extent.Text
}
[scriptblock]::Create($definitions -join "`n")
