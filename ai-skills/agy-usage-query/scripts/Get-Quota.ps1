# Request quota data separately so transport can be tested without a keyring.
param(
    [Parameter(Mandatory)][string]$AccessToken,
    [Parameter(Mandatory)][string]$Project
)
$ErrorActionPreference = 'Stop'
$headers = @{ Authorization = "Bearer $AccessToken" }
$body = @{ project = $Project } | ConvertTo-Json
$uri = 'https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary'
$response = Invoke-RestMethod -Uri $uri -Method Post -Headers $headers -Body $body `
    -ContentType 'application/json' -UserAgent 'vscode/1.X.X (Antigravity/4.3.0)' -TimeoutSec 20 -MaximumRedirection 0
if ($null -eq $response.groups) { throw 'Unexpected quota response. Missing groups.' }
$response.groups | ForEach-Object {
    if ($null -eq $_.buckets) { throw 'Unexpected quota response. Missing buckets.' }
}
$response | ConvertTo-Json -Depth 32
