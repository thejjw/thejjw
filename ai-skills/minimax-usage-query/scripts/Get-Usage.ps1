# Return the provider response without formatting away nested quota details.
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($env:MINIMAX_CODE_API_KEY)) {
    throw 'MINIMAX_CODE_API_KEY is not set.'
}
$uri = 'https://www.minimax.io/v1/token_plan/remains'
$headers = @{ Authorization = "Bearer $env:MINIMAX_CODE_API_KEY"; Accept = 'application/json' }
$response = Invoke-RestMethod -Uri $uri -Headers $headers -TimeoutSec 20 -MaximumRedirection 0
if ($response.base_resp.status_code -or $null -eq $response.model_remains) {
    throw 'Unexpected minimax response. Check authentication and the response schema.'
}
$response | ConvertTo-Json -Depth 32
