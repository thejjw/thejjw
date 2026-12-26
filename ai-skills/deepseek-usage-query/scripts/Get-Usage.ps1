# Return the provider response without formatting away nested quota details.
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($env:DEEPSEEK_API_KEY)) {
    throw 'DEEPSEEK_API_KEY is not set.'
}
$uri = 'https://api.deepseek.com/user/balance'
$headers = @{ Authorization = "Bearer $env:DEEPSEEK_API_KEY"; Accept = 'application/json' }
$response = Invoke-RestMethod -Uri $uri -Headers $headers -TimeoutSec 20 -MaximumRedirection 0
if ($null -eq $response.is_available -or $null -eq $response.balance_infos) {
    throw 'Unexpected deepseek response. Check authentication and the response schema.'
}
$response | ConvertTo-Json -Depth 32
