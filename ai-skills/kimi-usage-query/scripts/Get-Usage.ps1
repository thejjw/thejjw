# Return the provider response without formatting away nested quota details.
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($env:KIMI_CODE_PLAN_API_KEY)) {
    throw 'KIMI_CODE_PLAN_API_KEY is not set.'
}
$base = $env:KIMI_CODE_BASE_URL
if (-not $base) { $base = 'https://api.kimi.com/coding/v1' }
# Restrict overrides to paths on the trusted API origin.
if ($base -cnotmatch '\Ahttps://api\.kimi\.com(/[a-zA-Z0-9._~/-]*)?\z') {
    throw 'Expected an HTTPS base URL on api.kimi.com without credentials, query or fragment.'
}
$uri = $base.TrimEnd('/') + '/usages'
$headers = @{ Authorization = "Bearer $env:KIMI_CODE_PLAN_API_KEY"; Accept = 'application/json' }
$response = Invoke-RestMethod -Uri $uri -Headers $headers -TimeoutSec 20 -MaximumRedirection 0
if (-not $response.usage -and $null -eq $response.limits -and -not $response.totalQuota) {
    throw 'Unexpected kimi response. Check authentication and the response schema.'
}
$response | ConvertTo-Json -Depth 32
