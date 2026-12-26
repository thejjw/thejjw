# Keep complete provider data, including weekly and unknown quota windows.
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($env:ZAI_API_KEY)) { throw 'ZAI_API_KEY is not set.' }
$headers = @{ Authorization = $env:ZAI_API_KEY; Accept = 'application/json' }
$base = 'https://api.z.ai/api/monitor/usage'
$now = Get-Date
$start = $now.AddDays(-1).ToString('yyyy-MM-dd HH:00:00')
$end = $now.ToString('yyyy-MM-dd HH:59:59')
$query = "?startTime=$([uri]::EscapeDataString($start))&endTime=$([uri]::EscapeDataString($end))"

# A failed history query should not hide quota data from the other endpoints.
$result = [ordered]@{}
$failed = @()
foreach ($path in 'model-usage', 'tool-usage', 'quota/limit') {
    $uri = "$base/$path"
    if ($path -ne 'quota/limit') { $uri += $query }
    try {
        $response = Invoke-RestMethod -Uri $uri -Headers $headers -TimeoutSec 20 -MaximumRedirection 0
        if ($null -eq $response -or $response.success -eq $false) { throw 'Unsuccessful response.' }
        $data = if ($null -ne $response.data) { $response.data } else { $response }
        if ($path -eq 'quota/limit' -and $null -eq $data.limits) { throw 'Missing quota limits.' }
        $result[$path] = $data
    } catch {
        $failed += $path
        Write-Warning "$path failed. $($_.Exception.Message)"
    }
}
$result | ConvertTo-Json -Depth 32
if ($failed) { throw "Unavailable endpoints: $($failed -join ', ')" }
