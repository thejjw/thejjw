# Usage API drift: `Get-*Usage` vs live provider responses

**Status:** findings + plan, no code changed
**Captured:** 2026-11-11T09:19Z from a Linux host against the live APIs
**Scope:** `Get-ZaiUsage`, `Get-KimiUsage`, `Get-MinimaxUsage`, `Get-DeepseekUsage`
**Out of scope:** `Get-QwenUsage`, `Get-AgyUsage` (not under review), any non-usage function

This document records where the Windows PowerShell profile's usage queries no
longer match what the providers actually return, and lays out the fix and the
end-to-end test plan. Nothing here has been executed against PowerShell: the
capture host has no `pwsh`, so every proposed patch is unverified by design and
must be validated on Windows before merge.

## TL;DR

| Provider | Finding | Severity | Fix |
|---|---|---|---|
| Z.AI | HTTP 200 + `success:false` renders zeros instead of an error | **High** | envelope guard in `UnwrapZaiData` |
| Z.AI | `unit` map ignores `number`, so the 5h window prints `5 h` and weekly prints `unit6` | Medium | label from `unit` **and** `number` |
| Z.AI | `usageDetails` per-tool counters never read | Low | optional sub-line |
| Kimi | newer `usages` block (`used_ratio` + `reset_time`) ignored | Medium | prefer `usages`, keep fallbacks |
| Kimi | 5h window labelled `300 min` | Low | format duration to `5h` |
| Kimi | `[DateTimeOffset]::TryParse([string]…)` drops the offset on some cultures | Medium | explicit converter |
| MiniMax | burn-rate flag silently disabled when `total_count = 0` | Low | state `n/a` explicitly |
| MiniMax | no `-TimeoutSec` | Low | add |
| DeepSeek | zero-balance check sums USD and CNY | Low | per-currency check |
| DeepSeek | pricing table has no "verified as of" marker | Medium | dated constant + warning |
| All four | read `$env:` directly, bypassing `GetAiApiKey` | Low | use the shared resolver |
| All four | `{0:N2}` is culture-sensitive | Low | invariant culture |

Severity is about user-visible wrongness: "High" means a failure is presented as
healthy data, which is the one class of bug that can mislead for weeks.

## How the evidence was captured

Captured with a stdlib-only probe on Linux, writing raw bodies to disk:

- `py/aiusage/tests/fixtures/zai_quota-limit.json`
- `py/aiusage/tests/fixtures/zai_model-usage.json`
- `py/aiusage/tests/fixtures/zai_tool-usage.json`
- `py/aiusage/tests/fixtures/kimi_usages.json`
- `py/aiusage/tests/fixtures/minimax_token_plan.json`
- `py/aiusage/tests/fixtures/deepseek_balance.json`

None of these contain credentials. They are the reference payloads for both the
Python tests and (proposed) the Pester tests, so the two implementations cannot
silently drift apart.

To re-capture on Windows and confirm nothing has moved since:

```powershell
$out = Join-Path $env:TEMP 'usage-capture'
New-Item -ItemType Directory -Force $out | Out-Null

Invoke-RestMethod 'https://api.z.ai/api/monitor/usage/quota/limit' `
    -Headers @{ Authorization = $env:ZAI_API_KEY } |
    ConvertTo-Json -Depth 10 | Set-Content "$out\zai_quota-limit.json"

Invoke-RestMethod 'https://api.kimi.com/coding/v1/usages' `
    -Headers @{ Authorization = "Bearer $env:KIMI_CODE_PLAN_API_KEY"; Accept = 'application/json' } |
    ConvertTo-Json -Depth 10 | Set-Content "$out\kimi_usages.json"

Invoke-RestMethod 'https://www.minimax.io/v1/token_plan/remains' `
    -Headers @{ Authorization = "Bearer $env:MINIMAX_API_KEY"; 'Content-Type' = 'application/json' } |
    ConvertTo-Json -Depth 10 | Set-Content "$out\minimax_token_plan.json"

Invoke-RestMethod 'https://api.deepseek.com/user/balance' `
    -Headers @{ Authorization = "Bearer $env:DEEPSEEK_API_KEY"; Accept = 'application/json' } |
    ConvertTo-Json -Depth 10 | Set-Content "$out\deepseek_balance.json"

Get-ChildItem $out | Select-Object Name, Length
```

Diff those against the fixtures above. If a diff appears, the fixture is the
stale side and the plan's field expectations need revisiting first.

## Z.AI

### Observed

`GET https://api.z.ai/api/monitor/usage/quota/limit` returned, in full:

```json
{"code":200,"msg":"Operation successful","data":{"limits":[
  {"type":"TIME_LIMIT","unit":5,"number":1,"usage":4000,"currentValue":0,"remaining":4000,
   "percentage":0,"nextResetTime":1795599764998,
   "usageDetails":[{"modelCode":"search-prime","usage":0},
                   {"modelCode":"web-reader","usage":0},
                   {"modelCode":"zread","usage":0}]},
  {"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":0}
],"level":"max"},"success":true}
```

Two facts matter: the plan exposes **two** limits (monthly tools, 5h tokens — no
weekly limit at all), and the 5h token limit carries **no** `nextResetTime`.

An unauthenticated call returns HTTP **200** with
`{"code":1001,"msg":"…","success":false}` — no `data`, no error status.

### What the profile does

- `UnwrapZaiData` (line 733-738) returns `$Response.data` when present, otherwise
  the whole envelope, and never inspects `code`/`success`. Call sites at
  13185-13187.
- `Invoke-Zai-Internal` (13150-13158) catches exceptions and returns `$null`; a
  `success:false` body raises nothing, so the quota section prints `(no data)`
  and the model table prints an all-zero series.
- Reset column (13260-13272): uses `nextResetTime` when present, else falls back
  to `"$number $unitName (window)"`.
- Unit map (13264-13268): `3 → h`, `5 → mo`, `default → unitN`.

### Delta

1. Auth/limit failures are indistinguishable from "healthy but idle". This is the
   high-severity item: a revoked key looks like zero usage.
2. `TOKENS_LIMIT` renders as `5 h (window)` — technically the right window, but
   the wording says "window", not "resets in / no reset reported", and the reader
   cannot tell whether the reset is unknown or just unlabelled.
3. A weekly limit (`unit:6`) would render `unit6 (window)`; the code has no branch
   for it because the author's plan did not expose one.
4. `usageDetails` is ignored, so per-tool counters require the separate
   `tool-usage` call, which returned all zeros on this account.

### Fix

```powershell
function UnwrapZaiData {
    param([object]$Response)
    if ($null -eq $Response) { return $null }

    # HTTP 200 + success:false is the documented failure mode for auth and rate
    # limits. Surface it; rendering it as zero usage is actively misleading.
    $hasCode = $null -ne $Response.PSObject.Properties['code']
    $code    = if ($hasCode) { [string]$Response.code } else { $null }
    $ok      = if ($null -ne $Response.PSObject.Properties['success']) { $Response.success } else { $true }
    if ($ok -eq $false -or ($hasCode -and $code -notin @('200', '0'))) {
        $msg = if ($null -ne $Response.PSObject.Properties['msg']) { [string]$Response.msg } else { 'request rejected' }
        throw "Z.AI API error (code $code): $msg"
    }

    if ($null -ne $Response.PSObject.Properties['data'] -and $null -ne $Response.data) { return $Response.data }
    return $Response
}
```

Label the window from both fields:

```powershell
function Get-ZaiWindowLabel {
    param([int]$Unit, [int]$Number)
    switch ($Unit) {
        3 { return ('{0}h' -f $Number) }   # rolling hours, e.g. 5h token window
        5 { return ('{0}mo' -f $Number) }  # months
        6 { return ('{0}w' -f $Number) }   # weeks
        default { return ('unit{0}' -f $Unit) }
    }
}
```

When `nextResetTime` is absent, keep the window text but make the absence
explicit: `5h rolling (reset not reported)` rather than `5 h (window)`.

Optional: when `usageDetails` exists, append one indented line per tool.

## Kimi

### Observed

`GET https://api.kimi.com/coding/v1/usages` returned three overlapping views:

```json
{"usage":{"limit":"100","remaining":"100","resetTime":"2026-11-13T00:32:09.619778Z"},
 "limits":[{"window":{"duration":300,"timeUnit":"TIME_UNIT_MINUTE"},
            "detail":{"limit":"100","remaining":"100",
                      "resetTime":"2026-11-11T12:32:09.619778Z"}}],
 "usages":{"limit_5h":{"used_ratio":0,"reset_time":"2026-11-11T12:32:09Z"},
           "limit_7d":{"used_ratio":0.0006,"reset_time":"2026-11-13T00:32:09Z"}}}
```

`usages` is the cleanest view: the ratio is precomputed and the reset is a plain
UTC timestamp. `usage` is the weekly bucket (limit 100, remaining 100). The
`limits[]` entry is the same 5h window with `duration: 300`, `MINUTE`.

### What the profile does

- Reads `$resp.usage` (13596-13598) and iterates `$resp.limits` (13600-13640).
- `grep` confirms `usages` is never referenced.
- Window label (13619-13624) maps `TIME_UNIT_MINUTE → min`, so the 5h window is
  titled `300 min`.
- Reset parsing (13658-13695): tries `reset_at|resetAt|reset_time|resetTime`,
  casts to `[string]`, then `[DateTimeOffset]::TryParse`.

### Delta

1. The authoritative ratio block is ignored. Today's numbers still come out right
   by subtraction (`100 - 100 = 0` used), so this is silent rather than wrong —
   until a plan reports `limit` without `remaining` (or vice versa), at which
   point the fallback arithmetic has nothing to work with.
2. `300 min` is correct but unreadable next to other providers' `5h`.
3. `[string]` casting of an ISO timestamp is culture-sensitive. On a host with a
   non-invariant culture, `2026-11-11T12:32:09.619778Z` can parse without the
   offset, shifting the rendered reset by the UTC delta. Also, if
   `Invoke-RestMethod` has already materialised `resetTime` as a `DateTime`, the
   cast emits a culture-formatted string with the offset dropped.

### Fix

Prefer `usages`, keep the existing paths as fallbacks:

```powershell
$usages = if ($null -ne $resp.PSObject.Properties['usages']) { $resp.usages } else { $null }
if ($usages -and ($usages.limit_5h -or $usages.limit_7d)) {
    foreach ($pair in @(
        @{ Key = 'limit_5h'; Label = '5h' },
        @{ Key = 'limit_7d'; Label = 'Weekly' }
    )) {
        $block = $usages.($pair.Key)
        if (-not $block) { continue }
        $ratio = if ($null -ne $block.used_ratio) { 100 * [double]$block.used_ratio } else { $null }
        $reset = ConvertTo-ResetTime $block.reset_time
        # emit row: used percent from $ratio, reset from $reset
    }
} else {
    # existing usage + limits path
}
```

A shared converter removes the cast trap for every provider:

```powershell
function ConvertTo-ResetTime {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [DateTimeOffset]) { return $Value.ToLocalTime() }
    if ($Value -is [DateTime]) { return ([DateTimeOffset]$Value).ToLocalTime() }
    if ($Value -is [long] -or $Value -is [int]) {
        $n = [long]$Value
        # Values above 1e11 are epoch milliseconds; smaller ones are seconds.
        $ms = if ($n -gt 100000000000) { $n } else { $n * 1000 }
        return [DateTimeOffset]::FromUnixTimeMilliseconds($ms).ToLocalTime()
    }
    $parsed = [DateTimeOffset]::MinValue
    $styles = [Globalization.DateTimeStyles]::AssumeUniversal
    if ([DateTimeOffset]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed.ToLocalTime()
    }
    return $null
}
```

Duration formatting: `300` + `MINUTE` should render `5h` when the minutes divide
evenly by 60, otherwise `90m`.

## MiniMax

### Observed

`GET https://www.minimax.io/v1/token_plan/remains` returned two model rows:

```json
{"model_remains":[
  {"model_name":"general","start_time":1794373200000,"end_time":1794391200000,
   "remains_time":2429190,"current_interval_total_count":0,"current_interval_usage_count":0,
   "current_weekly_total_count":0,"current_weekly_usage_count":0,
   "weekly_end_time":1794787200000,"current_interval_remaining_percent":100,
   "current_weekly_remaining_percent":99},
  {"model_name":"video","start_time":1794355200000,"end_time":1794441600000,
   "remains_time":52829190,"current_interval_total_count":3,"current_interval_usage_count":0,
   "current_weekly_total_count":21,"current_weekly_usage_count":0,
   "weekly_end_time":1794787200000,"current_interval_remaining_percent":100,
   "current_weekly_remaining_percent":100}]
}
```

Rows are named `general` and `video`, not model ids, and both carry usable epoch
millisecond bounds.

### What the profile does

- Endpoint and headers: 12975-12980. Single request, `try/catch` at 12979-12984.
- Window math: 12992-13008 (elapsed clamped to the window).
- Burn ratio: 13010-13032, gated on `current_*_total_count -gt 0`.
- Output: table 13047-13058, concerns 13060-13085.

### Delta

1. `general` reports `total_count: 0`, so `iRatio` stays `$null` and
   `INTERVAL BURN > LINEAR` can never fire for that row. On a plan whose allowance
   is counted differently, the burn warning is quietly disabled — the output
   looks complete.
2. No `-TimeoutSec`, so a stalled connection blocks on the default.
3. Model names are printed verbatim, so generic names are handled correctly —
   worth stating because the Linux port originally assumed model ids.

### Fix

- When `total_count` is 0, write `no countable quota (total=0)` into the row and
  skip burn math deliberately, instead of leaving an empty cell.
- Add `-TimeoutSec 20`.

## DeepSeek

### Observed

`GET https://api.deepseek.com/user/balance` returned:

```json
{"is_available":true,"balance_infos":[
  {"currency":"CNY","total_balance":"599.52","granted_balance":"0.00","topped_up_balance":"599.52"},
  {"currency":"USD","total_balance":"0.00","granted_balance":"0.00","topped_up_balance":"0.00"}]}
```

### What the profile does

- Request and guard: 13358-13403 (no `-TimeoutSec`, no retry, status flattened
  into the message string).
- Pricing table: 13370-13385, twelve rows, with a comment tying it to a specific
  date. Request pricing 13387-13390.
- Projections: 13438, 13455.
- Zero-balance check: 13486-13490 — `($balances.Values | Measure-Object -Sum)`,
  which adds CNY and USD.

### Delta

1. Summing across currencies mixes units. It only misfires on negative balances,
   so severity is low, but the invariant it expresses ("every balance is zero")
   should be per-currency.
2. The pricing table drives the token and request projections and has no
   staleness marker. Six months from now the numbers will be quietly wrong rather
   than obviously broken.
3. No timeout or retry; an HTTP 401 and a DNS failure produce the same shape of
   message.

### Fix

```powershell
# Compare per currency: adding CNY to USD is not a meaningful quantity.
$positive = @($balances.GetEnumerator() | Where-Object { $_.Value -gt 0 })
if ($balances.Count -gt 0 -and $positive.Count -eq 0) {
    $concerns.Add('[CRITICAL] All reported balances are zero')
}
```

Add a dated constant next to the table and warn when it ages:

```powershell
$pricingAsOf = [datetime]'2026-11-01'
if ((Get-Date) -gt $pricingAsOf.AddMonths(6)) {
    $footnotes.Add(('Pricing table last verified {0:yyyy-MM}; token estimates may be stale.' -f $pricingAsOf))
}
```

## Cross-cutting

### Key resolution

None of the four functions call `GetAiApiKey` (1959-1989), which resolves process
env → Windows Credential Manager → legacy `User` env var. They read `$env:`
directly, so a key present only in Credential Manager is invisible unless
`Load-AiApiKeysFromCS` (12051-12101, invoked at 17740) already ran during profile
load. Interactive sessions are therefore fine; a scheduled task that dot-sources
the function alone is not.

Fix: route all four through `GetAiApiKey` with the existing env default preserved
as the parameter's fallback value.

### Timeouts and retries

Only Kimi sets `-TimeoutSec` (three occurrences). `-MaximumRetryCount` /
`-RetryIntervalSec` are PowerShell 7 parameters and are **not** available in
Windows PowerShell 5.1, which this profile still targets, so retries need a small
helper rather than a switch:

```powershell
function Invoke-WithRetry {
    param([scriptblock]$Action, [int]$Attempts = 3, [int]$DelayMs = 1500)
    for ($i = 1; $i -le $Attempts; $i++) {
        try { return & $Action }
        catch {
            if ($i -eq $Attempts) { throw }
            Start-Sleep -Milliseconds ($DelayMs * $i)
        }
    }
}
```

### Number formatting

`{0:N2}` and `{0:N0}` follow the current culture; on a host using comma decimals
the tables render `0,06%`. Use explicit invariant formatting in the row builders:

```powershell
$text = $value.ToString('N2', [Globalization.CultureInfo]::InvariantCulture)
```

## Test plan

### Shared fixtures

Pester should read the same payloads the Linux implementation uses, so a schema
change breaks both suites at once:

```powershell
$fixtures = Join-Path $PSScriptRoot '..\..\py\aiusage\tests\fixtures'
```

### New test files

Modelled on `tests/Get-DeepseekUsage.Tests.ps1` (AST-extract the function body and
`$_ProfileHelpers`, mock `Invoke-RestMethod`, capture `Write-Host`/`Out-Host`):

- `tests/Get-ZaiUsage.Tests.ps1`
  - `success:false, code:1001` → terminating error mentioning the code, no table
    rows, and no zeros.
  - quota fixture → two rows, labels `1mo tools` and `5h tokens`.
  - 5h row without `nextResetTime` → reset cell says reset-not-reported, not blank.
  - `usageDetails` present → per-tool line emitted.
- `tests/Get-KimiUsage.Tests.ps1`
  - `usages` fixture → weekly 0.06% and 5h row labelled `5h`, resets present.
  - `usages` removed → falls back to `usage` + `limits` and still yields two rows.
  - `resetTime` as string, `DateTime`, epoch seconds and epoch milliseconds → same
    rendered local time.
- `tests/Get-MinimaxUsage.Tests.ps1`
  - fixture → four rows, remaining inverted (weekly `general` at 1% used).
  - `total_count = 0` → explicit `no countable quota`, no burn flag.
  - URL and `Authorization` header asserted, plus `-TimeoutSec` present.
- `tests/Get-DeepseekUsage.Tests.ps1` (extend the existing file)
  - CNY-only, USD-only and both-zero payloads for the corrected zero check.
  - stale pricing constant → warning footnote.
  - HTTP failure → single error, no partial tables.

### Running

```powershell
Invoke-Pester -Path .\WindowsPowerShell\tests -Output Detailed
```

Pester 6 is assumed (the existing suite already uses `BeforeAll`/`It` with
`-Output Detailed`).

## Windows end-to-end checklist

1. `git switch fix/usage-api-drift` on the Windows machine, then re-import the
   profile in a fresh session.
2. Re-capture the four payloads with the snippet above and diff against the
   fixtures. Confirm the drift is still present before changing code.
3. Apply the patches. Run each function with `-All` and compare against the
   captured JSON by eye: every window in the payload must appear once in the
   table, with the right label and a reset value that matches the source
   timestamp converted to local time.
4. Negative test: set `$env:ZAI_API_KEY = 'invalid'` and run `Get-ZaiUsage`.
   Expected: an error naming code 1001, and no model table. Restore the real key.
5. `Invoke-Pester -Path .\WindowsPowerShell\tests -Output Detailed` — all green.
6. Cross-check against the Linux renderer on the same account: run the Python
   tool's `report` on the machine holding the keys and confirm the same providers,
   percentages and reset instants appear. Differences in wording are fine;
   differences in numbers are not.
7. Confirm `Get-AllAiUsage` still discovers and runs all nine functions, and that
   one failing provider does not abort the rest.

## Acceptance criteria

- A rejected key produces a visible error for every provider, never a zero table.
- Every window the API reports appears exactly once, with a label that names its
  length in hours/days/months.
- A reset instant is rendered in local time when the API supplies one; when it
  does not, the output says so rather than showing a blank.
- All four functions honour a timeout, and a transient failure does not require a
  second manual run to produce output.
- The Pester suite runs offline from fixtures and passes on both Windows
  PowerShell 5.1 and PowerShell 7.

## Risks and non-goals

- `usages` on Kimi may be a beta shape. The fallback path keeps today's behaviour
  working, so a removal is a degraded output, not a crash.
- `unit:6 = weekly` for Z.AI is inferred from public documentation, not observed
  on this account. The patch should not assume a weekly limit exists.
- Retry parameters are unavailable in 5.1; the helper is the portable form.
- Non-goals: touching `Get-QwenUsage`/`Get-AgyUsage`, refreshing the DeepSeek
  price rows (only flagging staleness), and any change to the Linux `aiusage`
  tool.

## Open questions

1. Is `general` on MiniMax a pseudo-model standing for the account-wide allowance?
   Its `total_count: 0` makes the burn ratio meaningless, which suggests the
   meaningful counters live on per-model rows only.
2. Does any Z.AI plan actually return a `TOKENS_LIMIT` with `unit:6`? If none does,
   the weekly branch is defensive code and its test should say so.
3. Should the DeepSeek projections stay at all, given the price table ages? The
   alternative is balances only, which is what the Linux tool does.
4. Does `Load-AiApiKeysFromCS` run for non-interactive invocations (scheduled
   tasks, `-NoProfile`)? If not, the `GetAiApiKey` change is load-bearing rather
   than cosmetic.
