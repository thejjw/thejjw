---
name: deepseek-usage-query
description: Query DeepSeek API balance and estimate remaining token budget from current pricing
metadata:
  audience: developers
  workflow: deepseek-monitoring
---

## What I do

Query the **current balance** from the DeepSeek platform. Returns JSON with balance availability and per-currency balances only; DeepSeek does **not** provide a detailed token-usage ledger from this endpoint.

Use the returned **CNY** and **USD** balances to estimate how much deepseek-flash or deepseek-v4-pro usage remains under the current pricing.

## Configuration

**API Key:**
- **Windows:** Read from the `$env:DEEPSEEK_API_KEY` environment variable. In the personal Windows setup, this is usually loaded from Windows Credential Store by the `Load-AiApiKeysFromCS` function in the PowerShell profile.
- **Linux/Mac:** Read from the `DEEPSEEK_API_KEY` environment variable.

## API Endpoint

**URL:** `https://api.deepseek.com/user/balance`

**Method:** `GET`

**Headers:**
- `Content-Type: application/json`
- `Authorization: Bearer <your-api-key>`

## Run the query

Resolve these paths from the installed skill directory. Run one command only.

- Windows PowerShell: `& .\scripts\Get-Usage.ps1`
- Linux or macOS (Bash, curl 7.76+): `bash scripts/get-usage.sh`

Never print credentials or include raw account data in the answer. Check the
exit status and JSON before summarizing. Report HTTP errors, provider errors
and unexpected fields as unavailable data. Never infer zero from missing values.

## Response

JSON with:
- `is_available`: whether the account has sufficient balance for API calls
- `balance_infos`: array of balance objects, one per currency

Each balance object includes:
- `currency`: `CNY` or `USD`
- `total_balance`: total available balance
- `granted_balance`: not-expired granted balance
- `topped_up_balance`: topped-up balance

## Practical Analysis

Use the balance values to estimate rough token and tool-request budgets with:

`estimated_tokens = balance / price_per_1M_tokens * 1,000,000`
`estimated_requests = balance / price_per_1K_requests * 1,000`

Check the [current provider pricing](https://api-docs.deepseek.com/quick_start/pricing)
before estimating. Match the currency, model and time window. State the rate,
date checked and any cache-hit or input/output mix assumptions. Each scenario
uses the same balance, so do not add the estimates together. Report currencies
separately. If pricing is unavailable, report only the
[balance](https://api-docs.deepseek.com/api/get-user-balance).
