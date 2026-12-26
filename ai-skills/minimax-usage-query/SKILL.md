---
name: minimax-usage-query
description: Query MiniMax API token usage, quota limits, and model-specific allowances
metadata:
  audience: developers
  workflow: minimax-monitoring
---

## What I do

Query **token usage** and **remaining quota** from MiniMax platform. Returns JSON with usage/allowance for all models (MiniMax-M*, speech-hd, Hailuo video, music, image, coding-plan-vlm/search, etc.).

## Configuration

**API Key:**
- **Windows:** Read from the `$env:MINIMAX_CODE_API_KEY` environment variable. In the personal Windows setup, this is usually loaded from Windows Credential Store by the `Load-AiApiKeysFromCS` function in the PowerShell profile.
- **Linux/Mac:** Read from the `MINIMAX_CODE_API_KEY` environment variable.

## API Endpoint

**URL:** `https://www.minimax.io/v1/token_plan/remains`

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

JSON with `model_remains` array containing usage/allowance for each model over both current interval and weekly periods.

If `base_resp.status_code` is nonzero, report the provider error.
