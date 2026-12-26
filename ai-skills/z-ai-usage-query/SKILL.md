---
name: z-ai-usage-query
description: Query Z.AI GLM Coding Plan usage including model usage, tool usage, and quota limits (portable version)
license: MIT
metadata:
  audience: developers
  workflow: z-ai-monitoring
---

# Z.AI GLM Coding Plan usage

Use `ZAI_API_KEY` for the global API at `https://api.z.ai`. On a personal
Windows install, `Load-AiApiKeysFromCS` may already supply the key.
If missing, ask the user to configure it locally.

## Run the query

Resolve these paths from the installed skill directory. Run one command only.

- Windows PowerShell: `& .\scripts\Get-Usage.ps1`
- Linux or macOS (Bash, curl 7.76+): `bash scripts/get-usage.sh`

Never print credentials or include raw account data in the answer. Check the
exit status and JSON before summarizing. Report HTTP errors, provider errors
and unexpected fields as unavailable data. Never infer zero from missing values.

## Report

Model and tool history spans yesterday at the current local hour through the
end of this hour. The quota query has no date filter. PowerShell returns an
object keyed by endpoint. Bash prints the three JSON responses in model,
tool, quota order with endpoint names on stderr. Check each response's
`data` when present. Report partial failures alongside available results.

Preserve `limits[]` entries, including `type`, `percentage`, `currentValue`,
`usage`, `usageDetails`, window and reset fields. Only assign a duration
when confirmed by the response. `TOKENS_LIMIT` alone cannot distinguish
[weekly and five-hour limits](https://docs.z.ai/devpack/overview).
