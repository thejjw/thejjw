---
name: agy-usage-query
description: Query Antigravity CLI usage quotas (Gemini, Claude, GPT models) from the private Cloud Code Assist endpoint
metadata:
  audience: developers
  workflow: agy-monitoring
---

# Antigravity CLI quota

Use only for the signed-in user's Antigravity CLI quota. The private
`daily-cloudcode-pa.googleapis.com` endpoint and CLI storage format may change.
The helper reads the existing CLI session from Windows Credential Manager,
macOS Keychain or Linux Secret Service (`secret-tool`). Unix also needs Python 3.
If the session or keyring is unavailable, ask the user to sign in via the CLI
or check usage there. Do not search for plaintext tokens.

## Run the query

Resolve these paths from the installed skill directory. Run one command only.

- Windows PowerShell: `& .\scripts\Get-Usage.ps1`
- Linux or macOS (Bash, curl 7.76+): `bash scripts/get-usage.sh`

Never print credentials or include raw account data in the answer. Check the
exit status and JSON before summarizing. Report HTTP errors, provider errors
and unexpected fields as unavailable data. Never infer zero from missing values.

## Report

Read `groups[].displayName` and each group's `buckets[]`. Report the bucket
name, `window`, remaining percentage (`remainingFraction * 100`) and
`resetTime` in local time when supplied. Show shared limits once per group.
If the service returns no buckets, say no limits were reported.
