---
name: kimi-usage-query
description: Check Kimi Code membership usage, weekly quota, rolling five-hour limits, concurrency, and Extra Usage balance. Use when asked about Kimi Code plan usage, remaining credits, resets, membership tier, or quota status.
---

# Query Kimi usage

Query Kimi Code membership usage from the managed-usage endpoint used by the open-source Kimi Code CLI. Treat it as an implementation contract that may drift rather than a versioned public API.

## Kimi Code membership

Read `KIMI_CODE_PLAN_API_KEY` from the environment. On the personal Windows setup, `Load-AiApiKeysFromCS` normally loads it from Windows Credential Manager. Never print the key.

The default base is `https://api.kimi.com/coding/v1`. Both scripts honor
`KIMI_CODE_BASE_URL` only on `https://api.kimi.com` with a simple path,
remove trailing slashes, then append `/usages`. A different origin, port,
query or fragment is rejected before sending the bearer token.

## Run the query

Resolve these paths from the installed skill directory. Run one command only.

- Windows PowerShell: `& .\scripts\Get-Usage.ps1`
- Linux or macOS (Bash, curl 7.76+): `bash scripts/get-usage.sh`

Never print credentials or include raw account data in the answer. Check the
exit status and JSON before summarizing. Report HTTP errors, provider errors
and unexpected fields as unavailable data. Never infer zero from missing values.

## Response handling

Numeric quota values may be strings or numbers. Follow the tolerant parser in Kimi Code's `packages/oauth/src/managed-usage.ts`:

- `usage`: weekly summary. Read `limit`; read `used`, or derive it as `limit - remaining`. Prefer `name`, then `title`, then `Weekly limit`.
- `limits`: rolling entries. Read quota fields from `detail` when present, otherwise from the item. Prefer labels from `name`, `title`, or `scope`; otherwise derive a label from `duration` and `timeUnit`. A five-hour window is commonly `duration: 300` with `TIME_UNIT_MINUTE`.
- Reset fields may be `reset_at`, `resetAt`, `reset_time`, or `resetTime`. Relative seconds may be `reset_in`, `resetIn`, `ttl`, or `window`.
- `user.membership.level`: membership tier.
- `parallel.limit`: concurrent-session cap.
- `totalQuota`: aggregate `limit` and `remaining` when present.
- `boosterWallet`: optional Extra Usage object. Require `balance.type: BOOSTER` and a positive `balance.amount`. Convert `balance.amount` and `balance.amountLeft` from fixed-point cents by dividing by 1,000,000 and rounding to whole cents; preserve a positive sub-cent value as one cent. Read `monthlyChargeLimit.priceInCents`, `monthlyUsed.priceInCents`, `monthlyChargeLimitEnabled`, and their currency fields. Prefer the monthly-limit currency, then monthly-used currency, otherwise `USD`.
- `authentication.method`: `METHOD_API_KEY` for API-key authentication.
- `subType`: subscription source/type when present.

Convert reset timestamps from UTC to the user's local timezone when presenting results. Do not assume optional fields are present.

Upstream parser reference: https://github.com/MoonshotAI/kimi-code/blob/main/packages/oauth/src/managed-usage.ts

## Errors

- `401`: missing, invalid, expired, or revoked API key.
- `402`: membership is unavailable or expired.
- `403` or `429`: quota, membership, concurrency, or service-capacity condition; preserve and summarize the response message.
- `404`: the private endpoint may be unavailable for the account or may have changed.

If the request fails, recommend the supported `/usage` command in Kimi Code CLI or the Kimi Code Console.
