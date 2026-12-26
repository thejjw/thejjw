#!/usr/bin/env bash
set -euo pipefail
: "${KIMI_CODE_PLAN_API_KEY:?KIMI_CODE_PLAN_API_KEY is not set}"
base=${KIMI_CODE_BASE_URL:-https://api.kimi.com/coding/v1}
# Accept custom paths only on the trusted API origin.
if [[ ! $base =~ ^https://api\.kimi\.com(/[a-zA-Z0-9._~/-]*)?$ ]]; then
    echo 'Expected an HTTPS base URL on api.kimi.com without credentials, query or fragment.' >&2
    exit 1
fi
while [[ $base == */ ]]; do base=${base%/}; done
uri="$base/usages"
# Keep the authorization header out of process arguments.
printf 'Authorization: Bearer %s\n' "$KIMI_CODE_PLAN_API_KEY" |
    curl -q --fail-with-body --silent --show-error --max-time 20 --header @- \
        --header 'Accept: application/json' "$uri"
