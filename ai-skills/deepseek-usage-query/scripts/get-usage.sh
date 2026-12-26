#!/usr/bin/env bash
set -euo pipefail
: "${DEEPSEEK_API_KEY:?DEEPSEEK_API_KEY is not set}"
uri='https://api.deepseek.com/user/balance'
# Keep the authorization header out of process arguments.
printf 'Authorization: Bearer %s\n' "$DEEPSEEK_API_KEY" |
    curl -q --fail-with-body --silent --show-error --max-time 20 --header @- \
        --header 'Accept: application/json' "$uri"
