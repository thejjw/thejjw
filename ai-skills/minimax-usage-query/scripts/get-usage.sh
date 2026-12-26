#!/usr/bin/env bash
set -euo pipefail
: "${MINIMAX_CODE_API_KEY:?MINIMAX_CODE_API_KEY is not set}"
uri='https://www.minimax.io/v1/token_plan/remains'
# Keep the authorization header out of process arguments.
printf 'Authorization: Bearer %s\n' "$MINIMAX_CODE_API_KEY" |
    curl -q --fail-with-body --silent --show-error --max-time 20 --header @- \
        --header 'Accept: application/json' "$uri"
