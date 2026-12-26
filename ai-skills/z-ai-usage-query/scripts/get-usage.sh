#!/usr/bin/env bash
set -euo pipefail
: "${ZAI_API_KEY:?ZAI_API_KEY is not set}"
base='https://api.z.ai/api/monitor/usage'
# Sample the hour once. BSD date uses -v for relative calendar adjustments.
today=$(date '+%Y-%m-%d %H')
if [[ $(uname -s) == Darwin ]]; then
    yesterday=$(date -j -v-1d -f '%Y-%m-%d %H' "$today" '+%Y-%m-%d')
else
    yesterday=$(date -d "${today% *} -1 day" '+%Y-%m-%d')
fi
[[ -n $today && -n $yesterday ]] || exit 1
query="?startTime=$yesterday%20${today#* }:00:00&endTime=${today% *}%20${today#* }:59:59"
status=0
for path in model-usage tool-usage quota/limit; do
    uri="$base/$path"
    if [[ $path != quota/limit ]]; then uri+="$query"; fi
    printf '%s\n' "$path" >&2
    printf 'Authorization: %s\n' "$ZAI_API_KEY" |
        curl -q --fail-with-body --silent --show-error --max-time 20 --header @- \
            --header 'Accept: application/json' "$uri" || status=1
    printf '\n'
done
exit "$status"
