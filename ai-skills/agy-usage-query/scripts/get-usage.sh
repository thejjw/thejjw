#!/usr/bin/env bash
set -euo pipefail
# Read the existing signed-in CLI session without displaying it.
if [[ $(uname -s) == Darwin ]]; then
    secret_json=$(security find-generic-password -s "gemini" -a "antigravity" -w)
else
    secret_json=$(secret-tool lookup service gemini user antigravity)
fi
if [[ -z $secret_json ]]; then echo 'Sign in to Antigravity CLI first.' >&2; exit 1; fi
access_token=$(echo "$secret_json" | python3 -c "import sys, json; print(json.load(sys.stdin).get('token', {}).get('access_token', ''))")

# Read the default project ID from the config cache.
project_file="$HOME/.gemini/antigravity-cli/cache/default_project_id.txt"
project="default-cli-project"
if [ -f "$project_file" ]; then
    project=$(<"$project_file")
fi

: "${access_token:?Sign in to Antigravity CLI first.}"
body=$(python3 -c 'import json, sys; print(json.dumps({"project": sys.argv[1]}))' "$project")
printf 'Authorization: Bearer %s\n' "$access_token" |
    curl -q --fail --silent --show-error --max-time 20 --header @- \
        --header 'Content-Type: application/json' \
        --header 'User-Agent: vscode/1.X.X (Antigravity/4.3.0)' \
        --data "$body" https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary |
    python3 -m json.tool
