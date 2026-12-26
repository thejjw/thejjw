#!/usr/bin/env bash
# Offline smoke tests. Shadow curl and the keyring before loading any script.
set -euo pipefail
cd "$(dirname "$0")/../../ai-skills"
export KIMI_CODE_PLAN_API_KEY=fixture KIMI_CODE_BASE_URL=https://api.kimi.com/custom//
export MINIMAX_CODE_API_KEY=fixture DEEPSEEK_API_KEY=fixture ZAI_API_KEY=fixture
export HOME=/nonexistent

# Capture the URL only, without logging the header.
curl() {
    read -r auth
    [[ $auth == 'Authorization: Bearer fixture' || $auth == 'Authorization: fixture' ]] || exit 2
    [[ $* != *fixture* ]] || exit 3
    if [[ ${fail_request:-} ]]; then return 22; fi
    printf '{"uri":"%s"}\n' "${!#}"
}

# Simulate the macOS date command on any host.
date() {
    case "$*" in
        '+%Y-%m-%d %H') echo '2026-01-01 09' ;;
        '-j -v-1d -f %Y-%m-%d %H 2026-01-01 09 +%Y-%m-%d'|'-d 2026-01-01 -1 day +%Y-%m-%d') echo 2025-12-31 ;;
        *) exit 1 ;;
    esac
}
uname() { echo "$platform"; }
security() { echo '{"token":{"access_token":"fixture"}}'; }
secret-tool() { security; }

for platform in Linux Darwin; do
    data=$(source z-ai-usage-query/scripts/get-usage.sh)
    [[ $data == *'startTime=2025-12-31%2009:00:00&endTime=2026-01-01%2009:59:59'* ]]
    [[ $data == *'quota/limit"'* ]]
    data=$(source agy-usage-query/scripts/get-usage.sh)
    [[ $data == *retrieveUserQuotaSummary* ]]
done
data=$(source kimi-usage-query/scripts/get-usage.sh)
[[ $data == *'https://api.kimi.com/custom/usages"'* ]]
for provider in deepseek minimax; do
    (source "$provider-usage-query/scripts/get-usage.sh") >/dev/null
done
KIMI_CODE_BASE_URL='https://api.kimi.com.example.invalid'
if (source kimi-usage-query/scripts/get-usage.sh) 2>/dev/null; then exit 1; fi
unset KIMI_CODE_BASE_URL
fail_request=true
for provider in deepseek minimax kimi z-ai agy; do
    if (source "$provider-usage-query/scripts/get-usage.sh") 2>/dev/null; then exit 1; fi
done
echo 'Offline usage checks passed.'
