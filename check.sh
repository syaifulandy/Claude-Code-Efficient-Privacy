#!/usr/bin/env bash
# Checks that Claude Code reaches Anthropic only through the privacy proxy. Uses no tokens.
settings=~/.claude/settings.json
rtk=http://127.0.0.1:18080
proxy=http://127.0.0.1:18081
failed=0

check() { # name, how to fix it, command...
    if "${@:3}" >/dev/null 2>&1; then echo "OK    $1"; else echo "FAIL  $1"; echo "      $2"; failed=1; fi
}

setting() { jq -e "$1" "$settings"; }

blocked() { # every address must be 0.0.0.0 or ::
    local found
    found=$(getent ahosts "$1" | awk '{print $1}')
    [ -n "$found" ] && ! grep -qvxE '0\.0\.0\.0|::' <<<"$found"
}

masked() { # a new fake email with a fake key: Anthropic answers 401, and the proxy must have recorded the email
    local email code
    email="check-$(date +%s%N)@test.example"
    code=$(curl -s -m 20 -o /dev/null -w '%{http_code}' "$rtk/v1/messages" -H 'content-type: application/json' \
        -H 'anthropic-version: 2023-06-01' -H 'x-api-key: fake' \
        -d "{\"model\":\"claude-haiku-5-5\",\"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":\"$email\"}]}")
    [ "$code" = 401 ] && grep -qF "$email" ~/.privacy-proxy/map.jsonl
}

echo "Privacy proxy"
check "service is running"            "systemctl --user start privacy-proxy" systemctl --user is-active privacy-proxy
check "service starts after a reboot" "systemctl --user enable privacy-proxy" systemctl --user is-enabled privacy-proxy
check "Claude Code uses the proxies"  "repeat setup step 4" setting ".env.ANTHROPIC_BASE_URL == \"$rtk\" and .env.RTK_PROXY_ANTHROPIC_UPSTREAM == \"$proxy\""
check "side channels are off"         "repeat setup step 4" setting '.skipWebFetchPreflight and .disableClaudeAiConnectors and .env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC == "1"'
for host in api.anthropic.com mcp-proxy.anthropic.com; do
    check "direct route closed: $host" "repeat setup step 5" blocked "$host"
done
check "rtk-proxy is running"          "open Claude Code once (its hook starts rtk-proxy), then run this again" curl -s -m 5 "$rtk/health"
check "test data arrives masked"      "check the internet connection, then see Troubleshooting in README.md" masked

echo "RTK and Ponytail"
check "RTK hook is installed"         "rtk init -g" setting '[.hooks.PreToolUse[]?.hooks[]?.command] | index("rtk hook claude")'
check "Ponytail is enabled"           "/plugin install ponytail@ponytail" setting '.enabledPlugins["ponytail@ponytail"]'

exit $failed
