#!/usr/bin/env bash
set -euo pipefail

# Validate required configuration.
for var in WGPORTAL_DB_HOST WGPORTAL_DB_PASS WGPORTAL_APP_KEY WGPORTAL_BASE_URL; do
    if [[ -z "${!var:-}" ]]; then
        echo "wgportal: environment variable $var is required" >&2
        exit 1
    fi
done

# Time zone for PHP (e.g. TZ=Europe/Stockholm).
if [[ -n "${TZ:-}" ]] && [[ "$TZ" =~ ^[A-Za-z_]+(/[A-Za-z_+-]+)*$ ]]; then
    printf 'date.timezone = %s\n' "$TZ" > "$PHP_INI_DIR/conf.d/zz-timezone.ini"
fi

# Make environment variables visible to PHP under Apache.
{
    for var in $(compgen -e | grep '^WGPORTAL_'); do
        printf 'PassEnv %s\n' "$var"
    done
} > /etc/apache2/conf-enabled/zz-wgportal-env.conf

# Optional: run the WireGuard agent inside this container (same-host mode).
if [[ "${WGPORTAL_LOCAL_AGENT:-0}" == "1" ]]; then
    if [[ -z "${WGPORTAL_LOCAL_AGENT_TOKEN:-}" ]]; then
        echo "wgportal: WGPORTAL_LOCAL_AGENT=1 requires WGPORTAL_LOCAL_AGENT_TOKEN" >&2
        exit 1
    fi

    (
        # Wait for Apache to come up before the first sync.
        sleep 5
        export PORTAL_URL="http://127.0.0.1"
        export AGENT_TOKEN="$WGPORTAL_LOCAL_AGENT_TOKEN"
        export WG_IF="${WG_IF:-wg0}"
        export INTERVAL="${WG_AGENT_INTERVAL:-30}"
        export LONG_POLL="${WG_LONG_POLL:-1}"
        export ENABLE_NAT="${WG_ENABLE_NAT:-1}"
        export WAN_IF="${WG_WAN_IF:-}"
        export WGPORTAL_AGENT_CONFIG=/nonexistent

        while true; do
            /usr/local/sbin/wg-agent.sh run || true
            sleep 10
        done
    ) &
fi

exec "$@"
