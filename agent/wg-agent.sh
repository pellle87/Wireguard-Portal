#!/usr/bin/env bash
#
# wg-agent.sh – keeps a WireGuard interface and its firewall in sync with
# WG Portal.
#
# Runs on the WireGuard host (same machine/container as the portal, or a
# separate Linux server). Every cycle it:
#   1. fetches interface addresses (one per tunnel network) and listen port
#   2. fetches firewall rules and applies them to its own iptables chains
#      (WGPORTAL-FWD / WGPORTAL-IN / WGPORTAL-NAT) atomically
#   3. fetches the peer list and applies it with "wg syncconf"
#   4. reports handshakes and traffic back to the portal
#
# Between runs the agent keeps a long-polling request open to the portal
# ("action=wait"). The portal answers as soon as something changes, so
# changes reach the WireGuard server within about a second, while the
# connection still only goes out from this host. If long polling is not
# available, the agent falls back to running every INTERVAL seconds.
#
# The firewall fails closed: the interface is never brought up before the
# firewall has been applied once.
#
# Usage:
#   wg-agent.sh init   – create the server key, print the public key
#   wg-agent.sh once   – sync once
#   wg-agent.sh run    – sync in a loop (used by systemd / Docker)
#
# Configuration: /etc/wgportal-agent.conf (or environment variables)
#   PORTAL_URL=https://vpn.example.com      (URL to the portal's public/ folder)
#   AGENT_TOKEN=xxxxxxxx
#   WG_IF=wg0
#   INTERVAL=30                              (max seconds between runs)
#   LONG_POLL=1                              (0 = plain polling every INTERVAL)
#   ENABLE_NAT=1                             (0 = never masquerade, route instead)
#   WAN_IF=                                  (empty = interface of the default route)
#   CURL_EXTRA=                              (e.g. --cacert /path/ca.pem)

set -euo pipefail

CONFIG_FILE="${WGPORTAL_AGENT_CONFIG:-/etc/wgportal-agent.conf}"

if [[ -f "$CONFIG_FILE" ]]; then
    # shellcheck source=/dev/null
    source "$CONFIG_FILE"
fi

PORTAL_URL="${PORTAL_URL:?PORTAL_URL is not set}"
AGENT_TOKEN="${AGENT_TOKEN:?AGENT_TOKEN is not set}"
WG_IF="${WG_IF:-wg0}"
INTERVAL="${INTERVAL:-30}"
LONG_POLL="${LONG_POLL:-1}"
ENABLE_NAT="${ENABLE_NAT:-1}"
WAN_IF="${WAN_IF:-}"
CURL_EXTRA="${CURL_EXTRA:-}"

WG_DIR="/etc/wireguard"
KEY_FILE="$WG_DIR/$WG_IF.key"
LEGACY_IFACE_FILE="$WG_DIR/$WG_IF.interface.conf"
CONF_FILE="$WG_DIR/$WG_IF.conf"
STATE_DIR="/var/lib/wgportal-agent"
FW_FILE="$STATE_DIR/firewall.txt"

CHAIN_FWD="WGPORTAL-FWD"
CHAIN_IN="WGPORTAL-IN"
CHAIN_NAT="WGPORTAL-NAT"

KEY_RE='[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]='
IPV4_RE='([0-9]{1,3}\.){3}[0-9]{1,3}'
CIDR_RE="${IPV4_RE}/[0-9]{1,2}"
PORTS_RE='[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?){0,14}'

if [[ ! "$INTERVAL" =~ ^[0-9]{1,4}$ ]] || [[ "$INTERVAL" -lt 1 ]]; then
    echo "Invalid INTERVAL" >&2
    exit 1
fi

if [[ ! "$WG_IF" =~ ^[a-zA-Z0-9_-]{1,15}$ ]]; then
    echo "Invalid WG_IF" >&2
    exit 1
fi

umask 077
mkdir -p "$STATE_DIR" "$WG_DIR"

CURL_CFG="$(mktemp)"
trap 'rm -f "$CURL_CFG"' EXIT
printf 'header = "Authorization: Bearer %s"\nheader = "X-WGPortal-Token: %s"\n' "$AGENT_TOKEN" "$AGENT_TOKEN" > "$CURL_CFG"

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') wg-agent: $*" >&2
}

portal() {
    # shellcheck disable=SC2086
    curl -fsS --max-time 30 -K "$CURL_CFG" $CURL_EXTRA "$@"
}

require_tools() {
    local tool

    for tool in wg wg-quick curl ip iptables iptables-restore; do
        if ! command -v "$tool" > /dev/null 2>&1; then
            log "missing required tool: $tool"
            exit 1
        fi
    done
}

interface_is_up() {
    ip link show dev "$WG_IF" > /dev/null 2>&1
}

# ---------------------------------------------------------------- keys

ensure_key() {
    if [[ -s "$KEY_FILE" ]]; then
        return 0
    fi

    # Re-use the key from a 0.01 installation if present.
    if [[ -f "$LEGACY_IFACE_FILE" ]]; then
        sed -n 's/^PrivateKey = //p' "$LEGACY_IFACE_FILE" | head -n1 > "$KEY_FILE"
    fi

    if [[ ! -s "$KEY_FILE" ]]; then
        wg genkey > "$KEY_FILE"
    fi

    chmod 600 "$KEY_FILE"
    log "server public key: $(wg pubkey < "$KEY_FILE")"
}

cmd_init() {
    require_tools
    ensure_key
    wg pubkey < "$KEY_FILE"
}

# ---------------------------------------------------------------- interface

ADDRESSES=()
LISTEN_PORT=""

fetch_interface() {
    local info
    local line

    info="$(portal "$PORTAL_URL/api/agent.php?action=interface")" || return 1
    ADDRESSES=()
    LISTEN_PORT=""

    while IFS= read -r line; do
        if [[ "$line" =~ ^Address=(${CIDR_RE})$ ]]; then
            ADDRESSES+=("${BASH_REMATCH[1]}")
        elif [[ "$line" =~ ^ListenPort=([0-9]{1,5})$ ]]; then
            LISTEN_PORT="${BASH_REMATCH[1]}"
        elif [[ -n "$line" ]]; then
            log "unexpected interface line rejected: $line"
            return 1
        fi
    done <<< "$info"

    if [[ ${#ADDRESSES[@]} -eq 0 ]] || [[ -z "$LISTEN_PORT" ]]; then
        log "portal returned no networks or listen port"
        return 1
    fi
}

# Adds/removes addresses on a running interface to match the portal.
sync_addresses() {
    local current
    local address
    local wanted=" ${ADDRESSES[*]} "

    current="$(ip -4 -o address show dev "$WG_IF" | awk '{print $4}')"

    for address in "${ADDRESSES[@]}"; do
        if ! grep -qxF "$address" <<< "$current"; then
            ip address add "$address" dev "$WG_IF"
            log "added address $address"
        fi
    done

    while IFS= read -r address; do
        if [[ -n "$address" ]] && [[ "$wanted" != *" $address "* ]]; then
            ip address del "$address" dev "$WG_IF"
            log "removed address $address"
        fi
    done <<< "$current"
}

# ---------------------------------------------------------------- firewall

wan_interface() {
    local wan="$WAN_IF"

    if [[ -z "$wan" ]]; then
        wan="$(ip route show default | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") print $(i + 1)}' | head -n1)"
    fi

    if [[ ! "$wan" =~ ^[a-zA-Z0-9@._-]{1,32}$ ]]; then
        return 1
    fi

    echo "$wan"
}

# Strict validation: only NET and RULE lines in the documented format.
validate_firewall() {
    local file="$1"
    local line
    local first=1

    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ $first -eq 1 ]]; then
            [[ "$line" == "# wgportal-fw v1" ]] || return 1
            first=0
            continue
        fi

        if [[ -z "$line" ]] \
            || [[ "$line" =~ ^NET\ ${CIDR_RE}\ (ACCEPT|DROP)\ [01]$ ]] \
            || [[ "$line" =~ ^RULE\ ${CIDR_RE}\ (ACCEPT|DROP)\ ${CIDR_RE}\ (any|icmp)\ -$ ]] \
            || [[ "$line" =~ ^RULE\ ${CIDR_RE}\ (ACCEPT|DROP)\ ${CIDR_RE}\ (tcp|udp)\ (-|${PORTS_RE})$ ]]; then
            continue
        fi

        return 1
    done < "$file"

    [[ $first -eq 0 ]]
}

# Builds iptables-restore input for our own chains from the portal file.
build_ruleset() {
    local file="$1"
    local wan="$2"
    local kind
    local src
    local target
    local dst
    local proto
    local ports
    local nat
    local chain
    local match
    local defaults=()
    local nat_sources=()

    echo "*filter"
    echo ":$CHAIN_FWD - [0:0]"
    echo ":$CHAIN_IN - [0:0]"

    for chain in "$CHAIN_FWD" "$CHAIN_IN"; do
        echo "-A $chain -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
        echo "-A $chain -m conntrack --ctstate INVALID -j DROP"
    done

    # Clients may always ping the server's tunnel addresses.
    echo "-A $CHAIN_IN -p icmp -j ACCEPT"

    while read -r kind src target dst proto ports; do
        case "$kind" in
            RULE)
                match="-s $src -d $dst"

                case "$proto" in
                    tcp | udp)
                        match="$match -p $proto"

                        if [[ "$ports" != "-" ]]; then
                            match="$match -m multiport --dports ${ports//-/:}"
                        fi
                        ;;
                    icmp)
                        match="$match -p icmp"
                        ;;
                esac

                echo "-A $CHAIN_FWD $match -j $target"
                echo "-A $CHAIN_IN $match -j $target"
                ;;
            NET)
                nat="$dst"
                defaults+=("$src $target")

                if [[ "$nat" == "1" ]] && [[ "$ENABLE_NAT" == "1" ]]; then
                    nat_sources+=("$src")
                fi
                ;;
        esac
    done < <(grep -E '^(RULE|NET) ' "$file")

    for entry in "${defaults[@]}"; do
        read -r src target <<< "$entry"
        echo "-A $CHAIN_FWD -s $src -j $target"
        echo "-A $CHAIN_IN -s $src -j $target"
    done

    # Anything else arriving on the tunnel is dropped.
    echo "-A $CHAIN_FWD -j DROP"
    echo "-A $CHAIN_IN -j DROP"
    echo "COMMIT"

    echo "*nat"
    echo ":$CHAIN_NAT - [0:0]"

    if [[ -n "$wan" ]]; then
        for src in "${nat_sources[@]}"; do
            echo "-A $CHAIN_NAT -s $src -j MASQUERADE"
        done
    fi

    echo "COMMIT"
}

ensure_jump() {
    local table="$1"
    shift

    if ! iptables -t "$table" -C "$@" 2> /dev/null; then
        local chain="$1"
        shift
        iptables -t "$table" -I "$chain" 1 "$@"
    fi
}

firewall_chains_exist() {
    iptables -n -L "$CHAIN_FWD" > /dev/null 2>&1 && iptables -n -L "$CHAIN_IN" > /dev/null 2>&1
}

apply_firewall() {
    local tmp
    local wan=""
    tmp="$(mktemp)"

    if ! portal "$PORTAL_URL/api/agent.php?action=firewall" -o "$tmp"; then
        rm -f "$tmp"
        log "could not fetch firewall rules"
        return 1
    fi

    if ! validate_firewall "$tmp"; then
        rm -f "$tmp"
        log "firewall rules failed validation – not applied"
        return 1
    fi

    if [[ "$ENABLE_NAT" == "1" ]]; then
        wan="$(wan_interface)" || {
            log "could not determine WAN interface, set WAN_IF (NAT skipped)"
            wan=""
        }
    fi

    if firewall_chains_exist && [[ -f "$FW_FILE" ]] && cmp -s "$tmp" "$FW_FILE" \
        && [[ "$(cat "$STATE_DIR/wan" 2> /dev/null)" == "$wan" ]]; then
        rm -f "$tmp"
    else
        if ! build_ruleset "$tmp" "$wan" | iptables-restore --noflush; then
            rm -f "$tmp"
            log "iptables-restore failed"
            return 1
        fi

        mv "$tmp" "$FW_FILE"
        echo "$wan" > "$STATE_DIR/wan"
        log "firewall applied ($(grep -c '^RULE ' "$FW_FILE" || true) rules, $(grep -c '^NET ' "$FW_FILE" || true) networks)"
    fi

    sysctl -q -w net.ipv4.ip_forward=1 2> /dev/null || true

    # Our chains sit first in FORWARD/INPUT for traffic from the tunnel.
    ensure_jump filter FORWARD -i "$WG_IF" -j "$CHAIN_FWD"
    ensure_jump filter INPUT -i "$WG_IF" -j "$CHAIN_IN"
    ensure_jump filter FORWARD -o "$WG_IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT

    if [[ -n "$wan" ]]; then
        ensure_jump nat POSTROUTING -o "$wan" -j "$CHAIN_NAT"
    fi
}

# ---------------------------------------------------------------- peers

# Only accept [Peer] sections with PublicKey, PresharedKey and a single /32.
# Anything else (e.g. PostUp commands) is rejected, so a compromised portal
# cannot execute commands on this host.
validate_peers() {
    local file="$1"
    local line
    local first=1

    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ $first -eq 1 ]]; then
            [[ "$line" == "# wgportal-peers v1" ]] || return 1
            first=0
            continue
        fi

        if [[ -z "$line" ]] \
            || [[ "$line" == "[Peer]" ]] \
            || [[ "$line" =~ ^PublicKey\ =\ ${KEY_RE}$ ]] \
            || [[ "$line" =~ ^PresharedKey\ =\ ${KEY_RE}$ ]] \
            || [[ "$line" =~ ^AllowedIPs\ =\ ${IPV4_RE}/32$ ]]; then
            continue
        fi

        return 1
    done < "$file"

    [[ $first -eq 0 ]]
}

apply_peers() {
    local tmp
    local conf_tmp
    local address
    tmp="$(mktemp)"

    if ! portal "$PORTAL_URL/api/agent.php?action=peers" -o "$tmp"; then
        rm -f "$tmp"
        log "could not fetch peers"
        return 1
    fi

    if ! validate_peers "$tmp"; then
        rm -f "$tmp"
        log "peer list failed validation – not applied"
        return 1
    fi

    conf_tmp="$(mktemp)"

    {
        echo "[Interface]"
        echo "PrivateKey = $(cat "$KEY_FILE")"
        echo "ListenPort = $LISTEN_PORT"

        for address in "${ADDRESSES[@]}"; do
            echo "Address = $address"
        done

        echo ""
        grep -v '^#' "$tmp"
    } > "$conf_tmp"

    rm -f "$tmp"

    if interface_is_up && [[ -f "$CONF_FILE" ]] && cmp -s "$conf_tmp" "$CONF_FILE"; then
        rm -f "$conf_tmp"
        return 0
    fi

    chmod 600 "$conf_tmp"
    mv "$conf_tmp" "$CONF_FILE"

    if interface_is_up; then
        wg syncconf "$WG_IF" <(wg-quick strip "$WG_IF")
        sync_addresses
        log "configuration updated ($(grep -c '^\[Peer\]' "$CONF_FILE" || true) peers)"
    else
        wg-quick up "$WG_IF"
        log "interface $WG_IF started"
    fi
}

# ---------------------------------------------------------------- report

report() {
    if ! interface_is_up; then
        return 0
    fi

    {
        echo "pubkey $(wg show "$WG_IF" public-key)"
        wg show "$WG_IF" dump | tail -n +2
    } | portal -X POST --data-binary @- -H 'Content-Type: text/plain' \
        "$PORTAL_URL/api/agent.php?action=report" > /dev/null || log "report failed"
}

# ---------------------------------------------------------------- main

cmd_once() {
    require_tools
    ensure_key

    if ! fetch_interface; then
        log "could not fetch interface settings"
        report
        return 1
    fi

    if ! apply_firewall; then
        # Fail closed: never start the tunnel without our firewall chains.
        if ! firewall_chains_exist && interface_is_up; then
            log "firewall missing – stopping $WG_IF"
            wg-quick down "$WG_IF" || true
        fi

        if ! firewall_chains_exist; then
            return 1
        fi
    fi

    apply_peers || true
    report
}

# Waits until the portal reports a configuration change or $INTERVAL seconds
# have passed. Prints the portal's configuration version (or nothing if long
# polling failed, in which case the caller falls back to sleeping).
wait_for_change() {
    local known="$1"
    local answer

    answer="$(portal --max-time $((INTERVAL + 20)) \
        "$PORTAL_URL/api/agent.php?action=wait&version=${known}&timeout=${INTERVAL}" 2> /dev/null)" || return 1

    if [[ "$answer" =~ ^version=([0-9]{1,18})$ ]]; then
        echo "${BASH_REMATCH[1]}"
        return 0
    fi

    return 1
}

cmd_run() {
    local version="-1"
    local next
    local started
    local elapsed

    require_tools
    log "starting (interface $WG_IF, interval ${INTERVAL}s, long polling $([[ "$LONG_POLL" == "1" ]] && echo on || echo off))"

    while true; do
        if [[ "$LONG_POLL" == "1" ]]; then
            started=$SECONDS

            if next="$(wait_for_change "$version")"; then
                if [[ "$next" != "$version" ]] && [[ "$version" != "-1" ]]; then
                    log "change detected (version $next)"
                fi

                version="$next"
            else
                # Portal unreachable or too old for long polling: do not spin.
                elapsed=$((SECONDS - started))

                if [[ $elapsed -lt $INTERVAL ]]; then
                    sleep $((INTERVAL - elapsed))
                fi
            fi
        fi

        cmd_once || log "sync failed"

        if [[ "$LONG_POLL" != "1" ]]; then
            sleep "$INTERVAL"
        fi
    done
}

case "${1:-}" in
    init)
        cmd_init
        ;;
    once)
        cmd_once
        ;;
    run)
        cmd_run
        ;;
    *)
        echo "Usage: $0 {init|once|run}" >&2
        exit 2
        ;;
esac
