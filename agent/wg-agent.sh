#!/usr/bin/env bash
#
# wg-agent.sh – keeps the WireGuard interfaces and their firewall in sync
# with WG Portal.
#
# Runs on the WireGuard host (same machine/container as the portal, or a
# separate Linux server). Every cycle it:
#   1. fetches the interfaces: one WireGuard server (wg0, wg1, …) per network
#      or group of networks, each with its own key pair and listen port
#   2. fetches firewall rules and applies them to its own iptables chains
#      (WGPORTAL-FWD / WGPORTAL-IN / WGPORTAL-NAT) atomically
#   3. fetches the peer list of each interface and applies it with
#      "wg syncconf"; interfaces the portal no longer lists are stopped
#   4. reports public keys, handshakes and traffic back to the portal
#
# Private keys are created here (/etc/wireguard/<interface>.key) and never
# leave this host. Against a portal older than 0.18 the agent manages one
# interface (WG_IF) as before.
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
#   wg-agent.sh init   – create the key of WG_IF, print the public key
#   wg-agent.sh once   – sync once
#   wg-agent.sh run    – sync in a loop (used by systemd / Docker)
#
# Configuration: /etc/wgportal-agent.conf (or environment variables)
#   PORTAL_URL=https://vpn.example.com      (URL to the portal's public/ folder)
#   AGENT_TOKEN=xxxxxxxx
#   WG_IF=wg0                                (interface for portals older than 0.18;
#                                             its key is reused for the first interface)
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
LEGACY_IFACE_FILE="$WG_DIR/$WG_IF.interface.conf"
STATE_DIR="/var/lib/wgportal-agent"
FW_FILE="$STATE_DIR/firewall.txt"
MANAGED_FILE="$STATE_DIR/interfaces"
FW_COMMENT="wgportal"

CHAIN_FWD="WGPORTAL-FWD"
CHAIN_IN="WGPORTAL-IN"
CHAIN_NAT="WGPORTAL-NAT"

KEY_RE='[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]='
IPV4_RE='([0-9]{1,3}\.){3}[0-9]{1,3}'
IF_RE='wg[0-9]{1,4}'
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

# Like portal(), but writes the body to $1 and prints the HTTP status
# instead of failing on 4xx/5xx (used to detect older portals).
portal_status() {
    local out="$1"
    shift
    # shellcheck disable=SC2086
    curl -sS --max-time 30 -K "$CURL_CFG" $CURL_EXTRA -o "$out" -w '%{http_code}' "$@" 2> /dev/null || true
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
    ip link show dev "$1" > /dev/null 2>&1
}

key_file() {
    echo "$WG_DIR/$1.key"
}

conf_file() {
    echo "$WG_DIR/$1.conf"
}

# ---------------------------------------------------------------- keys

# Creates the private key of an interface if it doesn't exist.
# $2 = 1 for the first interface: it takes over the key of WG_IF (and of a
# 0.01 installation), so existing client configurations keep working.
ensure_key() {
    local name="$1"
    local primary="${2:-0}"
    local file
    file="$(key_file "$name")"

    if [[ -s "$file" ]]; then
        return 0
    fi

    if [[ "$primary" == "1" ]] && [[ "$name" != "$WG_IF" ]] && [[ -s "$(key_file "$WG_IF")" ]]; then
        cp "$(key_file "$WG_IF")" "$file"
    fi

    if [[ ! -s "$file" ]] && [[ "$primary" == "1" ]] && [[ -f "$LEGACY_IFACE_FILE" ]]; then
        sed -n 's/^PrivateKey = //p' "$LEGACY_IFACE_FILE" | head -n1 > "$file"
    fi

    if [[ ! -s "$file" ]]; then
        wg genkey > "$file"
    fi

    chmod 600 "$file"
    log "$name public key: $(wg pubkey < "$file")"
}

cmd_init() {
    require_tools
    ensure_key "$WG_IF" 1
    wg pubkey < "$(key_file "$WG_IF")"
}

# ---------------------------------------------------------------- interfaces

INTERFACES=()           # interface names in portal order
declare -A IF_PORT=()   # name -> listen port
declare -A IF_ADDRS=()  # name -> space-separated addresses
LEGACY_PORTAL=0         # 1 = portal older than 0.18 (one interface)

# Strict validation of "IF <name> <port> <cidr> [<cidr> …]" lines.
fetch_interfaces() {
    local info
    local line
    local status
    local name
    local port
    local rest
    local address
    local tmp
    tmp="$(mktemp)"

    INTERFACES=()
    IF_PORT=()
    IF_ADDRS=()

    status="$(portal_status "$tmp" "$PORTAL_URL/api/agent.php?action=interfaces")"

    if [[ "$status" == "400" ]]; then
        rm -f "$tmp"
        fetch_legacy_interface
        return $?
    fi

    if [[ "$status" != "200" ]]; then
        rm -f "$tmp"
        return 1
    fi

    LEGACY_PORTAL=0
    info="$(cat "$tmp")"
    rm -f "$tmp"

    if [[ "$(head -n1 <<< "$info")" != "# wgportal-interfaces v1" ]]; then
        log "unexpected interface list rejected"
        return 1
    fi

    while IFS= read -r line; do
        [[ -z "$line" ]] || [[ "$line" == "# wgportal-interfaces v1" ]] && continue

        if [[ ! "$line" =~ ^IF\ (${IF_RE})\ ([0-9]{1,5})((\ ${CIDR_RE})+)$ ]]; then
            log "unexpected interface line rejected: $line"
            return 1
        fi

        name="${BASH_REMATCH[1]}"
        port="${BASH_REMATCH[2]}"
        rest="${line#IF "$name" "$port" }"

        if [[ "$port" -lt 1 ]] || [[ "$port" -gt 65535 ]]; then
            log "invalid listen port for $name"
            return 1
        fi

        INTERFACES+=("$name")
        IF_PORT["$name"]="$port"
        IF_ADDRS["$name"]=""

        for address in $rest; do
            IF_ADDRS["$name"]="${IF_ADDRS[$name]} $address"
        done

        IF_ADDRS["$name"]="${IF_ADDRS[$name]# }"
    done <<< "$info"

    if [[ ${#INTERFACES[@]} -eq 0 ]]; then
        log "portal returned no interfaces"
        return 1
    fi
}

# Portal older than 0.18: one interface (WG_IF) with all networks.
fetch_legacy_interface() {
    local info
    local line
    local addresses=""
    local port=""

    info="$(portal "$PORTAL_URL/api/agent.php?action=interface")" || return 1

    while IFS= read -r line; do
        if [[ "$line" =~ ^Address=(${CIDR_RE})$ ]]; then
            addresses="$addresses ${BASH_REMATCH[1]}"
        elif [[ "$line" =~ ^ListenPort=([0-9]{1,5})$ ]]; then
            port="${BASH_REMATCH[1]}"
        elif [[ -n "$line" ]]; then
            log "unexpected interface line rejected: $line"
            return 1
        fi
    done <<< "$info"

    if [[ -z "$addresses" ]] || [[ -z "$port" ]]; then
        log "portal returned no networks or listen port"
        return 1
    fi

    LEGACY_PORTAL=1
    INTERFACES=("$WG_IF")
    IF_PORT["$WG_IF"]="$port"
    IF_ADDRS["$WG_IF"]="${addresses# }"
}

# Adds/removes addresses on a running interface to match the portal.
sync_addresses() {
    local name="$1"
    local current
    local address
    local wanted=" ${IF_ADDRS[$name]} "

    current="$(ip -4 -o address show dev "$name" | awk '{print $4}')"

    for address in ${IF_ADDRS[$name]}; do
        if ! grep -qxF "$address" <<< "$current"; then
            ip address add "$address" dev "$name"
            log "$name: added address $address"
        fi
    done

    while IFS= read -r address; do
        if [[ -n "$address" ]] && [[ "$wanted" != *" $address "* ]]; then
            ip address del "$address" dev "$name"
            log "$name: removed address $address"
        fi
    done <<< "$current"
}

managed_interfaces() {
    if [[ -f "$MANAGED_FILE" ]]; then
        grep -E "^${IF_RE}$" "$MANAGED_FILE" || true
    fi
}

# Stops interfaces this agent started earlier that the portal no longer lists.
# The key file stays, so the same server key is used if it comes back.
stop_removed_interfaces() {
    local name
    local wanted=" ${INTERFACES[*]} "

    for name in $(managed_interfaces); do
        if [[ "$wanted" != *" $name "* ]]; then
            if interface_is_up "$name"; then
                wg-quick down "$name" || true
            fi

            rm -f "$(conf_file "$name")"
            log "interface $name stopped (no longer in the portal)"
        fi
    done

    printf '%s\n' "${INTERFACES[@]}" > "$MANAGED_FILE"
}

stop_all_interfaces() {
    local name

    for name in $(managed_interfaces) "${INTERFACES[@]}"; do
        if interface_is_up "$name"; then
            log "firewall missing – stopping $name"
            wg-quick down "$name" || true
        fi
    done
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

# Removes our jumps for interfaces that are no longer in use (only rules
# carrying our comment are touched).
remove_stale_jumps() {
    local chain
    local rule
    local name
    local wanted=" ${INTERFACES[*]} "

    for chain in FORWARD INPUT; do
        while IFS= read -r rule; do
            if [[ "$rule" =~ -[io]\ (${IF_RE})\  ]]; then
                name="${BASH_REMATCH[1]}"

                if [[ "$wanted" != *" $name "* ]]; then
                    # shellcheck disable=SC2086
                    iptables -D ${rule#-A } && log "removed firewall jump for $name"
                fi
            fi
        done < <(iptables -S "$chain" | grep -F -- "--comment $FW_COMMENT" || true)
    done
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

    # Our chains sit first in FORWARD/INPUT for traffic from each tunnel.
    local name

    for name in "${INTERFACES[@]}"; do
        ensure_jump filter FORWARD -i "$name" -m comment --comment "$FW_COMMENT" -j "$CHAIN_FWD"
        ensure_jump filter INPUT -i "$name" -m comment --comment "$FW_COMMENT" -j "$CHAIN_IN"
        ensure_jump filter FORWARD -o "$name" -m conntrack --ctstate RELATED,ESTABLISHED -m comment --comment "$FW_COMMENT" -j ACCEPT
    done

    remove_stale_jumps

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
    local name="$1"
    local tmp
    local conf_tmp
    local conf
    local address
    local url="$PORTAL_URL/api/agent.php?action=peers"
    tmp="$(mktemp)"
    conf="$(conf_file "$name")"

    if [[ "$LEGACY_PORTAL" != "1" ]]; then
        url="$url&if=$name"
    fi

    if ! portal "$url" -o "$tmp"; then
        rm -f "$tmp"
        log "$name: could not fetch peers"
        return 1
    fi

    if ! validate_peers "$tmp"; then
        rm -f "$tmp"
        log "$name: peer list failed validation – not applied"
        return 1
    fi

    conf_tmp="$(mktemp)"

    {
        echo "[Interface]"
        echo "PrivateKey = $(cat "$(key_file "$name")")"
        echo "ListenPort = ${IF_PORT[$name]}"

        for address in ${IF_ADDRS[$name]}; do
            echo "Address = $address"
        done

        echo ""
        grep -v '^#' "$tmp"
    } > "$conf_tmp"

    rm -f "$tmp"

    if interface_is_up "$name" && [[ -f "$conf" ]] && cmp -s "$conf_tmp" "$conf"; then
        rm -f "$conf_tmp"
        return 0
    fi

    chmod 600 "$conf_tmp"
    mv "$conf_tmp" "$conf"

    # A new listen port needs a restart; everything else is applied live.
    if interface_is_up "$name" && [[ "$(wg show "$name" listen-port)" == "${IF_PORT[$name]}" ]]; then
        wg syncconf "$name" <(wg-quick strip "$name")
        sync_addresses "$name"
        log "$name: configuration updated ($(grep -c '^\[Peer\]' "$conf" || true) peers)"
    else
        if interface_is_up "$name"; then
            wg-quick down "$name" || true
        fi

        wg-quick up "$name"
        log "interface $name started on port ${IF_PORT[$name]}"
    fi
}

# ---------------------------------------------------------------- report

report() {
    local name

    {
        for name in "${INTERFACES[@]}"; do
            if ! interface_is_up "$name"; then
                continue
            fi

            if [[ "$LEGACY_PORTAL" != "1" ]]; then
                echo "interface $name"
            fi

            echo "pubkey $(wg show "$name" public-key)"
            wg show "$name" dump | tail -n +2
        done
    } | portal -X POST --data-binary @- -H 'Content-Type: text/plain' \
        "$PORTAL_URL/api/agent.php?action=report" > /dev/null || log "report failed"
}

# ---------------------------------------------------------------- main

cmd_once() {
    local name
    local first=1

    require_tools

    if ! fetch_interfaces; then
        log "could not fetch interface settings"
        report
        return 1
    fi

    for name in "${INTERFACES[@]}"; do
        ensure_key "$name" "$first"
        first=0
    done

    if ! apply_firewall; then
        # Fail closed: never run a tunnel without our firewall chains.
        if ! firewall_chains_exist; then
            stop_all_interfaces
            return 1
        fi
    fi

    stop_removed_interfaces

    # The interface of a pre-0.18 agent, if the portal now calls it differently.
    if [[ "$LEGACY_PORTAL" != "1" ]] && [[ " ${INTERFACES[*]} " != *" $WG_IF "* ]] && interface_is_up "$WG_IF" \
        && [[ -f "$(conf_file "$WG_IF")" ]] && grep -q "^ListenPort" "$(conf_file "$WG_IF")"; then
        wg-quick down "$WG_IF" || true
        log "old interface $WG_IF stopped"
    fi

    for name in "${INTERFACES[@]}"; do
        apply_peers "$name" || true
    done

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
    log "starting (interval ${INTERVAL}s, long polling $([[ "$LONG_POLL" == "1" ]] && echo on || echo off))"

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
