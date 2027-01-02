#!/usr/bin/env bash
# lab/lib/topology.sh — builds the three-namespace lab topology and starts the
# target service. Sourced by lab/run.sh after common.sh.
#
#   [client] --veth-- [router] --veth-- [server]
#      CR.2            CR.1   RS.1        RS.2
#      wg0 WG.2  <==== WireGuard underlay (server RS.2:WG_PORT) ====>  wg0 WG.1
#                                                         service on WG.20:SVC_PORT
#
# All addresses, ports, interface names and the target hostname are randomized
# per run from the logged seed. Nothing here is hardcoded in a way the engine
# could key off of; the engine runs inside the client namespace and never sees
# these names.

# Randomized parameters (exported for scenarios and run.sh).
randomize_params() {
  local a b c w
  a="$(rand_range 20 210)"           # 10.a.* private space for underlays
  b="$(rand_range 1 250)"
  c="$(rand_range 1 250)"
  [[ "$c" == "$b" ]] && c=$(( (c % 250) + 1 ))
  w="$(rand_range 20 210)"

  CR_NET="10.$a.$b"                  # client <-> router /24
  RS_NET="10.$a.$c"                  # router <-> server /24
  WG_NET="10.$w.0"                   # WireGuard overlay /24

  CLIENT_UL="$CR_NET.2"
  ROUTER_CL="$CR_NET.1"
  ROUTER_SV="$RS_NET.1"
  SERVER_UL="$RS_NET.2"

  WG_CLIENT="$WG_NET.2"
  WG_SERVER="$WG_NET.1"
  WG_SERVICE="$WG_NET.20"

  SVC_PORT="$(rand_range 20000 59999)"
  WG_PORT="$(rand_range 20000 59999)"
  [[ "$WG_PORT" == "$SVC_PORT" ]] && WG_PORT=$(( (WG_PORT % 59999) + 20000 ))

  # interface names (<= 15 chars)
  IF_CR_C="v$(rand_token)c"
  IF_CR_R="v$(rand_token)r"
  IF_RS_R="w$(rand_token)r"
  IF_RS_S="w$(rand_token)s"

  TARGET_HOST="svc-$(rand_token).lab.test"
  TARGET="$TARGET_HOST:$SVC_PORT"

  NS_C="$(ns_name c)"
  NS_R="$(ns_name r)"
  NS_S="$(ns_name s)"

  export CR_NET RS_NET WG_NET CLIENT_UL ROUTER_CL ROUTER_SV SERVER_UL
  export WG_CLIENT WG_SERVER WG_SERVICE SVC_PORT WG_PORT
  export IF_CR_C IF_CR_R IF_RS_R IF_RS_S TARGET_HOST TARGET NS_C NS_R NS_S

  log "target=$TARGET  (service $WG_SERVICE:$SVC_PORT over wg, wg_port=$WG_PORT)"
}

nsx() { ip netns exec "$@"; }

# create the namespaces and /etc/netns files
create_namespaces() {
  local ns
  for ns in "$NS_C" "$NS_R" "$NS_S"; do
    ip netns add "$ns"
    record_ns "$ns"
    nsx "$ns" ip link set lo up
  done

  # Per-namespace resolver files. C01 resolves the target via the client's
  # hosts file (files before dns), so no DNS daemon is needed this milestone.
  mkdir -p "/etc/netns/$NS_C"; record_etcns "$NS_C"
  printf 'hosts: files dns\n'                 > "/etc/netns/$NS_C/nsswitch.conf"
  printf '127.0.0.1 localhost\n%s %s\n' "$WG_SERVICE" "$TARGET_HOST" \
                                              > "/etc/netns/$NS_C/hosts"
  printf 'nameserver %s\n' "$WG_SERVER"       > "/etc/netns/$NS_C/resolv.conf"
}

# wire client<->router<->server with veth and underlay routing
build_underlay() {
  # client <-> router
  ip link add "$IF_CR_C" netns "$NS_C" type veth peer name "$IF_CR_R" netns "$NS_R"
  nsx "$NS_C" ip addr add "$CLIENT_UL/24" dev "$IF_CR_C"
  nsx "$NS_R" ip addr add "$ROUTER_CL/24" dev "$IF_CR_R"
  nsx "$NS_C" ip link set "$IF_CR_C" up
  nsx "$NS_R" ip link set "$IF_CR_R" up

  # router <-> server
  ip link add "$IF_RS_R" netns "$NS_R" type veth peer name "$IF_RS_S" netns "$NS_S"
  nsx "$NS_R" ip addr add "$ROUTER_SV/24" dev "$IF_RS_R"
  nsx "$NS_S" ip addr add "$SERVER_UL/24" dev "$IF_RS_S"
  nsx "$NS_R" ip link set "$IF_RS_R" up
  nsx "$NS_S" ip link set "$IF_RS_S" up

  # router forwards
  nsx "$NS_R" sysctl -q -w net.ipv4.ip_forward=1

  # defaults so underlay is end-to-end reachable (needed for the wg endpoint)
  nsx "$NS_C" ip route add default via "$ROUTER_CL"
  nsx "$NS_S" ip route add default via "$ROUTER_SV"
}

# bring up the WireGuard overlay between client and server
build_wireguard() {
  local ck sk cpub spub
  ck="$(wg genkey)"; cpub="$(printf '%s' "$ck" | wg pubkey)"
  sk="$(wg genkey)"; spub="$(printf '%s' "$sk" | wg pubkey)"
  # Keys live only in this process/namespace config and are never written to
  # disk by the lab; they are ephemeral per run.

  nsx "$NS_C" ip link add wg0 type wireguard
  nsx "$NS_S" ip link add wg0 type wireguard

  nsx "$NS_C" sh -c "printf '%s' '$ck' | wg set wg0 private-key /dev/stdin listen-port 0"
  nsx "$NS_S" sh -c "printf '%s' '$sk' | wg set wg0 private-key /dev/stdin listen-port $WG_PORT"

  # client peer = server, reachable at the server underlay; route whole overlay
  nsx "$NS_C" wg set wg0 peer "$spub" endpoint "$SERVER_UL:$WG_PORT" \
      persistent-keepalive 5 allowed-ips "$WG_NET.0/24"
  # server peer = client
  nsx "$NS_S" wg set wg0 peer "$cpub" allowed-ips "$WG_CLIENT/32"

  nsx "$NS_C" ip addr add "$WG_CLIENT/32" dev wg0
  nsx "$NS_S" ip addr add "$WG_SERVER/24" dev wg0
  # service address as an extra /32 on the server's wg0
  nsx "$NS_S" ip addr add "$WG_SERVICE/32" dev wg0

  nsx "$NS_C" ip link set wg0 up
  nsx "$NS_S" ip link set wg0 up

  # client reaches the overlay via wg0
  nsx "$NS_C" ip route add "$WG_NET.0/24" dev wg0
}

# start the TCP echo service on the server, bound to the service address
start_service() {
  local helper="$LAB_DIR/helpers/tcp_echo.py"
  [[ -f "$helper" ]] || die "missing helper $helper"
  # PROC_MARKER + RUN_TOKEN in argv so cleanup can verify ownership.
  nsx "$NS_S" python3 "$helper" "$WG_SERVICE" "$SVC_PORT" "$PROC_MARKER" "$RUN_TOKEN" \
      >>"$STATE_DIR/service.log" 2>&1 &
  local pid=$!
  record_pid "$pid"
  # give it a moment to bind
  sleep 0.3
  kill -0 "$pid" 2>/dev/null || { cat "$STATE_DIR/service.log" >&2 || true; die "service failed to start"; }
}

# start_dns_server NS ADDR NAME IP — run the sentinel DNS server in namespace NS,
# bound to ADDR:53, answering NAME -> IP (NXDOMAIN otherwise). Records the pid so
# the scoped cleanup tears it down like every other lab child. Used by the DNS
# fault scenarios (F02/F03/F04).
start_dns_server() {
  local ns="$1" addr="$2" name="$3" ip="$4"
  local helper="$LAB_DIR/helpers/dns_sentinel.py"
  [[ -f "$helper" ]] || die "missing helper $helper"
  nsx "$ns" python3 "$helper" "$addr" 53 "$name" "$ip" "$PROC_MARKER" "$RUN_TOKEN" \
      >>"$STATE_DIR/dns.log" 2>&1 &
  local pid=$!
  record_pid "$pid"
  sleep 0.3
  kill -0 "$pid" 2>/dev/null || { cat "$STATE_DIR/dns.log" >&2 || true; die "dns server failed to start"; }
}

# full healthy topology; scenarios inject faults on top of this
build_topology() {
  randomize_params
  create_namespaces
  build_underlay
  build_wireguard
  start_service
}
