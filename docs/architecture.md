# Architecture

This page shows the **causal graph** `pathwhy` diagnoses and the **module
pipeline** that implements it.

> Editable source: [`diagrams/architecture.excalidraw`](diagrams/architecture.excalidraw)
> (open at [excalidraw.com](https://excalidraw.com)). Mermaid below renders on GitHub.

## Causal graph (the path, as a dependency graph)

```mermaid
flowchart LR
    context --> proxy --> dns --> route --> wireguard --> nftables --> mtu --> tcp
    dns -. "sub-path to DNS server<br/>(route → wireguard → nftables)" .-> route
```

- `wireguard` engages only when the route egresses a WireGuard device.
- If a proxy applies, its host/port replace the target for every later stage; the
  target itself is then untested, and the report says so.
- **Root cause** = the earliest `broken` stage on the path. Every later stage is
  marked `skipped`. When the evidence is insufficient → `inconclusive`.

## Module pipeline

```mermaid
flowchart TB
    subgraph cli["cmd/pathwhy"]
      parse["check: parse flags"] --> rc["ResolveContext<br/>UID fallback, --pid, privileged, --trace"]
    end
    rc --> run["engine.Run<br/>walk stages, earliest-broken wins"]

    run --> proxy["collect/proxy<br/>*_proxy · no_proxy · reachability"]
    run --> resolve["collect/resolve<br/>hosts · resolv.conf · resolved (D-Bus) · direct query"]
    run --> route["collect/route<br/>ip -j route get"]
    run --> wg["collect/wireguard<br/>wg show dump"]
    run --> nft["collect/nft<br/>nft -j list ruleset"]
    run --> mtu["collect/mtu<br/>DF ping probes"]
    run --> socket["collect/socket<br/>TCP connect → errno"]

    proxy --> exec["internal/sys.Exec<br/>real os/exec · ReplayExec in tests"]
    resolve --> exec
    route --> exec
    wg --> exec
    nft --> exec
    mtu --> exec
    socket --> dial["socket.Dialer<br/>real net.Dialer · fake in tests"]

    run --> model["internal/graph<br/>Report: stages, evidence, findings, verdict"]
    model --> render["render<br/>text / --json"]
    model --> exit["exitForReport<br/>0 ok · 1 broken · 2 inconclusive"]
    render --> schema["schema/check.schema.json<br/>validates --json"]
```

- Every external command (`ip`, `getent`, `wg`, `nft`, `ping`) runs **only**
  through `internal/sys.Exec`, so tests replay recorded output (`ReplayExec`)
  with no live network or privileges. The socket connect and the DNS querier /
  resolved client are injected the same way.
- The engine walks the stages in causal order and stops at the earliest broken
  one; collectors for later stages are not even run, so a downstream symptom
  never becomes the reported cause.
- A missing tool, service or permission makes a stage `unknown` (with the
  reason) rather than crashing the run or reporting a false `ok`.

## What each layer diagnoses

| Stage | Collector | Codes |
|---|---|---|
| proxy | `collect/proxy` | `PROXY_UNREACHABLE`, `PROXY_REFUSED`, `PROXY_MALFORMED` |
| dns | `collect/resolve` | `DNS_HOSTS_OVERRIDE`, `DNS_SERVER_UNREACHABLE`, `DNS_SPLIT_MISROUTE`, `DNS_NXDOMAIN` |
| route | `collect/route` | `ROUTE_BLACKHOLE`, `ROUTE_NONE`, `ROUTE_PROHIBIT` |
| wireguard | `collect/wireguard` | `WG_NO_ALLOWED_IP`, `WG_NO_HANDSHAKE` |
| nftables | `collect/nft` | `NFT_DROP`, `NFT_REJECT` |
| mtu | `collect/mtu` | `PMTU_BLACKHOLE` |
| tcp | `collect/socket` | `TCP_REFUSED`, `TCP_TIMEOUT`, `TCP_UNREACHABLE` |

## Confidence

| Level | When |
|---|---|
| `confirmed` | failing probe + explanatory state + direct kernel evidence (errno) or a successful counterfactual |
| `likely` | failing probe + explanatory state, without direct proof (e.g. a static nftables match) |
| `suspected` | state looks wrong but no probe failed (warning only) |

A successful probe overrides suspicious state, except the MTU black-hole rule
(the connection handshake is small and can succeed while large packets are
dropped). Exit codes map from the verdict: `ok`→0, `broken` (confirmed/likely)→1,
`inconclusive`→2.

## Lab coverage

Each fault and control is scored in a disposable VM (see
[`lab-topology.md`](lab-topology.md)) and proven locally with replay tests that
apply the exact lab scoring rule.

```mermaid
flowchart LR
    ctl["controls C01–C05"] --> ok["ok"]
    prx["F01"] --> p["proxy / PROXY_UNREACHABLE"]
    dns["F02 / F03"] --> d["dns / DNS_*"]
    rt["F05"] --> r["route / ROUTE_BLACKHOLE"]
    wgf["F06 / F07"] --> w["wireguard / WG_*"]
    fw["F08"] --> n["nftables / NFT_DROP"]
    mtuf["F09"] --> m["mtu / PMTU_BLACKHOLE"]
    tcpf["F10"] --> t["tcp / TCP_REFUSED"]
```
