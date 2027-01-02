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
    run --> nft["collect/nft<br/>nft -j list ruleset · optional live --trace"]
    run --> mtu["collect/mtu<br/>DF ping probes"]
    run --> socket["collect/socket<br/>TCP connect → errno"]
    run -. annotate .-> nm["collect/nm<br/>NetworkManager D-Bus · annotation only, no verdict"]

    proxy --> exec["internal/sys.Exec<br/>real os/exec · ReplayExec in tests"]
    resolve --> exec
    route --> exec
    wg --> exec
    nft --> exec
    mtu --> exec
    socket --> dial["socket.Dialer<br/>real net.Dialer · fake in tests"]
    nm --> dbus["D-Bus (system bus)<br/>resolved · NetworkManager · faked in tests"]
    resolve --> dbus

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
  reason) rather than crashing the run or reporting a false `ok`. An unreadable
  route, for example, is rendered `unknown`, never a false `ok`.
- `collect/nm` adds no verdict: it annotates the egress device with where its
  DNS, default-route and MTU settings came from. With `--trace`, `collect/nft`
  additionally runs a live `nft monitor trace` of the probe packet to upgrade a
  matched drop/reject from `likely` to `confirmed`.

## Snapshot and diff

Two subcommands capture and compare local network state, reusing the same
collectors and the proxy-URL redaction the diagnosis path uses.

```mermaid
flowchart LR
    snap["pathwhy snapshot<br/>0600 deterministic JSON"] --> norm["normalize<br/>strip counters/handles/lifetimes · drop secrets"]
    norm --> before[("before.json")]
    norm --> after[("after.json")]
    before --> diff["pathwhy diff<br/>BEFORE [AFTER]"]
    after --> diff
    live["live state<br/>(same collectors)"] -. "diff BEFORE (no AFTER)" .-> diff
    diff --> changes["changes: add / remove / modify<br/>those on the target's path marked related"]
```

- A snapshot records links, ip rules and routes, WireGuard peers, the nftables
  ruleset, DNS, NetworkManager and (redacted) proxy settings. Volatile fields —
  counters, handshake times, lifetimes, handles — are normalized out, so two
  snapshots of unchanged state are byte-identical, and no secret is written.
- `diff` compares two snapshots, or one snapshot against live state, and lists
  what changed; changes touching the target's path are marked `related` as a
  relevance hint, not a re-derived verdict.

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

**Capping for an unreadable upstream.** A finding is capped from `confirmed` to
`likely` when an earlier stage on the path is `unknown` and could itself explain
the symptom — the evidence no longer isolates this stage as the sole cause. The
exception is a self-proving failure: a TCP refusal (an RST from the peer) is
direct kernel proof that the packet reached the service, so it stays `confirmed`
even when an upstream stage is unknown.

## Lab coverage

Each fault and control is scored on a real kernel in a privileged VM or CI
container (see [`lab-topology.md`](lab-topology.md)) and proven locally with
replay tests that apply the exact lab scoring rule.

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

Two **compound** scenarios inject a second, downstream fault on top of a primary
one, and score that the engine still reports the *earliest* cause:

```mermaid
flowchart LR
    c1["F05F10<br/>blackhole route + closed port"] --> r2["route / ROUTE_BLACKHOLE<br/>(route beats tcp)"]
    c2["F03F08<br/>dead nameserver + firewall drop"] --> d2["dns / DNS_SERVER_UNREACHABLE<br/>(dns beats nftables)"]
```

The `ip netns` fault lab cannot present a live systemd-resolved or
NetworkManager (D-Bus is not network-namespaced, so F04 skips — see
[`deviations.md`](deviations.md) RESOLVED-01). Two harnesses under
`lab/integration/` cover those real-daemon paths directly:

```mermaid
flowchart LR
    dl["lab/integration/dbus_live.sh"] --> a["live resolved + NetworkManager<br/>GetLink · dns-data over system D-Bus"]
    tl["lab/integration/trace_live.sh"] --> b["live nft monitor trace in F08<br/>upgrades a drop to confirmed"]
```

The [`lab` workflow](../.github/workflows/lab.yml) runs the fault lab and
`trace_live.sh` on a privileged runner and `dbus_live.sh` in a clean container,
on demand and weekly, kept out of the fast `ci` workflow.
