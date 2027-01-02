# Deviations

Record here any place the kernel, a tool, or the CI environment behaves
differently from the design assumptions. Do not fake results or
weaken the lab to work around a limitation — document it and propose a fix.

Format per entry: **ID — short title**, date, what was assumed, what was
observed, impact, proposed fix.

---

## Open / known constraints

### RESOLVED-01 — Running systemd-resolved inside the lab (the "resolved problem")

- **Date:** 2027-01-01 (resolved-isolation spike)
- **Problem:** `ip netns` isolates the network but **not** D-Bus or systemd. The
  F04 test (split-DNS via resolved) needs `org.freedesktop.resolve1`, but inside
  `ip netns exec` that name resolves to the **host's** resolved on the host's
  D-Bus, which would query the host's network — a silently wrong result. A naive
  F04 cannot be trusted.
- **Approach A (preferred):** run a **private** `systemd-resolved` for the lab —
  a private mount + network namespace, a private `dbus-daemon`, and resolved
  pointed at a sentinel upstream. Implemented as
  [`lab/spikes/resolved_spike.sh`](../lab/spikes/resolved_spike.sh), which
  **proves isolation**: the private resolved's only upstream answers
  `probe.pathwhy.test → 192.0.2.123`, a name the host resolver does not know, so
  a query returning that IP proves it reached the private resolved, not the host.
- **Status:** the spike script and its sentinel DNS helper
  (`lab/helpers/dns_sentinel.py`) are written and syntax-checked, but **not yet
  run on a real kernel** — it needs root in a disposable VM, which is out of
  reach in the current dev environment (and our rules forbid running the lab on a
  real machine). Run it in the VM/CI lab with:

  ```sh
  sudo lab/spikes/resolved_spike.sh     # PASS => Approach A works on this host
  ```

  Record the real outcome here once run, with the distro/kernel and the
  `resolved`/`dbus-daemon` versions.

- **Fallback (Approach B), if Approach A fails on a given host:** run **F04
  only** inside a `systemd-nspawn` container or a full VM, where resolved and
  D-Bus are genuinely private. This is heavier but isolation is guaranteed by
  construction. Known risk for Approach A: some distros ship `systemd-resolved`
  expecting to be started by systemd (socket activation, `/run/systemd`
  assumptions, `DynamicUser`), so launching the binary directly against a private
  bus may need extra setup (machine-id, D-Bus policy under
  `/etc/dbus-1/system.d/`, `DNSStubListener` behavior).
- **Not a substitute:** a **recorded D-Bus fixture** is useful for the DNS
  *unit* tests, but it does **not** count as a lab pass for F04 — only
  a real private-resolved query does.


### ROUTE-01 — How `ip route get` reports an admin route type

- **Date:** 2027-01-01 (pre-lab verification); validated 2027-01-02.
- **Assumed:** a blackhole/unreachable/prohibit route surfaces in `ip -j route
  get` as a JSON object with `"type": "blackhole"` (etc.) and exit 0.
- **Status:** **validated on a real kernel** (iproute2 6.1.0, Linux 7.2). The F05
  scenario installs a blackhole route and `pathwhy` reports `ROUTE_BLACKHOLE`
  end to end, scored correct. The collector parses **both** forms anyway — JSON
  `type` first, then a stderr classifier (`classifyStderr`) — so a kernel that
  reports the condition on stderr with a non-zero exit is still handled. There is
  no `ROUTE_UNREACHABLE` code, so an `unreachable` route type is reported as
  `ROUTE_NONE`.
- **Note:** validation was in a privileged Linux container over the host kernel
  (real `ip`, real netns), equivalent to a VM for this purpose. The
  prohibit/unreachable variants are not yet separately scored.


### CI-ENV-01 — Hosted CI may lack WireGuard / netns privileges

- **Date:** 2027-01-01 (pre-verification); updated 2027-01-02.
- **Assumed:** CI can run the `ip netns` lab (namespaces, veth, WireGuard,
  nftables) on a privileged runner.
- **Status:** the **full lab is validated on a real kernel** — all controls
  (C01–C05), all single faults (F01–F03, F05–F10) and both compound cases
  (F05F10, F03F08) score correct with no namespace leaks, repeated runs included,
  in a privileged Linux container over the host kernel (real `ip`/`wg`/`nft`,
  WireGuard module loaded). F04 skips by default (RESOLVED-01). The remaining
  question is only whether a **GitHub-hosted** `ubuntu-latest` runner exposes the
  same: `ip netns` and `nftables` are normally allowed, but the `wireguard`
  module load depends on the runner image.
- **How it is wired:** `.github/workflows/lab.yml` runs the lab on
  `ubuntu-latest` under `sudo` (manual `workflow_dispatch` and a weekly cron),
  kept out of the fast `ci` workflow so pushes stay quick. It loads the
  `wireguard` module and runs each scenario at `--repeat 3`.
- **Guardrail:** if a hosted runner cannot load WireGuard or create namespaces,
  we **keep the lab as-is and record it here** — we do NOT remove WireGuard, drop
  namespace isolation, or otherwise weaken the lab to make a runner pass. Fill in
  the observed failure once the hosted `lab` workflow is first exercised.

### DNS-01 — Live DNS/resolved behaviour is a design assumption until the lab confirms it

- **Date:** 2027-01-01
- **What is assumed:** the real `Querier` (`github.com/miekg/dns`, direct A
  queries) and the real `Resolved` client (`github.com/godbus/dbus/v5`, reading
  `org.freedesktop.resolve1` per-link `DNS`/`Domains`) behave as coded. Both sit
  behind interfaces (`resolve.Querier`, `resolve.Resolved`); the collector's
  diagnosis logic (F02 `DNS_HOSTS_OVERRIDE`, F03 `DNS_SERVER_UNREACHABLE`, F04
  `DNS_SPLIT_MISROUTE`, `DNS_NXDOMAIN`) is covered by fakes/recorded fixtures and
  does not depend on a live resolver.
- **Status:** the diagnosis logic is unit-verified; the `getent` and direct
  `miekg` query paths are **validated on a real kernel** (2027-01-02): F02
  (`DNS_HOSTS_OVERRIDE`, via the per-netns hosts file) and F03
  (`DNS_SERVER_UNREACHABLE`, via a real direct A query to a dead nameserver) both
  score correct. The **resolved D-Bus adapter is now also validated** against a
  live systemd-resolved (`lab/integration/dbus_live.sh` +
  `TestLiveResolvedLinks`): `DBusResolved.Links` reads a configured link's
  per-link `DNS` (`a(iay)`) and `Domains` (`a(sb)`) and `RoutesName` agrees.
- **Fixed during validation — `ListLinks` does not exist.** The adapter called
  `org.freedesktop.resolve1.Manager.ListLinks`, which no systemd-resolved
  provides (it was an unverified design assumption); the live Manager has only
  `GetLink(ifindex) -> path`. The adapter now enumerates the host interfaces and
  calls `GetLink` for each, so it had **never** worked against a real resolved
  before this. The full F04 split-misroute *scenario* in the netns lab still
  skips (RESOLVED-01), but the adapter it depends on is now proven.
- **F04 / RESOLVED-01 interaction:** `DNS_SPLIT_MISROUTE` needs systemd-resolved's
  per-link view over the **system** D-Bus bus, which is **not** network-namespaced.
  A pathwhy probe inside the client netns therefore talks to the *host's* resolved,
  not one scoped to the lab links, so the netns lab cannot present a per-link split
  configuration to the probe. `lab/scenarios/F04.sh` **skips** by default (via
  `scenario_skip`) with this reason rather than weakening the lab or faking a
  pass. F04's detection is proven by the recorded-fixture unit tests
  (`TestF04SplitMisroute`, `TestSplitRoutedIsNotMisroute`), which the design
  explicitly sanctions. Set `PWLAB_RESOLVED=1` only on a host specifically prepared
  so the probe's resolved view matches the lab links.
- **Action when the lab runs:** capture a real resolved D-Bus dump and a real
  `miekg` exchange for a reachable/unreachable/NXDOMAIN server; add them as
  fixtures and correct the adapters + this note if they differ.

### GO-VER-01 — Build toolchain raised to Go 1.26

- **Date:** 2027-01-01
- **What changed:** adding `github.com/miekg/dns` and `github.com/godbus/dbus/v5`
  (and their `golang.org/x/*` transitive deps) raised the module's `go` directive
  to `1.26`. CI `setup-go` and the README build note were updated to match.
- **Why it is safe:** pathwhy ships as a static `CGO_ENABLED=0` binary, so end
  users on fresh Debian/Ubuntu/Fedora run the prebuilt binary and never need the
  build toolchain. The Go version is a build/CI concern only.

### MTU-01 — Path-MTU probing via `ping` is a design assumption until the lab confirms it

- **Date:** 2027-01-01
- **What is assumed:** the real `ExecPinger` runs `ping -M do -s <payload> -c 1 -W
  <wait>` and reads its output: " 0% packet loss" ⇒ replied, "frag needed" ⇒ an
  ICMP fragmentation-needed reply, "message too long" ⇒ the payload exceeds the
  LOCAL interface MTU (not a path signal). The black-hole rule (small replies,
  large vanish repeatedly, no frag-needed) and the ICMP-filtered ⇒ `unknown`
  case live in `internal/collect/mtu` and are unit-tested with a fake Pinger.
- **Status:** **validated on a real kernel** (iputils `ping`, Linux 7.2,
  2027-01-02). The F09 scenario clamps a downstream link to MTU 1300 and drops
  the ICMP frag-needed replies; small packets and the TCP handshake get through
  while large DF probes vanish, and `pathwhy` reports `PMTU_BLACKHOLE`, scored
  correct. The collector runs even when TCP connect succeeds, by design.
- **Fixed during validation — WireGuard egress MTU:** on a WireGuard egress
  (`wg0` MTU 1420) a DF probe larger than the interface MTU makes `ping` print
  `local error: message too long` (EMSGSIZE) and exit non-zero — the kernel
  refuses to emit it rather than it vanishing on the path. The collector was
  misreading that as a black hole; it now treats "message too long" as a local
  egress-MTU cap (`PingResult.LocalLimit`) and reports the stage `ok`, since TCP
  and PMTUD adapt to the interface MTU. The real-output parse is now covered by
  a unit test, and the healthy WireGuard controls (C01–C05) score `ok`.

### NFT-TRACE-01 — `--trace` live capture needs root; parsing is fixture-tested

- **Date:** 2027-01-01
- **What ships:** without `--trace` the nftables collector reads
  `nft -j list ruleset` and reports a matching drop/reject at `likely`. With
  `--trace` it creates `inet pathwhy_trace_<pid>` (an early output chain whose one
  rule marks the probe flow with `meta nftrace set 1` and adds no verdict of its
  own), sends one SYN while watching `nft monitor trace`, parses the terminal
  verdict, deletes the table, and — on a traced drop/reject — upgrades the finding
  to `confirmed`. The table is deleted on return, on a deferred path, and from a
  SIGINT/SIGTERM handler; stale tables from a crashed run are swept at startup. So
  no trace table survives the run.
- **Validated (2027-01-02):** both paths are confirmed on a real kernel
  (nftables 1.0.9). The **static** read is scored by F08 (`NFT_DROP` from
  `nft -j list ruleset`). The **live `--trace`** path was exercised end to end in
  the F08 topology: `pathwhy check <target> --trace` creates the mark-only trace
  table, runs `nft monitor trace`, dials, and upgrades the finding to
  `confirmed` with the evidence `live trace verdict: drop`; afterwards no
  `pathwhy_trace_*` table is left behind. The verdict parser and table setup
  remain unit-tested for the parse details.

### NM-01 — NetworkManager D-Bus traversal is a design assumption

- **Date:** 2027-01-01
- **What ships:** an annotation-only collector that reads active NetworkManager
  profiles over the system D-Bus and explains where the DNS, default-route and
  MTU settings on the egress device came from. It produces no verdict; a missing
  NetworkManager service is reported as unavailable and annotates nothing.
- **Validated (2027-01-02):** the full D-Bus traversal (`ActiveConnections` →
  `Connection.Active.{Id,Devices,Connection}` → device `IpInterface` and
  `Settings.Connection.GetSettings`) is confirmed against a live NetworkManager
  by `lab/integration/dbus_live.sh` + `TestLiveNetworkManagerRead`: `DBusNM.Read`
  returns the active profile's device, `ignore-auto-dns`, `never-default` and DNS
  servers, and `Annotate` turns them into device evidence.
- **Fixed during validation — DNS servers were never read.** `applySettings`
  parsed `ignore-auto-dns`, `never-default` and `mtu` but never the DNS servers,
  so `Profile.DNS` (which `Annotate` advertises as `dns=…`) was always empty. It
  now reads the `dns-data` key (`as`, the human-readable form; the legacy `dns`
  key is packed `au`) for both `ipv4` and `ipv6`.

### LAB-TOOLS-01 — tool behaviours the first real lab run surfaced

- **Date:** 2027-01-02 (first real-kernel lab run)
- **Context:** the `ip netns` lab had been syntax-checked but never run on a real
  kernel. The first run (iproute2 6.1.0, wireguard-tools, nftables 1.0.9)
  surfaced three places where a tool is stricter than the lab assumed. None are
  `pathwhy` bugs; all are fixed in the lab, which still injects the same faults.
- **`wg set … allowed-ips` needs a canonical network address.** The topology
  passed the overlay as a 3-octet prefix (`10.x.0/24`); `wg` rejects that with
  "Unable to parse IP address" and wants `10.x.0.0/24`. `ip route` accepts the
  short form, so only the WireGuard call failed. Fixed in `lab/lib/topology.sh`.
- **A `/24` on `wg0` collides with the explicit overlay route.** Giving the
  client's `wg0` a `/24` address auto-installs a connected `/24` route, so the
  scenario's explicit `ip route add <overlay>/24 dev wg0` then fails with
  "File exists". The client now takes a `/32` on `wg0` (the standard
  point-to-point WireGuard form) and keeps the explicit overlay route.
- **`nft` rejects a chain named `fwd`.** `fwd` is a reserved statement keyword
  (the netdev forward statement), so `nft add chain … fwd { … }` is a syntax
  error. The F07 forward-hook chain is renamed `fwdchain`.
- **Oracle gap:** `lab/expected.yaml` was missing the C02 control entry, so the
  scorer had nothing to match. C02's verdict (`ok`, via a `no_proxy` exemption)
  was confirmed on the real kernel before the entry was added — the oracle was
  completed, not bent to fit.
