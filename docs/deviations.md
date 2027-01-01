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

- **Date:** 2027-01-01 (pre-lab verification)
- **Assumed:** a blackhole/unreachable/prohibit route surfaces in `ip -j route
  get` as a JSON object with `"type": "blackhole"` (etc.) and exit 0.
- **Status:** unverified on a real kernel. Some kernels/iproute2 versions instead
  return an RTNETLINK **error on stderr** with a non-zero exit (e.g. "Network is
  unreachable", "Permission denied", or EINVAL for blackhole).
- **Handling:** `internal/collect/route` parses **both** forms — JSON `type`
  first, then a stderr classifier (`classifyStderr`). F05 expects
  `ROUTE_BLACKHOLE`; if the real lab shows blackhole arriving as EINVAL on
  stderr, the stderr branch already maps it, but the mapping is a guess until
  confirmed. There is no `ROUTE_UNREACHABLE` code, so an
  `unreachable` route type is reported as `ROUTE_NONE`.
- **Action when the lab runs:** capture real `ip -j route get` output for a
  blackhole/unreachable/prohibit destination, add it as a replay fixture, and
  correct the classifier + this note if it differs.


### CI-ENV-01 — Hosted CI may lack WireGuard / netns privileges

- **Date:** 2027-01-01 (pre-verification)
- **Assumed:** CI can run the `ip netns` lab (namespaces, veth, WireGuard,
  nftables) on a privileged runner.
- **Status:** unverified. GitHub-hosted `ubuntu-latest` runners often allow
  `ip netns` and `nftables`, but the `wireguard` kernel module and some
  netns operations can be restricted depending on the runner image.
- **Guardrail (agreed):** if hosted CI cannot run the lab with the required
  privileges, we **document that here and keep the lab as-is** — we do NOT
  remove WireGuard, drop namespace isolation, or otherwise weaken the lab to
  make CI pass. The unit/fixture tests run in hosted CI; the privileged lab
  runs in a disposable VM or a self-hosted/privileged runner.
- **Proposed fix (if confirmed):** gate the lab job behind a self-hosted or
  privileged runner (or a VM step), and keep hosted CI to build + vet + unit
  tests. Fill in the observed failure (module load error, permission denied,
  etc.) once the runner is exercised in a later task.

### DNS-01 — Live DNS/resolved behaviour is a design assumption until the lab confirms it

- **Date:** 2027-01-01
- **What is assumed:** the real `Querier` (`github.com/miekg/dns`, direct A
  queries) and the real `Resolved` client (`github.com/godbus/dbus/v5`, reading
  `org.freedesktop.resolve1` per-link `DNS`/`Domains`) behave as coded. Both sit
  behind interfaces (`resolve.Querier`, `resolve.Resolved`); the collector's
  diagnosis logic (F02 `DNS_HOSTS_OVERRIDE`, F03 `DNS_SERVER_UNREACHABLE`, F04
  `DNS_SPLIT_MISROUTE`, `DNS_NXDOMAIN`) is covered by fakes/recorded fixtures and
  does not depend on a live resolver.
- **Status:** the diagnosis logic is unit-verified. The two real adapters are
  exercised only against a live resolver (the VM lab), so their exact D-Bus
  property shapes (`DNS` as `a(iay)`, `Domains` as `a(sb)`) and miekg rcode
  handling are unconfirmed here.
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
- **Status:** the diagnosis logic is unit-verified; the exact `ping` wording and
  exit behaviour across distros/busybox are unconfirmed here. The collector runs
  even when TCP connect succeeds (handshakes are small), by design.
- **Action when the lab runs:** capture real `ping -M do` output for a clamped
  1300-MTU path that drops frag-needed, add it as a fixture, and correct the
  parser + this note if it differs.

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
- **Design assumption awaiting the VM:** the live `nft monitor trace` invocation
  and the nft command syntax (`meta nftrace set 1`, priority `-300`) are exercised
  only with root and a real nft. The verdict parser (`ParseTraceVerdict`) and the
  table-setup commands (`Tracer.Begin`) are unit-tested against recorded output
  through `sys.Exec`, and the confidence upgrade is unit-tested with a fake
  confirmer, so the logic is proven without root; only the live kernel behaviour
  is confirmed in the lab.

### NM-01 — NetworkManager D-Bus traversal is a design assumption

- **Date:** 2027-01-01
- **What ships:** an annotation-only collector that reads active NetworkManager
  profiles over the system D-Bus and explains where the DNS, default-route and
  MTU settings on the egress device came from. It produces no verdict; a missing
  NetworkManager service is reported as unavailable and annotates nothing.
- **Design assumption awaiting a VM checklist:** the exact D-Bus traversal
  (`ActiveConnections` → `Connection.Active.{Id,Devices,Connection}` → device
  `IpInterface` and `Settings.Connection.GetSettings`) is exercised only against a
  live NetworkManager. The `Annotate` logic is unit-tested with fixtures and a
  fake reader, so the annotation is proven without D-Bus; only the live property
  names are confirmed on a NetworkManager host.
