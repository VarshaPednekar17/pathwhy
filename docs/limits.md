# Known limitations

What `pathwhy` does only partially or not at all. These are deliberate scope
limits, not bugs — listed so the output is read with the right caveats. Whenever
one of these could explain a symptom, the engine prefers `inconclusive` over a
confident guess.

## Diagnosis scope

- **One cause is reported — the earliest broken stage.** Later stages are marked
  `skipped`, not separately diagnosed.
- **Without `--trace`, an nftables match is reported at `likely`.** It comes from
  a static read of `nft -j list ruleset`. `--trace` confirms the match against a
  live `nft monitor trace` of the probe packet and upgrades it to `confirmed`;
  that path briefly creates a mark-only trace table (the only system change
  `pathwhy` ever makes) and deletes it on every exit path, including
  SIGINT/SIGTERM. Both the static read and the live `--trace` upgrade are
  validated on a real kernel: `pathwhy check --trace` against a real firewall
  drop reports `confirmed` with a `live trace verdict: drop` and leaves no trace
  table behind. See [`deviations.md`](deviations.md) (NFT-TRACE-01).
- **A reachable proxy is not diagnosed past.** When an applicable `*_proxy` points
  at a proxy that is reachable, the target beyond it is reported untested
  (`PROXY_TARGET_UNTESTED` warning) rather than probed through the proxy.
- **`diff` lists changed objects and marks those on the target's path**, but it
  does not re-derive a full before/after verdict — a stored snapshot holds
  configuration, not a live probe result. A change marked `related` is a
  relevance hint, not proof of cause.

## Privileges and identity

Resolved in `internal/engine/context.go`; surfaced as `warnings` in the output.

- **UID precedence:** `--uid` > `$SUDO_UID` > the current real UID.
- **Cannot drop privileges when unprivileged.** If `--uid N` names a different
  user and `pathwhy` is not running as root (euid ≠ 0), the socket connect still
  runs as the current user (warning `CTX_UID_NOT_DROPPED`). The route lookup
  still honors the UID via `ip route get … uid N`, but a per-UID nftables `skuid`
  rule may not be reproduced.
- **`--pid`** sources the proxy environment from that process (and the nearest
  ancestor owned by `$SUDO_UID`) and records the pid; it does not yet adopt that
  process's UID for the probe.
- **Malformed `$SUDO_UID`** falls back to the current UID with warning
  `CTX_BAD_SUDO_UID`.
- Reading the nftables ruleset, WireGuard state and some routing rules needs
  root; without the capability the stage is `unknown`, never a false `ok`. Run
  with `sudo` for the full picture.

## Probing

- **MTU needs ICMP.** The path-MTU black-hole check relies on DF echo replies. If
  ICMP is filtered end-to-end the MTU stage is `unknown`, never a guess.
- **Address family** (`-4` / `-6`) is accepted but not yet applied.

## Out of scope

- UDP/QUIC, TLS certificate and HTTP-status errors, throughput and latency,
  PAC/browser proxy settings, and the remote host's internals.
- Entering another network or mount namespace (a container): detection that
  returns `inconclusive` is not yet implemented.

Several collectors talk to the kernel and system services (`ip route get`,
systemd-resolved over D-Bus, `wg`, `nft`, `ping`, NetworkManager over D-Bus).
Their parsing is validated against recorded fixtures in the unit tests, and their
live behaviour is confirmed on a real kernel: the `ip netns` fault lab covers the
route, DNS (`getent` + direct query), WireGuard, nftables (static read **and**
the live `--trace` upgrade), MTU and TCP paths, and a separate D-Bus harness
(`lab/integration/dbus_live.sh`) covers the systemd-resolved and NetworkManager
adapters against live daemons. The one thing still not exercised end to end is the
**F04 split-DNS scenario inside the netns lab** — systemd-resolved is not
namespaced, so that scenario skips (the resolved adapter it uses is validated
separately). See [`deviations.md`](deviations.md) (RESOLVED-01).
