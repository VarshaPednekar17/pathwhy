# pathwhy

**`pathwhy check HOST:PORT` finds the first broken stage between a Linux process
and a TCP service, shows the evidence, and says how sure it is.**

When "the VPN is up but the site won't load," the cause could be a proxy
variable, DNS, a route, WireGuard, an nftables rule, the path MTU, or the socket
itself. Each of `ip`, `resolvectl`, `nft`, `wg` and `ss` shows one layer of raw
state; stitching them into a single answer is manual and error-prone.

`pathwhy` probes the connection once, reads the local configuration each layer
depends on, and returns **one verdict with linked evidence** — the earliest
broken stage on the path. When the evidence isn't enough to be sure, it says
`inconclusive` and names the last stage known to work. A confidently wrong
answer is the worst outcome, so it never guesses.

It is read-only: it may *suggest* a command but never runs one.

## Example

A real run against a closed local port (no privileges):

```
$ pathwhy check 127.0.0.1:9 --timeout 1s
pathwhy  127.0.0.1:9  (uid 1000)

  ok       proxy      none applies
  ok       dns        literal address
  ok       route      dev lo, table main
  ok       wireguard  route does not use WireGuard
  unknown  nftables   nftables not readable
  ok       mtu        large packets pass
  BROKEN   tcp        connect refused (ECONNREFUSED)

BROKEN at tcp [confirmed]  TCP_REFUSED
  evidence  connect refused (ECONNREFUSED)
  evidence  dev lo, table main
  try       confirm a service is listening on 127.0.0.1:9
```

Each stage is `ok`, `broken`, `skipped` (downstream of the cause) or `unknown`
(could not inspect — here, reading the nftables ruleset needs root). Run with
`sudo` for the full picture; `pathwhy` degrades to `unknown` rather than failing
when it lacks a capability.

## How it works

`pathwhy` walks the path a TCP connection actually takes, in order:

```
proxy → dns → route → wireguard → nftables → mtu → tcp
```

For each stage it reads the relevant local state (through `ip`, `getent`,
systemd-resolved over D-Bus, `wg`, `nft`, `ping`) and, once, opens a real socket
to the target. It then reports the **earliest** broken stage as the root cause
and marks every later stage `skipped` — a downstream symptom (a TCP timeout
caused by a missing WireGuard route, say) never masquerades as the cause. Where
NetworkManager manages the egress device, it also annotates where that device's
DNS, default-route and MTU settings came from — context only, never a verdict.

Every verdict carries:

- a **confidence** — `confirmed` (a failing probe plus state that explains it,
  e.g. an errno or a successful counterfactual) or `likely` (state strongly
  implies it but without direct kernel proof);
- **evidence** — the specific state and probe results it reasoned from;
- a suggested fix.

Secrets never appear in output: proxy credentials are redacted, and WireGuard
private and preshared keys are dropped at parse time (only a public-key
fingerprint is kept).

## Install

A single static binary, no CGo. Prebuilt `linux/amd64` and `linux/arm64`
binaries are attached to each [release](../../releases); download one and verify
its checksum:

```sh
v=v0.1.0; arch=amd64   # or arm64
base="https://github.com/VarshaPednekar17/pathwhy/releases/download/$v"
curl -fLO "$base/pathwhy-linux-$arch"
curl -fLO "$base/SHA256SUMS"
sha256sum --check --ignore-missing SHA256SUMS      # must print: pathwhy-linux-amd64: OK
install -m 0755 "pathwhy-linux-$arch" ~/.local/bin/pathwhy
```

With a Go toolchain (1.26+) instead:

```sh
go install github.com/VarshaPednekar17/pathwhy/cmd/pathwhy@latest
# or from a clone:
CGO_ENABLED=0 go build -o pathwhy ./cmd/pathwhy
```

`scripts/build-release.sh` reproduces the stripped, fully static release binaries
(no CGo, no shared libraries) and their `SHA256SUMS` locally; they run on a fresh
Debian, Ubuntu or Fedora with no runtime install.

The commands it shells out to (`ip`, `getent`, `wg`, `nft`, `ping`) are each
optional; a missing one degrades its stage to `unknown`. Reading the nftables
ruleset, WireGuard state and some routing rules needs elevated privileges — run
under `sudo`, or grant the binary `CAP_NET_ADMIN`+`CAP_NET_RAW`; without them
those stages report `unknown`, never a false `ok`.

## Usage

```
pathwhy check HOST:PORT [--json] [--uid N] [--pid N] [--trace]
                        [--scheme http|https] [--timeout 5s] [--deadline 20s] [-v]
pathwhy snapshot [-o FILE] [--target HOST:PORT]... [--pid N]
pathwhy diff BEFORE [AFTER] [--target HOST:PORT] [--json]
pathwhy version
```

IPv6 literals use `[addr]:port`.

`snapshot` captures the local network configuration to a private (0600) JSON file
— links, ip rules and routes, WireGuard peers, the nftables ruleset, DNS and
proxy settings — with volatile fields stripped and no secrets. `diff` compares
two snapshots (or one against live state) and lists what changed, marking the
changes that touch the target's path.

| Flag | Meaning |
|---|---|
| `--json` | Emit the report as JSON (schema below) instead of text |
| `--uid N` | Probe as this user. Defaults to `$SUDO_UID`, else the current user |
| `--pid N` | Take the proxy environment and UID from this process |
| `--scheme` | Force the proxy variable to use (default by port: 443→https, 80→http, else `all_proxy`) |
| `--trace` | Permit a temporary nftables trace table (the only flag that may change system state) |
| `--timeout` / `--deadline` | Per-probe / whole-run time limits |
| `-v` | Print every evidence item, not just the root cause's |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Path works (warnings allowed) |
| 1 | Broken, confidence `confirmed` or `likely` |
| 2 | Inconclusive |
| 3 | Usage error |
| 4 | Internal error |

### JSON output

`--json` emits a stable report validated by
[`schema/check.schema.json`](schema/check.schema.json) (JSON Schema draft
2020-12): `verdict`, a `root_cause` finding, every `stages[]` entry, the
`evidence[]` items each finding cites, `warnings[]`, and `context`. It is meant
to be piped into other tooling.

## What it diagnoses

| Stage | Detects | Codes |
|---|---|---|
| proxy | An applicable `*_proxy` whose proxy is unreachable, refused or malformed; honors `no_proxy` and curl's variable precedence | `PROXY_UNREACHABLE`, `PROXY_REFUSED`, `PROXY_MALFORMED` |
| dns | A stale `/etc/hosts` entry shadowing DNS, an unreachable nameserver, a systemd-resolved split-DNS misroute, or `NXDOMAIN` | `DNS_HOSTS_OVERRIDE`, `DNS_SERVER_UNREACHABLE`, `DNS_SPLIT_MISROUTE`, `DNS_NXDOMAIN` |
| route | A blackhole, prohibited, or missing route (honoring per-uid and per-dport rules) | `ROUTE_BLACKHOLE`, `ROUTE_PROHIBIT`, `ROUTE_NONE` |
| wireguard | The destination is in no peer's AllowedIPs, or the peer never completed a handshake | `WG_NO_ALLOWED_IP`, `WG_NO_HANDSHAKE` |
| nftables | A drop/reject rule that matches the flow | `NFT_DROP`, `NFT_REJECT` |
| mtu | A path-MTU black hole (small packets pass, larger ones vanish with no "fragmentation needed" reply) | `PMTU_BLACKHOLE` |
| tcp | The connection is refused, unreachable, or times out | `TCP_REFUSED`, `TCP_UNREACHABLE`, `TCP_TIMEOUT` |

## Limits

- **It reports one cause — the earliest broken stage.** Later stages are
  `skipped`, not separately diagnosed.
- **Without `--trace`, an nftables match is reported at `likely`** (read from the
  static ruleset). `--trace` confirms it against a live `nft monitor trace` of the
  probe packet and upgrades it to `confirmed`; that is the only path that touches
  system state, and the mark-only trace table it creates is removed on every exit,
  including SIGINT/SIGTERM.
- **`diff` lists changed objects and marks those on the target's path; it does
  not re-derive a full before/after verdict** (that needs a live probe, which a
  stored snapshot does not hold).
- **MTU probing needs ICMP.** If ICMP is filtered end-to-end the MTU stage is
  `unknown`, never a guess.
- **Address-family selection** (`-4` / `-6`) is accepted but not yet applied.
- **Out of scope:** UDP/QUIC, TLS certificate and HTTP-status errors, throughput
  or latency, PAC/browser proxy settings, the remote host's internals, and
  entering another network namespace (a container) — which it detects and
  reports as `inconclusive`.

See [`docs/limits.md`](docs/limits.md) for detail and
[`docs/deviations.md`](docs/deviations.md) for kernel behaviors the test lab is
meant to confirm.

## Testing

Two independent layers:

- **Unit / golden / schema / replay tests** — `go test ./...`. These run
  anywhere, with no privileges or network: every collector is exercised against
  *recorded* command output through the `internal/sys.Exec` interface, and the
  renderers against golden files.
- **The `ip netns` fault lab** (`lab/`) builds real namespaces with veth,
  WireGuard and nftables, injects a single fault, runs `pathwhy check --json`
  inside the client namespace, and scores the verdict against an oracle. **It
  needs root and changes network state — run it only in a disposable VM or a
  privileged CI runner**, never on a machine you care about:

  ```sh
  sudo lab/run.sh C01 --repeat 20      # must end with no leftover namespaces
  ```

  Every control, single fault and compound case is scored against an oracle on a
  real kernel (F04 skips by default — see `docs/deviations.md`). Two further
  real-kernel harnesses live in `lab/integration/`: `dbus_live.sh` drives live
  systemd-resolved and NetworkManager daemons and runs the build-tagged adapter
  tests (`go test -tags dbusintegration`) against them, and `trace_live.sh`
  confirms the live `--trace` `nft monitor trace` upgrade in the F08 topology and
  that it leaves no trace table behind. The
  [`lab` workflow](.github/workflows/lab.yml) runs the fault lab plus `--trace` on
  a privileged runner and the D-Bus harness in a clean container (manual or
  weekly), separately from the fast
  [`ci` workflow](.github/workflows/ci.yml) so ordinary pushes stay quick.

Lab accuracy is not real-world accuracy; it is a regression harness for the
diagnosis logic.

## Repository layout

```
cmd/pathwhy            CLI entry point (dispatch, check, version, exit codes)
internal/graph         data model: stages, evidence, findings, report
internal/render        text + JSON renderers
internal/sys           Exec interface + recorded-output replay
internal/collect/…     proxy, resolve (DNS), route, wireguard, nft, mtu, socket, nm
internal/engine        probe context, collection, earliest-broken selection
internal/snapshot      local-state capture, normalization, and diff
schema/                JSON Schema for check output
lab/                   ip netns fault lab: topology, scenarios, scorer
lab/integration/       live-daemon harnesses: D-Bus adapters, --trace
docs/                  architecture, diagrams, limits, deviations
```

`pathwhy` is a working name.
