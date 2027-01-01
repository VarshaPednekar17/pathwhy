# Lab topology

The fault lab (`lab/`) builds three network namespaces joined by veth pairs, with
a WireGuard overlay between client and server. Every address, port, interface
name and the target hostname is **randomized per run** from a logged seed, so the
engine cannot key off fixed values.

> Editable source: [`diagrams/lab-topology.excalidraw`](diagrams/lab-topology.excalidraw)
> (open at [excalidraw.com](https://excalidraw.com)). Mermaid below renders on GitHub.

```mermaid
flowchart LR
    subgraph C["client ns"]
      direction TB
      CUL["CR.2"]
      CWG["wg0 = WG.2"]
    end
    subgraph R["router ns — ip_forward=1"]
      direction TB
      RCL["CR.1"]
      RSV["RS.1"]
    end
    subgraph S["server ns"]
      direction TB
      SUL["RS.2"]
      SWG["wg0 = WG.1"]
      SVC["service = WG.20:SVC_PORT<br/>(TCP echo)"]
    end

    CUL -- veth --- RCL
    RSV -- veth --- SUL
    CWG -. "WireGuard (UDP WG_PORT)<br/>AllowedIPs WG_NET/24" .- SWG

    probe["pathwhy check runs here"] -.-> C
```

## How a run maps to names and addresses

| Symbol | Meaning | Example (randomized) |
|---|---|---|
| `CR_NET` | client↔router /24 | `10.37.12` |
| `RS_NET` | router↔server /24 | `10.37.140` |
| `WG_NET` | WireGuard overlay /24 | `10.91.0` |
| `WG_SERVICE` | service address on the overlay | `WG_NET.20` |
| `SVC_PORT` | TCP echo port | 20000–59999 |
| `WG_PORT` | WireGuard UDP listen port | 20000–59999 |
| `TARGET` | what `pathwhy check` is given | `svc-xxxx.lab.test:SVC_PORT` |

Namespaces are named `pwlab_<ownerpid>_<token>_<role>` (`role` = `c`/`r`/`s`).
The fixed `pwlab_` prefix plus the owner PID is how cleanup stays **scoped to
pathwhy-owned namespaces only** — see [`run-lifecycle.md`](run-lifecycle.md).

## C01 (clean control)

C01 injects nothing: the client resolves `TARGET_HOST` via its per-namespace
`hosts` file to `WG_SERVICE`, routes it over `wg0`, the handshake completes, and
the TCP echo service accepts. Expected verdict: `ok` (see `lab/expected.yaml`).
