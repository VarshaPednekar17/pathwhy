# Name check: `pathwhy`

Working-name availability check. Checked 2027-01-01.

## Summary

`pathwhy` is **clear enough to proceed** on package registries (PyPI, crates.io,
npm all free) and as a GitHub **org/user handle** (`github.com/pathwhy` → 404,
unclaimed). The only collision is that two unrelated projects already use
`pathwhy` as a **repo name** under their own owners, in different problem
domains. Neither blocks us, but the bare word is not distinctive.

Recommendation: keep `pathwhy` for v1. It is published under the owner's own
account at `github.com/VarshaPednekar17/pathwhy`. Revisit only if we later want a
unique, ungoogleable name; the unclaimed `pathwhy` handle remains available if a
dedicated org is ever preferred.

## Findings

| Registry / namespace | Query | Result | Notes |
|---|---|---|---|
| GitHub user/org handle | `github.com/pathwhy` | **free** (HTTP 404) | handle appears unclaimed |
| GitHub repo name | code search `pathwhy in:name` | **2 existing repos** | see below — different domains |
| PyPI | `pypi.org/pypi/pathwhy/json` | **free** (404) | |
| crates.io | API `crates/pathwhy` | **free** ("does not exist") | |
| npm | `registry.npmjs.org/pathwhy` | **free** (404) | not our registry, checked for CLI-name hygiene |
| AUR | rpc search `pathwhy` | **free** (0 results) | |
| Arch `extra`/`community` | packages.archlinux.org search | no package found | search page returned 200; no matching package |
| Debian | packages.debian.org search | no package found | search page returned 200; no matching package |

### Existing GitHub repos named `pathwhy`

- `umpty/pathwhy` — "Explains why a user or process can or cannot read, write,
  execute, create or delete a path." (filesystem **path permissions**)
- `Ahmadkashif/pathwhy` — "Shows which step of a JSONPath address finds nothing,
  and suggests a change that works." (**JSONPath** debugging)

Both share the "explain *why* a path fails" framing but neither is network path
diagnosis. No overlap in registries or CLI binaries. Collision is name-only at
the repo level, not the handle or package level.

## Caveats

- Distro "no package found" is from the search pages returning HTTP 200 with no
  match; treat as *no known package*, not an authoritative registry miss.
- GitHub handle availability (404) is not a reservation. Claim it before first
  public push if we commit to the name.

## Decision

Proceeding with `pathwhy` as the working name. The module path is
`github.com/VarshaPednekar17/pathwhy` (matching the published repository), so
`go install github.com/VarshaPednekar17/pathwhy/cmd/pathwhy@latest` works. Update
this file and `go.mod` together if the name or owner ever changes.
