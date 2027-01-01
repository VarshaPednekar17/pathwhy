# Lab run lifecycle and cleanup scoping

`lab/run.sh` must **never leave namespaces behind** and must **never touch
network state it does not own**. Both are enforced by an ownership model.

## Ownership tags

Everything a run creates carries a fixed prefix and the owning `run.sh` PID:

```
namespaces :  pwlab_<ownerpid>_<token>_<role>     role = c | r | s
state dir  :  /run/pathwhy-lab/<ownerpid>_<token>/
child procs:  started with  PWLAB_CHILD <token>  in argv; PIDs recorded
```

## Per-run teardown (always)

`run.sh` installs `trap` handlers on `EXIT`, `INT` and `TERM`. Teardown
(`cleanup_run`) runs on every exit path and:

1. kills **only recorded child PIDs**, and only if their argv still carries
   `PWLAB_CHILD` + this run's token (guards against PID reuse);
2. deletes **only recorded namespaces**, each re-checked against the `pwlab_`
   prefix before deletion;
3. removes **only** the `/etc/netns/<ns>` dirs it created;
4. removes the run's state dir.

After each iteration `assert_no_leftovers` greps `ip netns list` for
`pwlab_<ourpid>_` and fails the run loudly if anything remains: `sudo lab/run.sh C01 --repeat 20`
must report a clean harness.

## Startup stale-sweep (strictly scoped)

`sweep_stale` runs before each iteration and removes leftovers from **crashed
earlier runs** — but only those it can prove are pathwhy-owned and abandoned:

- a namespace is eligible **only** if its name matches
  `^pwlab_<digits>_<hex>_[crs]$` **and** the parsed owner PID is neither the
  current run nor a live process;
- foreign namespaces (`docker0`, `br-*`, anything without the prefix, anything
  with a non-numeric PID or bad role) are **never enumerated for deletion**;
- stale child PIDs are killed only when their argv still proves ownership via
  the marker + that run's token.

These decisions live in pure functions (`pwlab_owner_of_name`,
`pwlab_name_is_stale`) that `lab/lib/selftest.sh` unit-tests **without root and
without creating any namespaces** — the proof that the sweep cannot clobber
unrelated namespaces:

```
bash lab/lib/selftest.sh
```

## Why this matters

The lab needs root and mutates network state, so a buggy cleanup could
disrupt the host. Scoping every destructive action to the `pwlab_` prefix + owner
PID keeps the blast radius inside the lab's own objects, even across crashes.
