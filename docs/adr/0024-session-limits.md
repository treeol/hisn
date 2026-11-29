# ADR 0024 — Session limits (cgroup v2)

Status: accepted (2026-11-29)
Context: docs/plans/0.7.0-limits.md

## Decision

hisn 0.7.0 adds optional per-session resource limits, applied as a
transient systemd user scope around the supervisor (`systemd-run
--user --scope -p Delegate=yes --unit hisn-<id>.scope`, "Mechanism S"
in the plan). The scope is delegated to the supervisor, which creates
`supervisor/` and `session/` cgroups; memory, cpu and pids controllers
are enabled with internal-only propagation, and the supervisor parks
itself in `supervisor/`.

Key properties:

- **Fail closed.** Without a systemd user manager, cgroup v2,
  `nsdelegate`, or delegation — or below kernel 5.14 (`cgroup.kill`):
  limits sessions fail with exit 125 `E_LIMITS_UNAVAILABLE` and no
  session directory. Requests for limits that cannot be applied are
  never silently dropped (invalid merge values are errors, never
  ignored).
- **No-limits path unchanged.** When no limits are set, the session
  runs exactly as in 0.6.7: no scope, no cgroup namespace, no new
  journal records.
- **Workloads see the session's cgroup view.** When limits are
  active, every workload enters its own private cgroup namespace
  rooted at `session/` and reads exactly `0::/` in
  `/proc/self/cgroup`. Mechanically: execs and services unshare
  `CLONE_NEWCGROUP` in `child_c` (after placement in `session/`
  via clone3 primary, self-move fallback); the main command is
  placed in `session/` by init, which then unshares its own
  `CLONE_NEWCGROUP` (`init.rs`). The pre-opened namespace fd
  cannot be reused: it was opened before init's unshare, so
  `setns(CLONE_NEWCGROUP)` into it fails with EPERM (it pins the
  host namespace, owned by the initial user namespace, and
  `child_c` lacks CAP_SYS_ADMIN there). Nothing inside the
  sandbox can write
  `memory.max` or `cgroup.procs` of `session/`, `supervisor/`, or
  the scope.
- **Watchers.** The supervisor watches `memory.events` (OOM kills,
  attributed to a single live workload tree where unambiguous —
  `unattributed` otherwise) and hierarchical
  `pids.events`; both are journaled (`limits/oom`, `limits/pids-max`)
  so a stop records `cause: "oom"` when init is the victim.
- **ssh signing attribution.** Signing attribution is pinned by
  `SO_PEERPIDFD` (kernel ≥ 6.5) at accept, validated after the
  `/proc` ancestry walk (discarding the attribution if the peer is
  dead — closing the exit+reuse window). Zombies count as dead
  (poll-based). Below 6.5 the 0.6.7 credential walk is the documented
  degraded path.

## Consequences

- Detached limits sessions are transient units: they do not survive
  logout unless linger is enabled (warned at start, documented in
  EXTERNAL-CALLERS.md). Foreground sessions are unaffected.
- `hisn capabilities --json` appends `session-limits` as feature #14
  (a static binary fact, not a host probe — `hisn check` never probes
  `systemd-run`).
- The control wire is unchanged: no new request, no revision bump;
  `compat_063.sh` passes unchanged.
