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
- **Execs see the session's cgroup view.** When limits are active,
  every workload (execs, detached execs, in-sandbox services, and
  the main command alike) enters a private cgroup namespace
  (`CLONE_NEWCGROUP` unshared in `child_c` — we cannot `setns`
  into init's namespace; the fork userns returns EPERM) rooted at
  `session/`, and is placed in `session/` (clone3 primary,
  self-move fallback), so `/proc/self/cgroup` reads exactly
  `0::/` inside the sandbox. Nothing inside the sandbox can write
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
