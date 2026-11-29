# Architecture decision records

Each ADR records one decision: what was chosen, why, and what follows from it.
The code is the source of truth for behaviour; an ADR says why it is that way.
Format: title, `Status`, `Date`, a short `Origin` line, then Decision, Why, and
Consequences. Accepted ADRs are not rewritten. A correction is added as a dated
note in the same file.

| ADR | Status | Decision in one line |
|---|---|---|
| [0001](0001-profiles.md) | proposed | Profiles are an envelope around `hisn-policy/v1`, not a new policy format. |
| [0002](0002-in-sandbox-services.md) | proposed | `[[services]]` run inside the sandbox through the normal exec path. |
| [0003](0003-host-services-and-forwarding.md) | accepted | Host-side services and socket forwarding, with explicit risk labels. |
| [0004](0004-docker-access.md) | accepted | Docker access comes in three tiers: T1 proxy, T2 socket, T3 nested userns. |
| [0005](0005-ssh-git-signing.md) | proposed | SSH and git signing: host git (T0), filtering agent proxy (T1), socket (T2). |
| [0006](0006-risk-disclosure.md) | proposed | Every capability that widens the boundary carries a risk label and is disclosed. |
| [0007](0007-recipes.md) | proposed | Recipes are named, reviewable profile fragments. |
| [0008](0008-multi-agent.md) | proposed | Multi-agent use: discovery in 0.3, leases in 0.4. |
| [0009](0009-persistent-home.md) | accepted | `[home] persist` binds a host directory as the session `$HOME`. |
| [0010](0010-rootfs-and-import.md) | accepted | A read-only rootfs replaces the host toolchain dirs; `hisn rootfs import` publishes it atomically. |
| [0011](0011-ssh-agent-t1.md) | accepted | SSH agent T1 is a filtering proxy: it signs but never adds, removes or extracts keys. |
| [0012](0012-ro-src-dst-mounts.md) | accepted | `mounts.ro` accepts `src:dst` read-only binds; a `src` under `/etc` is refused. |
| [0013](0013-rootfs-resolver-precedence.md) | accepted | On `network = "host"`, `resolv.conf` comes from the host first and the rootfs file is the last resort. |
| [0014](0014-session-names.md) | accepted | Named sessions: a per-user index in the /tmp root is authoritative; a fallback scan repairs it. |
| [0015](0015-attach-disconnect.md) | accepted | Attach is an exec with tty+attach:true; the default is cancel on disconnect (no --detach in 0.4.0). |
| [0016](0016-client-identity-and-authz-seam.md) | accepted | Every request carries a client record; one authorize() function gates every op (equal access in 0.4.0, roles later). |
| [0017](0017-session-env-snapshot.md) | accepted | `--env K=V` at run declares a session env snapshot; precedence: scrub < declared < computed; E_ENV_LOCKED. |
| 0018 | draft, not in the tree | Egress proxy default (draft; the proxy is planned, not yet scheduled). |
| [0019](0019-leases-and-idle.md) | accepted | Leases: idle_timeout from the policy; idle = zero clients ∧ no exec ∧ timeout elapsed; stop keeps the dir; prune archives first. |
| [0023](0023-detached-exec.md) | accepted | Detached exec: one spawn path, supervisor-owned output files with absolute offsets, owner/member/observer rules, protocol revision 4 with declared version 3. |
| [0024](0024-session-limits.md) | accepted | Session limits (cgroup v2): transient systemd user scope, fail-closed 125, execs join the session cgroup view, OOM/pids journal watchers, pidfd-pinned ssh signing attribution. |

Status `proposed` means the record was written as a design and is not fully
matched by what shipped; the line under its status names the gap. An `accepted`
record carries a line naming the version and module that implement it. The
behaviour that shipped is in `DESIGN.md`.
