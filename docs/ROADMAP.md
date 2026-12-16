# hisn roadmap

## Done

- **0.2.x**: `exec` into a running session and `run --detach`. The control ops
  `exec` and `signal`, the helper chain with confinement re-applied on every
  exec (DESIGN §14), leak tests L15 to L20. See [CHANGELOG](../CHANGELOG.md).
- **0.3.0**: profiles (`hisn-profile/v1`), risk labels, socket forwarding,
  host-side and in-sandbox services, Docker T2, named sessions. See the
  [CHANGELOG](../CHANGELOG.md) entry for 0.3.0.
- **0.3.1 to 0.3.3**: persistent `$HOME`, read-only rootfs and `hisn rootfs
  import`, SSH agent T1, `src:dst` read-only mounts, resolver derivation for
  `network = "host"`, `exec --no-tty`. See the [CHANGELOG](../CHANGELOG.md).
- **0.4.0**: seats. Named sessions, `attach`, client identity and the
  authorization seam, session env snapshot, leases, `stop`, archival on prune.
  See [releases/v0.4.0.md](releases/v0.4.0.md).
- **0.4.1**: `run --detach` returns, event-driven start and stop, live `clients`
  and `execs` in `ls --json`, `ls --prune --name-prefix` and `--dry-run`,
  `run --env-file`, `exec --client`. See [releases/v0.4.1.md](releases/v0.4.1.md).
- **0.4.2**: profile validation for `grace`/readiness `timeout`, NUL bytes and
  `ready.tcp`; cancelled execs are killed; `ready.command` probes are bounded by
  `ready.timeout`; `session.json` writes are locked. See
  [releases/v0.4.2.md](releases/v0.4.2.md).
- **0.4.3**: no features. The 0.4.2 fixes gain leak regression tests
  (L76–L81), a release gate (`make release-gate`) is added, smaller audit
  findings are fixed, and session startup is restructured so the egress
  proxy, cgroup v2 limits and the pty work can be added safely. See
  [releases/v0.4.3.md](releases/v0.4.3.md).
- **0.5.0**: the workspace journal and `hisn journal` (exec argv capped at
  512 bytes, exec exit/duration and session start/stop, `--session`,
  `--seat`, `--kind`, `--since`, `--last` and `--json` filters, the
  `hisn note` subcommand, workspaces and `--workspace`, and a report-only
  git-change report). See [releases/v0.5.0.md](releases/v0.5.0.md).
- **0.5.1**: seats with credentials and roles (protocol revision 3):
  `hisn seat add|ls|set-role|revoke` per workspace, the one role table
  (owner/member/observer), server-set seat attribution in the journal, and
  the credential transport (`HISN_SEAT_TOKEN`/`--seat-token-file`).
  See [releases/v0.5.1.md](releases/v0.5.1.md).
- **0.6.0**: `network = "open"` mode with seccomp user-notification proxy
  (ADR 0022), outbound TCP interception, and Yama ptrace checks.
- **0.6.1 to 0.6.3**: journal cursor pagination (`--cursor`, `--limit`),
  `supervisor_pid` reporting, and wseq range tracking.
- **0.6.4**: detached execs (`exec --detach`, `execstatus`, `execoutput`,
  `execsignal`, streams and rotation; protocol revision 4).
- **0.6.7**: blocking journal follow (`journal --follow`), caller ssh-agent
  socket support, and seat credentials on exec.
- **0.7.0**: cgroup v2 session limits (`[limits]`, `--memory`, `--cpus`,
  `--pids`, ADR 0024) in transient systemd user scopes.
- **0.7.1**: ROCm GPU passthrough (`[gpu]`, `--gpu`, `--gpu-node`, ADR 0025)
  exposing `/dev/kfd` and `/dev/dri/renderD*`.
- **0.7.2**: standalone SSH key interface (`--ssh-key`, `--ssh-agent`) and
  opt-in zero-clobber Git signing (`--git-sign`, `--git-user-name`,
  `--git-user-email`), in-sandbox `XDG_RUNTIME_DIR` tmpfs
  (`/run/hisn/runtime`), scoped runtime root listing (`hisn ls --runtime-root`),
  strict mask validation (`strict_masks`), incarnation-guarded termination
  (`--incarnation`, protocol revision 5), and trust checks on
  `hisn run --policy`.
- **0.7.3**: hardening batch — starvation-free turnstile `revoke --hard` gate
  (D22), `--ready-fd` immediate EOF close, bounded `systemctl` cleanup with
  configurable `--limits-start-timeout`, deterministic `execlog` test pump
  waits, and opt-in active `.git` tamper protection
  (`--protect-git[=hooks|all]`, `mounts.protect_git`).

## Planned, not yet scheduled

- **Egress proxy.** A `network = "proxy"` mode: the sandbox gets a network
  namespace whose only route is a forwarder to a host-side proxy that enforces
  a hostname allowlist (CONNECT and DNS by name) and audits every request.
  Not implemented. Since 0.6.0 `network = "open"` gives outbound TCP to all
  public addresses by intercepting `connect()` (ADR 0022), without a
  hostname allowlist; the allowlist is planned on that mechanism.
- **Attach pty allocated inside the session.** `ttyname()` fails inside an
  attach because the pty is allocated on the host `devpts` while the session
  has a private one. The chosen approach is to allocate the attach's pty inside
  the session and hand the master back to the client over the control socket,
  as `init::open_pty` already does for the main command. It changes the
  protocol in `exec.rs` (a descriptor travels sandbox to supervisor to client
  for the first time) and has to be verified on a host with L76, L10 and L8
  and with fd-leak checks. See DESIGN §20.1.

Other candidates: a 65536-id mapping through `newuidmap` with a launcher stage
(DESIGN D4); `/dev/pts` options; a shared-subtree grant fallback (DESIGN §10)
if `move_mount` into the user namespace is not permitted on some kernels.
Known limits of the current design are in [OPEN-POINTS](OPEN-POINTS.md).

## Ideas

None of these is implemented.

- **`hisn serve`**: an HTTP API over a unix socket with sandboxes as sessions
  and a `commands.run` that wraps the `exec` control op without reimplementing
  it.
- **`hisn mcp`**: an MCP server over stdio with `exec`, `read_file`,
  `write_file`, `grant`, `revoke` and `list_grants`. File access would go
  through the sandbox's own view so a client could not use it to bypass grants.
- **OCI runtime conformance**: hisn consumable as an OCI runtime for bundles
  that fit the model, and able to export a policy as `config.json` using the
  mapping in POLICY-SPEC §8. Images and registries stay out of scope.

## Explicitly never

A daemon, a setuid helper, a root requirement, macOS support, and image
distribution.
