# Changelog

All notable changes to hisn are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Nothing has been released before
0.2.0, so that section describes everything that exists.

## [Unreleased]

## [0.7.3] - 2026-12-16

Starvation-free turnstile `revoke --hard` gate (resolving D22), `--ready-fd`
immediate EOF close, bounded 5s `systemctl` cleanup with configurable
`--limits-start-timeout`, deterministic `execlog` test pump waits, and
opt-in active `.git` tamper protection.

### Added
- **Opt-in active `.git` tamper protection:** `--protect-git[=hooks|all]` on
  the CLI and `mounts.protect_git = "none" | "hooks" | "all"` in
  policies/profiles actively block in-sandbox changes to `.git` inside cwd:
  `"hooks"` masks `.git/hooks` with an empty `0555` tmpfs; `"all"` (default
  for bare `--protect-git`) additionally binds `.git/config` read-only.
  Symlinks inside `.git` are rejected fail-closed (`GitSymlinkForbidden`),
  and unmasked mount alias checks (`R1b`) cover `.git` targets.
  Updated `schemas/hisn-policy.v1.json`.
- **Configurable limits start timeout:** `--limits-start-timeout <SECS>`
  (`1..=600`, default `30`) bounds the `systemd-run` launcher handshake
  timeout for limits-scoped starts.
- **Open-descriptor validation for `--ready-fd`:** `hisn run` verifies that
  `--ready-fd` specifies an open file descriptor (`fd >= 3`) before starting.

### Fixed
- **`--ready-fd` immediate close on ready:** hisn writes `"ready\n"` and
  immediately closes the file descriptor across foreground, detached, and
  `systemd-run` limited sessions, resolving the 0.7.0/0.7.1 limitation where
  callers reading to EOF blocked for the session lifetime.
- **Starvation-free `SpawnGate` turnstile (D22):** paired mutex and read-write
  lock ensures `hisn revoke --hard` promptly acquires the write gate without
  being starved by a continuous stream of exec or service spawns.
- **Bounded `systemctl` execution and cleanup:** all `systemctl --user` calls
  in `limits.rs` now run bounded by a 5s timeout via `run_command_timeout`
  with concurrent stdout/stderr draining, killing and reaping child processes
  on timeout to prevent hung user managers from blocking cleanup.
- **Deterministic `execlog` pump test waits:** increased pump wait headroom
  in `src/execlog.rs` unit tests from 2s to 10s, eliminating transient
  timing flakes on 2-vCPU CI runners.

### Documentation
- Updated `README.md` (`protocol_revision = 5`, 16 control socket operations,
  0.7.x capabilities), `docs/ROADMAP.md` (`0.6.0`–`0.7.3`),
  `docs/OPEN-POINTS.md` (D22 resolution), `docs/POLICY-SPEC.md`
  (`mounts.protect_git`), `docs/EXTERNAL-CALLERS.md`, and
  `docs/WAKIL-INTEGRATION.md`.

## [0.7.2] - 2026-12-13

Session lifecycle, trust hardening, in-sandbox `XDG_RUNTIME_DIR`, and
standalone SSH Git signing for external callers (`wakil`) and direct
CLI use. Control protocol stays at `PROTOCOL_VERSION = 3` and bumps
`PROTOCOL_REVISION` to `5` (`INCARNATION_REVISION = 5`) for
incarnation-guarded `kill`/`stop`; v0.6.3–v0.7.1 clients remain
wire-compatible (`tests/leak/compat_063.sh` passes 34/34).

- **Runtime-root-scoped `ls` / `ls --prune`:** `hisn ls --runtime-root
  <DIR>` restricts listing, `--session` resolution, and `--prune`/
  `--purge` to a single validated `0700` root without disturbing other
  roots; scoped prune releases removed `(name, id)` entries directly
  and skips host-wide `limits::cleanup_stale` (also skipped on `--dry-run`).
- **Immediate session name release on `stop` & stale `kill`:**
  `hisn stop` (and idle expiry) immediately releases the session name
  from `names.json` while keeping the `<session-id>` directory and
  `session.json` on disk; stale `hisn kill` also releases the name
  when removing a stale directory. Callers no longer need `<name>-<gen>`
  suffixes or `ls --prune` before reusing a stopped session name.
- **Instance-bound `kill` & `stop` (`--incarnation`):** `SessionMeta`
  persists `incarnation`; `hisn kill` and `hisn stop` accept
  `--incarnation <ID>`, resolve the session directory once and talk
  directly to `<dir>/control.sock`, and reject mismatches fail-closed
  with `E_INCARNATION_MISMATCH` without touching the live session.
- **Mask alias checks, `mounts.strict_masks`, & policy/profile trust:**
  `mountinfo` startup checks reject host bind/submount aliases that
  would expose masked paths through another bound tree; `mounts.strict_masks = true`
  fails closed with `E_MASK_ABSENT` on absent masks under writable
  trees; `$HISN_PROFILES` must be absolute and outside workspace/rw-grants;
  and `hisn run --policy <file>` enforces `E_PROFILE_UNTRUSTED`.
- **In-sandbox `XDG_RUNTIME_DIR` & `sessioninfo` liveness:** every
  sandbox mounts a per-session `0700` `64 MiB` tmpfs at
  `/run/hisn/runtime` and sets `XDG_RUNTIME_DIR=/run/hisn/runtime`.
  `sessioninfo` adds `active_exec_count`, `oldest_exec_age_s`,
  `supervisor_uptime_s`, and detached-exec `started_epoch_s`/`age_s`
  (plain exec wire keys unchanged).
- **Standalone SSH key interface & opt-in Git signing:** `hisn run`
  adds `--ssh-agent`, `--ssh-key <SPEC>` (`SHA256:...`, inline OpenSSH
  public keys, or host `.pub` files; private keys rejected), `--git-sign`
  (also `[ssh].git_sign = true`), `--git-user-name`, and `--git-user-email`.
  Signing config is injected via `GIT_CONFIG_COUNT`/`KEY`/`VALUE` without
  clobbering `--home-persist` or `.git/config`, with fail-fast upstream
  agent verification and `RiskLabel::Signing` reporting for CLI-enabled
  agents.

## [0.7.1] - 2026-12-01

Opt-in ROCm GPU passthrough (ADR 0025): `[gpu]` profile section or
`--gpu` / `--gpu-node renderD128` (CLI wins). Only `/dev/kfd` and
`/dev/dri/renderD*` are bound (never `card*`, never the whole
`/dev/dri`; no new capabilities, `no_new_privs` unchanged).
Fail-closed with exit 125 `E_GPU_UNAVAILABLE` naming the failed
check (kfd-exists, render-node-exists, kfd-access,
render-node-access) — no session directory on failure. Only
`vendor = "rocm"` is accepted. One `gpu/attached` journal record
(vendor + node names); `ls --json` gains a `gpu` field (null when
off); `hisn capabilities --json` appends `gpu-rocm` as feature #15.
ROCm userspace comes from the rootfs/a ro mount, not from hisn.
The control wire is unchanged (`PROTOCOL_REVISION` 4).

Known limitations carried from 0.7.0 (not fixed): the fixed 30 s
limits-start deadline and the unbounded `systemctl` cleanup calls;
the `--ready-fd` EOF leak is documented, not fixed. New: no
`/sys` topology view inside the sandbox, `/dev/kfd` is host-wide,
GPU VRAM is not bounded by the cgroup memory limit.

## [0.7.0] - 2026-11-29

Session limits (cgroup v2) — optional per-session resource limits
inside a transient systemd user scope ("Mechanism S"; ADR 0024,
docs/plans/0.7.0-limits.md). `[limits]` (profile) or
`--memory/--cpus/--pids` (command line). Fail-closed with exit 125
`E_LIMITS_UNAVAILABLE` when the host cannot provide the scope;
detached limits sessions need linger to survive logout (warned at
start). Execs, detached execs and in-sandbox services see exactly
`0::/` in `/proc/self/cgroup` when limits are on. New journal records
`limits/applied`, `limits/oom` (attributed to the single live workload
tree when unambiguous; `count` is the cumulative `oom_kill` total from
`memory.events` for the session, not a per-record delta, so the last
record per burst is the session total — consumers must not sum
records), `limits/pids-max`; stop records `cause: "oom"` when init
is the OOM victim (an unrelated earlier OOM does not flip a later
unrelated `kill -9`/`exit 137` into `oom` — only an increase at the
death window counts). ssh-agent signing attribution is pinned
by `SO_PEERPIDFD` (kernel ≥ 6.5), validated after the `/proc` walk;
zombies count as dead. `hisn capabilities --json` appends
`session-limits` as feature #14 (static binary fact, never a probe).
GPU passthrough is not in this release. The control wire is unchanged
(`PROTOCOL_REVISION` 4, `tests/leak/compat_063.sh` passes).

Known limitations (see docs/releases/v0.7.0.md): the limited-start
handshake deadline is a fixed 30 s and can kill slow service
starts; `systemctl` calls in scope cleanup are unbounded; the
`--ready-fd` EOF leak is unchanged from 0.6.7. The first two are
planned for 0.7.1.

## [0.6.7] - 2026-11-26

0.6.6 was not released; 0.6.7 follows 0.6.5.

hisn 0.6.7 adds a blocking journal read for external callers and a
caller-provided ssh-agent socket. `hisn journal --after-wseq N --wait [SECS]`
blocks until a record after the cursor exists, then prints it exactly like
the non-wait path and exits 0; giving up after SECS exits 6
(`E_WAIT_TIMEOUT`), and a session ending while waiting (with no matching
records) exits 7 (`E_WAIT_SESSION_ENDED`). Exit 4 keeps meaning a real gap;
exit 5 is left unused and documented as such. Wake is via inotify on the
journal directory with a bounded 1 s poll fallback; the wait holds no
session lock and survives rotation.

`hisn run --ssh-agent-socket PATH` (mirrored as the profile `[ssh] socket`
key, CLI winning) hands the session's ssh-agent proxy a caller-chosen
upstream instead of the host's `SSH_AUTH_SOCK`; default off, and the
existing add/remove refusal is unchanged. Every sign request journals one
`ssh/sign` record (key fingerprint, seat, exec id, result — never the data
being signed, never the signature), and owner/member may sign while an
observer is refused. `hisn capabilities --json` gains `journal-wait` and
`caller-agent-socket` after the existing 11 names.

No wire change: no new control request, `PROTOCOL_REVISION` stays 4, and
`tests/leak/compat_063.sh` passes unchanged, so 0.6.3/0.6.5 clients keep
working against a 0.6.7 supervisor.

### Added
- `hisn journal --after-wseq N --wait [SECS]`, with `--json` and `--session`
  supported. Exit codes 6 (`E_WAIT_TIMEOUT`) and 7 (`E_WAIT_SESSION_ENDED`)
  are new; the stop surface is documented beside 3/4.
- `hisn run --ssh-agent-socket PATH` and the `[ssh] socket` profile key.
- Journal records `ssh/sign` and `ssh/sign-summary`.
- Capability feature names `journal-wait` and `caller-agent-socket`.

### Changed
- `hisn profile validate --json` now reports **all** post-parse errors
  (deterministic, dedup'd order) instead of only the first. This is a
  deliberate behaviour change to the JSON entry only; the text path stays
  fail-fast, and `ok`/exit codes are unchanged. A TOML parse failure still
  stops with exactly one error.
- The ssh-agent proxy now gates signs by seat role (owner/member sign,
  observer is refused with `SSH_AGENT_FAILURE`), on both the env path and
  the caller-socket path. This reverses the old allowlist-only behaviour
  for observers.
- `check_host_agent` error text now names the path actually checked
  (a caller socket is no longer reported as `SSH_AUTH_SOCK`).

### Fixed
- A late `exec-signal` arriving while a detached exec drains could be
  missed by the journal cause (computed before the signal landed). The
  cause is now finalised under the same `exec_table` lock the signal
  delivers through, so it cannot slip into the gap.

## [0.6.5] - 2026-11-24

hisn 0.6.5 is small additions for external callers: an oversized request and
an over-cap stdin are reported, not silently dropped; `exec --no-tty` gains an
opt-in capped stdin passthrough; `hisn capabilities --json` and
`hisn profile validate --json` give machine-readable answers to two questions
callers ask often ("does this host have X?", "is my profile valid and where
is the mistake?"). No wire change: the protocol revision stays 4 and the
version existing commands declare stays 3, so every command that uses no new
option sends byte-identical requests to 0.6.4 and a 0.6.4 or 0.6.3 client
keeps working against a 0.6.5 supervisor.

### Added
- `hisn exec --no-tty --stdin-limit BYTES` (opt-in): the caller's stdin is
  passed to the command through the existing exec path with a byte cap
  (1..=1 GiB). Without the flag, `--no-tty` keeps `/dev/null` exactly as in
  0.6.4, and a terminal on fd 0 is never read. A cap overflow ends the exec
  with exit 125 and `E_TOO_LARGE` naming the stdin limit; the journal records
  it; input is never silently truncated as if it had ended. With
  `--seat-token-file -` the credential line feeds the seat and the cap counts
  only the rest. Detached execs keep stdin at `/dev/null`.
- `hisn capabilities --json` (`hisn-capabilities/v1`): version, protocol
  revision, declared protocol version and the 11 stable feature names with
  `available` and — when false — a `reason` from the same checks `hisn check`
  runs. Works without a running session.
- `hisn profile validate --json` (`hisn-profile-validation/v1`): `ok`, a
  fail-fast list of errors (with the TOML key path, line and column when
  known) and a reserved `warnings` list. Codes `E_PROFILE_PARSE` and
  `E_PROFILE_VALUE`. Text output is unchanged.

### Changed
- An `exec` request over 65536 bytes is refused before it is sent: exit 125
  with a `hisn-error/v1` object (`E_TOO_LARGE`, naming the limit). A
  supervisor refusal now reaches the client as an error reply, not a closed
  connection.
- Log pruning never deletes files of an exec whose output pump is still
  running; a detached exec being written keeps its complete output.
- `exec/request` of a detached exec carries `detach: true`.
- Documented: `exec --detach` refuses `--no-tty` (a detached exec has no
  client stdio by design).

### Fixed
- The net-harness/compat scripts name-registry check now compares only
  entries of the script's own session prefix; other live sessions do not
  fail it.
- `tests/leak/compat_063.sh` fails (does not pass) when its live-session
  part is skipped; the release gate shows that part's count.

## [0.6.4] - 2026-11-22

hisn 0.6.4 lets an exec outlive its client and makes the journal cursor cheap.
The control protocol moves to revision 4; the version existing commands declare
stays 3, so a 0.6.3 supervisor and a 0.6.3 CLI keep working with it.

### Added
- `hisn exec --detach`: the command runs under the session supervisor with the
  same sandbox, network policy and seat attribution as any exec, and the CLI
  returns at once with a `hisn-exec-start/v1` object (`exec_id`, `incarnation`,
  `pid`). It survives the death of the client. At most 32 run at once per
  session (`E_BUSY`); a running one keeps the session from counting as idle.
- `hisn exec-status` (`hisn-exec-state/v1`), `hisn exec-output` (stdout or
  stderr from an absolute byte offset; `next`, `rotated_away`, `eof`) and
  `hisn exec-signal` (TERM, INT, KILL, HUP). Roles: the owner may do all, a
  member may read any exec and signal only its own seat's, an observer reads
  status only. Each stream keeps the last 16 MiB (two files of 8 MiB); finished
  execs are removed with journal retention or beyond 256.
- `exec/exit` of a detached exec carries `incarnation`, `exec_id`, `seat`, `pid`
  and `cause` (`exit`, `signal`, `exec-signal`, `session-stop`); `execsignal/delivered`
  records each signal; `session/stop` lists `detached_execs_ended`. Stopping a
  session ends its detached execs (TERM, then KILL after 2 s).
- `ls --json` gains `incarnation` and lists detached execs.
- `hisn journal --after-wseq` reads through a cache (`journal.idx.<inode>`). A
  line that cannot be read now yields a `journal/unreadable` record per missing
  sequence number, so the cursor moves on; a real hole is still exit 4.
  `journal --info` gains `unreadable`.
- `make release-gate` also runs the net harness (detached-exec cases included)
  and the 0.6.3 compatibility script against a binary built from tag v0.6.3.

### Changed
- Protocol revision 4, declared version 3: the supervisor writes revision 4;
  existing commands still declare 3 and send the same bytes as 0.6.3. Only
  `--detach` and the three new commands declare 4. Against an older session the
  CLI refuses them locally (exit 125, `E_UNSUPPORTED`); a new supervisor answers
  `E_UNSUPPORTED` to a client declaring less.
- The legacy `signal` op refuses a detached exec (`E_BAD_REQUEST`, use
  `exec-signal`).
- `journal --info` now scans each journal file once (to count unreadable lines);
  later calls extend a cached index.

### Measured
- `journal --after-wseq` on a journal of 100 000 records, 10 records behind the
  end: median 114 ms with 0.6.3, 3 ms with 0.6.4 (test machine).

### Known limits
- If the pump cannot rotate a stream file, it keeps appending and the 8 MiB
  bound is exceeded; no data is lost.
- Output of a detached exec cannot be read once its session has stopped; the
  files stay in the workspace directory.
- On the cursor path, the stderr count of skipped lines covers only the lines
  that were read, not the whole journal.
- A killed `journal` reader can leave a `journal.idx.<inode>.tmp*` file; the
  next index write removes it.
- `setsid` backgrounding still works with its old limits (no status or output,
  idle accounting does not see it).

## [0.6.3] - 2026-11-21

hisn 0.6.3 makes the CLI usable from an external service that hosts sessions
for several people. The control protocol stays at revision 3 and every change
is additive: a client built for 0.6.2 works unchanged, and a 0.6.3 CLI sends the
same requests as 0.6.2 for every command that uses no new option.

### Added
- `hisn journal --after-wseq N` returns the records after a sequence number and
  checks that they are contiguous: exit 3 when N is ahead of the journal (it was
  reset), exit 4 when the records have a hole, a stderr warning when retention
  deleted records the caller had not read. `hisn journal --info` prints the
  first and last sequence number (`hisn-journal-info/v1`). `ls --json` gains
  `journal.first_wseq` and `journal.last_wseq`. There is no follow mode.
- `--json` for `run --detach` (`hisn-run/v1`), `stop` (`hisn-stop/v1`),
  `seat add|ls|set-role|revoke` (`hisn-seat/v1`, `hisn-seat-list/v1`) and
  `rootfs list` (`hisn-rootfs-list/v1`). A failure of these commands prints one
  `hisn-error/v1` object on stderr with the exit status the plain command uses.
  Output without `--json` is unchanged.
- `ls --json` gains `supervisor_pid`, reported by the supervisor itself
  (`null` for a supervisor older than 0.6.3). `pid` is unchanged (`null`).
- `--seat-token-file -` reads the seat credential from stdin (one line, at most
  4096 bytes), so it never appears in argv, a remote shell's environment or a
  log. On `exec` it requires `--no-tty`; `attach` refuses it.
- The journal explains how a session and an exec ended. `session/stop` carries
  `cause` (`idle-expired`, `supervisor-signal`, `stop-request`,
  `command-signal`, `command-exit`, `init-lost`), the exit code or signal,
  `duration_ms` and, when readable, `oom_kill_delta`. A new `session/signal`
  record notes a TERM, INT or HUP the supervisor took. `exec/exit` gains
  `exec_id`, `pid` and `attach`.
- `docs/EXTERNAL-CALLERS.md`: how a service drives hisn, including the `setsid`
  way to run a long command until a detached exec exists, the need for
  `loginctl enable-linger <user>` for a service user that runs sessions over
  SSH, and that session state on tmpfs does not survive a reboot.

### Changed
- `hisn journal` (readable output, not `--json`): a `session/stop` line names
  the cause, for example `session stopped (command-exit, exit 3)`, and a new
  `session/signal` record is shown as `session took TERM`. Journal records
  only gain keys.
- Leak suite timing note: the timing probe printed only a connect to a
  public-class address, which shows network latency. A third line now times
  a local 127.0.0.1 connect inside the session (`in-timing-local`), and
  `scripts/host-verify-network.sh` reports all three with what each measures
  (it also read a log file name that did not exist, so the note was empty).

### Security
- Open mode, notification engine (ADR 0022 amendment): the catch-all for
  any other notified call now refuses instead of handing a sandbox socket
  back to the kernel, and `bind` is classified by the socket's own domain
  (AF_UNIX and AF_NETLINK continue, INET stream/datagram is executed by
  the supervisor, everything else is refused with EACCES). Bind, listen and
  the catch-all take their answer from the verdict table. AF_ALG and other
  exotic socket domains that 0.6.2 let through are now refused in open mode.

## [0.6.2] - 2026-11-21

### Security
- `network = "open"` no longer has a timing gap. In 0.6.1, for a call
  the supervisor left to the kernel, the check and the kernel's
  execution were two moments a program could exploit. 0.6.2 removes
  that class of decision: the supervisor performs `listen` and
  `connect`/`bind` with an AF_INET/AF_INET6 address itself on its
  own reference to the caller's socket (design A); Landlock TCP
  bind/connect rules with no allow rules refuse those calls at
  execution time for any sandboxed task (design B); fast-open sends
  are answered `EOPNOTSUPP` by the BPF filter itself (design C);
  io_uring is already denied and non-native ABIs are killed (design
  D). The "open mode is for trusted code" limitation of 0.6.1 is
  removed for these four operations. See ADR 0022, "Amendment
  0.6.2".
- **Supervisor-executed listen for every address family.** The
  supervisor performs `listen` on its own reference for every
  address family (INET and AF_UNIX), not just INET. The kernel
  never executes a continued `listen` from a sandboxed task.
- **New kernel requirement.** Open mode requires Landlock ABI >= 4
  (Linux 6.7). `hisn check` reports it; an open session on an older
  kernel fails with a clear error, never silently.
- **No longer supported.** TCP fast open (`MSG_FASTOPEN`) in open
  mode; programs fall back to a normal connect.
- **Peer-credential difference.** A client reading `SO_PEERCRED`
  on an AF_UNIX listener's accepted socket sees pid 0 instead of
  the sandbox-internal pid; uid and gid are unchanged.

### Added
- `notif::verdict_table`: every intercepted call class, its answer,
  and why it is safe; `KernelContinued` only for AF_UNIX classes.
- Test-only `force-continue` cargo feature: the engine answers
  CONTINUE for every intercepted call, to prove the kernel-side
  (Landlock) refusal independently. Never in release builds;
  release-gate checks.
- Parity cases in `tests/leak/net_cases.sh` (loopback v4/v6,
  non-blocking, AF_UNIX path/abstract, concurrency).

### Verification (this build)
- CI host (kernel 7.3.3, Landlock ABI v11):
  `HOST-RUN-062: pass=11 fail=0 timeout=0 skipped=1`.
  Unit tests 592 passed; 0 failed. Release gate (plain) green
  (fmt, clippy, cross-clippy aarch64/musl, make-check, make-test,
  leak-suite pipe 467/0, pty 468/0). Host-verify hermetic 104/0.
  Host-verify --real 111/0. Forced-continue kernel proof: Landlock
  refuses TCP connect and bind with EACCES on all three chains
  (main, exec helper, child of exec'd command). Timing comparison
  (v0.6.1 vs 0.6.2, same host): intercepted 1489.9 vs 1484.6 µs;
  direct 1485.3 vs 1478.4 µs.
- Rootfs not available on the CI host; rootfs steps skipped.
- Leak-suite counts: v0.6.1 466/0/12/4, 0.6.2 467/0/12/4 (pipe);
  pty 468/0/12/3. Net +1 (two new parity/concurrency cases).

### Known limitations
- The caller's `O_NONBLOCK` flag is briefly changed while the
  supervisor completes a blocking connect.
- Calls interrupted by a signal may be notified again by the kernel.
- TCP fast-open sends (`MSG_FASTOPEN`) are refused with `EOPNOTSUPP`
  for every socket type.


## [0.6.1] - 2026-11-19

### Security
- `network = "open"` is meant to let a program reach only targets the
  connect policy approved. In 0.6.0 a socket the supervisor had handed
  to a program before its connect, and that connect then failed, could
  still be used for a loopback connect, `bind`, `listen` or a fast-open
  send in the supervisor's network namespace. 0.6.1 refuses all of
  these on such a socket, and leaves a call to the kernel only for a
  socket that verifiably lives in the sandbox namespace. Upgrade before
  using `open` with untrusted code.
- **Remaining limitation.** For calls the supervisor leaves to the
  kernel, the check and the kernel's execution are two moments; a
  program written to exploit that timing may get a call through that
  the policy would have refused. Ordinary programs are not affected.
  Use `open` only for code you trust until 0.6.2, in which the
  supervisor performs these calls itself on its own copy of the socket,
  with a kernel-enforced backstop alongside. `network = "none"` is not
  affected. See ADR 0022, "0.6.1 hardening", "Known gap".

**Evidence (a Fedora 45 host, kernel 7.3.3, at `8f2d0a1`):**
`bash .wakil/host-run-061.sh full` ended `RESULT stage=full exit=0`
(unit tests `590 passed; 0 failed`; leak suite `473 passed, 0 failed,
9 skipped, 2 weak` and with a rootfs `486 passed, 0 failed, 5 skipped,
2 weak`; host script `RESULT: pass=110 fail=0 timeout=0 skipped=1`);
`scripts/host-verify-network.sh --real` ended
`RESULT: pass=121 fail=0 timeout=0 skipped=0`. Secondary, a second test
machine at `3d417ae`: `pass=111 fail=0 timeout=0 skipped=2`. Details:
`docs/releases/v0.6.1.md`.

### Fixed
- Journal retention now applies to every session, whatever its network
  mode (once per workspace, 64 MiB), with a `journal/pruned` record
  naming each deletion.
- `connect()` on an already-connected socket returns `EISCONN` for any
  target, private included.
- `tcp_info` fields are read by definition, not by hardcoded offset.

### Added
- `network/connect`, `network/connect-result` and `network/implicit`
  records name the seat of the exec that caused them, found by process
  ancestry of the calling task (children and threads included); the main
  command, in-sandbox services and processes detached from their exec
  stay `seat: null`. DNS records stay unattributed (a query cannot be
  tied to one caller without guessing).
- `network/connect` records carry `notif_id` and `pid`.
- New record kinds: `network/implicit` (bind, listen or fast-open send
  seen by the open-mode engine; the target names the syscall) and
  `journal/pruned` (files deleted by retention).

### Changed
- `network = "open"` needs kernel 5.14 (`SO_NETNS_COOKIE`); 0.6.0
  accepted 5.9.
- Intercepted connect: about 151 µs against 97 µs in 0.6.0 on the same
  host (the filter now also notifies `bind`, `listen` and fast-open
  sends, and each connect resolves its seat and socket namespace).
- Shipped text no longer names private hosts or addresses; the release
  gate now fails if those names or a private LAN address reappear.

## [0.6.0] - 2026-11-17

`network = "open"` (ADR 0022): outbound TCP for a session in an empty
network namespace. Each `connect()` is intercepted with seccomp user
notification; the supervisor connects from the host network namespace
and injects the socket. `open` allows every public address; there is no
allowlist in this release. `none` (the default) and `host` behave as in
0.5.1. Details, limitations and what was measured:
`docs/releases/v0.6.0.md`.

**Evidence (a Fedora 45 host, kernel 7.3.3, at `4ec88bc`):**
`scripts/host-verify-network.sh --real` ended with
`RESULT: pass=103 fail=0 timeout=0 skipped=0`; leak suite
`455 passed, 0 failed, 9 skipped, 2 weak`, with a rootfs and
`HISN_BIG_TESTS=1` `468 passed, 0 failed, 5 skipped, 2 weak`.
Also verified on a second host: `pass=100 fail=0 timeout=0 skipped=2`.

### Added
- `session.network = "open"` and `--network open`.
- Connect interception for the main command, `hisn exec`, `hisn attach`
  and all their threads: unix and loopback continue; other families,
  non-stream sockets and non-public targets get `EACCES`; public stream
  targets are connected by the supervisor. 30 s deadline
  (`ETIMEDOUT`), queue of 256 (full: `EACCES`).
- A `connect()` on a non-blocking socket returns `EINPROGRESS` at once:
  the supervisor injects its connecting socket and the program follows
  the connect itself (`POLLOUT`, `SO_ERROR`). A `connect()` on a
  blocking socket returns when the connection is established or has
  failed. 16 threads decide and start connects and never wait for one;
  up to 64 blocking connects wait at a time in a second pool, so a
  non-blocking connect is not held up by them. A second `connect()` on
  a socket whose connect is pending gets `EALREADY`, on a connected one
  `EISCONN`, on one whose connect failed that failure.
- DNS responder on the session's `127.0.0.1:53` (UDP and TCP),
  forwarding to the host's resolvers; `open` sessions get a generated
  `/etc/resolv.conf` and `/etc/nsswitch.conf`. Without a usable
  upstream the session does not start.
- Journal kinds `network/connect`, `network/dns` (real response code;
  `ok` / `failed` / `error`), `network/connect-result` (how a
  non-blocking connect ended: `connected`, `failed` or
  `pending-at-deadline`, with `latency_ms`; no errno, the supervisor
  never reads the socket's pending error) and `network/summary`
  (records beyond 50 per second are counted, not written one by one).
- Start-up checks for `open`: kernel support (5.9 or newer, by trying
  the operations), separate network namespace, Yama `ptrace_scope`
  0 or 1; `extra_deny` with `connect` or `socket` is rejected.
- `scripts/host-verify-network.sh` and the hermetic network cases
  `tests/leak/net_cases.sh` (L90, L94, L96–L100, L102–L107, L109–L117,
  L119–L124), including a Node and a Go client; the `--real` step also
  runs node `fetch` and Go `http.Get` against github.com (L118).

### Changed
- For a session in `open`, the workspace journal deletes its oldest
  rotated files once it exceeds 256 MiB in more than four files.
  Sessions in `none` and `host` keep every journal file, as before.

### Fixed
- The 512 MB import test measured the memory of the whole test process
  and could fail because of other tests running in parallel; it now
  measures in its own process.
- The release build from `4ec88bc` failed CI on non-x86_64 targets
  (`f9845fb`, `36255b3`): `AUDIT_ARCH_X86_64` was dead code on aarch64,
  and the `SECCOMP_IOCTL_NOTIF_*` request constants were declared as
  `libc::c_ulong` (u64 on glibc, but the ioctl request parameter is
  `c_int` on musl, so the musl build failed with a type mismatch).
  Each target now compiles only its own `NATIVE_ARCH` constant, with a
  `compile_error!` for unsupported architectures; the ioctl request
  constants are `u32` bit patterns passed `as libc::Ioctl` (bit
  pattern preserved on both glibc `c_ulong` and musl `c_int`). The
  release gate also now runs clippy for each non-native CI target.
  Identical behaviour on x86_64.
- Test-only: the workspace-dir tests no longer read the process
  environment (explicit `state_home_with` / `workspace_dir_with` /
  `is_tmp_state_home_with` forms), so they cannot race with the
  `/tmp`-fallback tests and fail on CI. No runtime behaviour change.

## [0.5.1] - 2026-11-15

0.5.1 gives the journal's "who" substance: named **seats** with a
credential and a role, per workspace. Under one Unix user a seat is
attribution and a guard against mistakes, not a security boundary.

**Host evidence (at `89daf77`):** `make release-gate` green — leak suite
`371 passed, 0 failed, 9 skipped, 1 weak`; with `HISN_TEST_ROOTFS` and
`HISN_BIG_TESTS` `384 passed, 0 failed, 5 skipped, 1 weak`; L89 has
21 checks. In the build sandbox, `cargo fmt --check` and
`cargo clippy --all-targets -- -D warnings` were clean and
`cargo test --lib` reported 522 passed with only the two known
environmental failures.

### Added
- **`hisn seat add|ls|set-role|revoke`** with `--workspace` or `--session`.
  `add` prints the credential once; `ls` never shows one. The store is
  `seats.json` in the workspace state directory (0600, flock + atomic
  publish, fails closed for credentials on a corrupt store).
- **Roles.** `owner` (everything, including seat management), `member`
  (exec/attach/signal/note and the read-only ops), `observer` (read-only
  ops only) — one table in `src/authz.rs`, every op assigned. A client
  without a credential is the owner, exactly as before; a presented
  credential that is unknown, revoked or expired is refused, never falling
  back to owner. Role refusals name the seat, op and required role and are
  journaled.
- **Protocol revision 3.** `client.seat_token` and the ops `seat-add`,
  `seat-ls`, `seat-set-role`, `seat-revoke` exist only at revision 3; the
  CLI refuses with exit 2 and sends nothing below it when a credential is
  configured. The credential comes from `HISN_SEAT_TOKEN` or
  `--seat-token-file`, never from a command-line argument and never into a
  session's environment.
- **Journal and listings.** Credentialed records carry the server-set seat
  name and role with `label_source` `"seat"`; `journal --seat` filters on
  it (label match stays for older records). Seat management is journaled.
  `ls --json` gains an additive `seats` key; `grants.jsonl` is unchanged.

### Changed
- `session.json`: unknown fields nested inside `owner`, `lease` and
  `members` survive rewrites like the top-level ones.
- Unknown `expires` values on the wire `seat-add` are rejected instead of
  stored verbatim.

## [0.5.0] - 2026-11-15

0.5.0 adds the workspace journal: each workspace keeps an append-only
`journal.jsonl` of what its sessions did, and `hisn journal` reads it back in
one compact line per event.

**Host evidence (a Fedora 45 host, kernel 7.3.3):** `make release-gate` green — leak suite `350 passed,
0 failed, 9 skipped, 1 weak`; with `HISN_TEST_ROOTFS` and
`HISN_BIG_TESTS` the leak suite reports `363 passed, 0 failed, 5 skipped,
1 weak`. A Wakil pinned to hisn 0.4.3 drove a session started by this build:
commands, exit codes, durations, notes, session stop and the git report all
appeared in the journal, `hisn journal --session <id>` worked from another
directory for a running and for a stopped session, and `hisn note` against a
0.4.3 session was refused with exit 2. `target/debug/hisn --version` prints
`hisn 0.5.0`. No sessions, leak or integration tests were run in the build
sandbox.

### Added
- **Workspace journal.** One `journal.jsonl` per workspace (mode 0600,
  workspace-wide `wseq`, 64 MiB rotation) records the audit-shaped events,
  exec requests and exits, notes/markers, session start/stop, and git-change
  records. Exec request records carry argv capped at 512 bytes in total (the
  fitting whole-element prefix; an over-long first element records an empty
  argv with the original counts), plus the request cwd; exec exits carry the
  exit code or signal, cancelled/lost, and duration.
- **`hisn journal`.** Compact readable lines (merged `exec` events) with
  `--workspace`, `--session`, `--seat`, `--kind`, `--since` and `--last`
  filters, and exact `--json` output. `--session ID-or-NAME` resolves the
  workspace from any directory — live `session.json` first, then persistent
  session markers — including after the session has ended.
- **`hisn note`.** A verbatim note/marker (at most 8 KiB) journaled through
  the new `note` control op; never parsed, interpreted or executed.
- **Workspaces.** Every session belongs to a workspace (default from the
  canonical cwd, or `--workspace NAME`); one journal is shared by all sessions
  in a directory.
- **Git-change report.** Start/stop snapshots of `.git/hooks` and
  `.git/config` journaled as one short diff, flagged program-executing keys.
  Report only: nothing is blocked or reverted.
- **Protocol revision 2.** `client.protocol_version` / `protocol_revision`
  gates the new op; absent means revision 1. `ls --json` gains additive
  `hisn_version`, `protocol_revision`, `workspace`, `journal` and
  `journal_failures`.

### Compatibility
- A 0.4.3 client works against a 0.5.0 supervisor: grant, revoke, list, kill,
  exec and signal answer with the same bytes as before, while `sessioninfo`
  also returns `workspace` (the id text), `journal_failures` and
  `journal_bytes`, and `inspect` also returns `journal_failures` and
  `journal_bytes` (all purely additive). The 0.5.0 CLI sends nothing new to a
  0.4.3 session; `grants.jsonl` is unchanged; running 0.4.3 sessions are not
  affected by installing 0.5.0.

### Known limitations
- A 0.4.3 binary that rewrites `session.json` (for example `hisn stop`) drops
  the fields it does not know, after which that session is treated as revision
  1. The journal can contain whatever a command line contains, including
  secrets. Records are synced at session stop and rotation, not per record;
  rotated files are never deleted automatically; a dying supervisor leaves no
  git-change stop snapshot; and a client that wraps its commands in a
  launcher is journaled as the launcher.

## [0.4.3] - 2026-11-11

0.4.3 adds no features. It locks in the 0.4.2 fixes with regression tests,
adds a release gate, fixes smaller audit findings, and restructures
session startup so the coming egress proxy, cgroup v2 limits and
multi-seat work can be added safely.

**Host evidence (a Fedora host):** `make release-gate` all ok (fmt, clippy, make
check, make test), leak suite 333 passed, 0 failed, 9 skipped, 1 weak;
with `HISN_TEST_ROOTFS` and `HISN_BIG_TESTS` the leak suite reports 346
passed, 0 failed, 5 skipped, 1 weak; `make leaktest` on a terminal also
reports 333 passed, 0 failed, 9 skipped, 1 weak. The gate's
pseudo-terminal step was skipped because `script` is not installed; the
direct terminal run covers it. No unit-test count for the host is recorded;
no sessions, leak or integration tests were run in the build sandbox.

### Changed
- **Host services run in their own process group.** Each host service is
  a process-group leader with stdin `/dev/null` (stdout and stderr too).
  Stopping a session signals the whole group, then SIGKILLs it after the
  leader is reaped, so a TERM-ignoring child does not survive.
- **Startup fails at once when a host service exits before readiness
  completes**, with `host_service <name>: exited with status <n> before
  readiness completed`.
- **A service shows `starting` in `ls --json` until readiness passes**,
  then `ready`. `exit` stays `null` for in-sandbox services.
- **SSH agent proxy timeouts.** The host agent socket now has a 30 s
  read timeout alongside the existing 30 s write timeout.
- **Release gate.** `make release-gate` runs fmt, clippy, `make check`,
  `make test` and the leak suite (pipe, then pseudo-terminal when
  `script` is present), stopping at the first failure.

### Fixed
- `recv_with_fd` treats a truncated control message as an error.
- `rootfs.rs` `dup` failures now return the OS error instead of wrapping -1.
- `stdio_to_dev_null` closes the opened fd only above fd 2 on error.
- The SSH agent client counter is decremented on every exit path via a
  guard inside the worker thread.
- `sessionmeta::rewrite` removes a stale temp of the same name before
  creating a new one.
- Leak tests L77/L78 take the helper socket path from `argv[1]`; the
  release gate pipes the leak suite and reports a skipped pseudo-terminal
  run honestly; dead-service detection, the cleanup guard's group kill,
  and the ExecTable insert panic are fixed.

### Hardening
- `run_session` is split into named phases behind one cleanup guard; a new
  `src/services.rs` holds the service code; host and in-sandbox stops
  share one `stop_and_reap` path; one profile load; one exec table.
- Leak cases L76–L81: exec cancel on early disconnect, hung and slow
  readiness probes, load-time rejections, host-service group stop, and
  readiness failing for an already-dead host service.

## [0.4.2] - 2026-11-09

0.4.2 hardens the profile surface and closes audit findings from a review
of 0.4.1. Profile loading now rejects values that previously panicked or
hung at run time, readiness probes cannot outlive their timeout, and
`session.json` updates are race-free.

**Host evidence (a Fedora host):** unit tests 406 passed, 0 failed; leak suite
307 passed, 0 failed, 9 skipped, 1 weak; readiness checks pass. In the
build sandbox `cargo test --lib` is 404 passed, 2 failed (the 2 known
sandbox failures `scrub_argv_overwrites_cmdline` and
`proc_self_mem_is_not_writable_after_apply`). No sessions, leak or
integration tests were run in the build sandbox.

### Changed
- **Profile validation.** Profiles with `stop.grace` or readiness `timeout`
  above 86400 s, NUL bytes in exec strings, or `ready.tcp` are now rejected
  at load. `ready.tcp` returns `E_NOT_SUPPORTED` (not implemented).
- **Readiness probes are bounded.** A `ready.command` probe is bounded by
  `ready.timeout`; a hung probe is killed with its process group at the
  deadline and startup fails at about `timeout`.
- **Cancelled execs are killed.** An exec whose client disconnects before
  `started` is now cancelled (TERM then KILL), not left running.
- **`session.json` is written under `session.json.lock`.** Read-modify-write
  updates (`set_state`, `record_member`, `touch_lease`) are serialized across
  processes with an exclusive `flock` on `session.json.lock`.

### Fixed
- **Host-service stop race.** SIGKILL is never sent to an already-reaped
  pid; `EINTR` no longer ends the stop grace; the probe process group is
  killed as a whole.
- **Dead code removed.** `session::mode_of`, `ServiceHandle.name`,
  `init::raw_fd`, a stale `#[allow(too_many_arguments)]`, and an unused
  parameter.
- **L33 test fix.** Leak test L33 cross-exec steps now use `--no-tty`,
  matching neighbouring steps.

## [0.4.1] - 2026-11-08

0.4.1 closes four of the 0.4.0 known issues (a returning `--detach`, `ls --json`
clients/execs, CLIENTS zeroed on a stopped session, secret-safe env passing)
and removes the fixed ~100 ms latency floors on the session-ready and stop
paths. One 0.4.0 known issue — `ttyname()` inside an attach — is **not** closed
here; it needs a host to verify (see below).

**Host evidence:** the build sandbox blocks user namespaces, so `cargo test`
(unit) and the `test_l8.py` self-test run here; the leak suite (L1–L75) and the
`--detach`/attach host steps are **not run here** and must be run on the host (see
"Host verification"). Two unit tests fail only in this sandbox and pass on a
host (`scrub_argv_overwrites_cmdline`, `proc_self_mem_is_not_writable_after_apply`).

### Added
- **`hisn ls --prune --name-prefix <prefix>`**: prune only stopped/crashed
  sessions whose name starts with `<prefix>`. An unnamed session never matches a
  prefix. `--prune` without the flag keeps 0.4.0 behaviour.
- **`hisn ls --prune --dry-run`**: list the sessions that would be pruned,
  removing nothing.
- **`hisn ls --json` completes `hisn-ls/v2`** (additive): `clients` is the array
  of live control connections (uid, pid, label, label_source, connected_since);
  a live attach appears under `execs` with `attach: true`; `services` and
  `rootfs` are populated. For a stopped/crashed session `clients` is `[]` and
  CLIENTS is 0. A live session's client/exec list is read from the supervisor
  (a new `sessioninfo` control op); the schema name stays `hisn-ls/v2`.
- **`hisn run --detach` returns.** The parent forks the supervisor (`setsid`,
  stdio to `<session-dir>/supervisor.log` mode 0600), waits until the control
  socket accepts, prints `<id> <name|-> ready` on stdout and exits 0. A start
  failure prints the supervisor's first error lines and exits non-zero. Without
  `--detach` nothing changes.
- **`hisn exec --client LABEL`**: the same client-label flag as `attach`.
- **`hisn run --env-file PATH`**: read `KEY=VALUE` lines (blank lines and `#`
  comments ignored; validated exactly like `--env`). This is the documented way
  to pass secret-shaped values, so they do not appear in `/proc/<pid>/cmdline`.
- **`hisn stop` on an already-stopped session** says `already stopped` and on a
  crashed one `crashed, no supervisor`, exiting 0 without claiming to have
  stopped it.
- Leak tests **L73** (`ls --prune --name-prefix`), **L74** (`ls --json`
  clients), **L75** (`run --detach` returns).
- **Host verification for 0.4.1** (a Fedora host): `cargo test --release`;
  `HISN_TEST_ROOTFS="$(hisn rootfs path wakil-dev)" make leaktest`;
  `hisn run --name t --detach` (returns `<id> t ready`);
  `hisn attach --session t` then `tty` and `tmux new -d -s t && tmux ls`;
  `hisn ls --json` (clients); `hisn ls --prune --name-prefix wakil-`.

### Changed
- **Event-driven session wait.** `hisn run`'s readiness wait and the `hisn stop`
  wait no longer poll on a fixed ~100 ms interval. Readiness polls the control
  socket with an exponential backoff starting at 1 ms and capped at 20 ms (a
  nonblocking connect, so a stalled listener never blocks the waiter); stop
  waits on the supervisor's pidfd. Asserted in `tests/latency.rs`: a socket that
  appears after 8 ms is observed ready in under 60 ms, an already-ready socket
  in under 30 ms, and a stop in under 80 ms. The bounds are loose on purpose;
  the point is that no fixed ~100 ms floor remains.
- **Environment is read with `vars_os()`** where the host env is read, so a
  non-UTF-8 host variable no longer panics the supervisor.
- **`hisn inspect` redacts `[env.set]` values whose name matches
  `looks_secret`** (`*TOKEN*`, `*SECRET*`, `*KEY*`, `*PASSWORD*`).
- A `[net] nameservers` override that is empty or loopback-only is refused by
  the resolver builder itself, not only at `hisn profile validate`.
  `is_loopback_ns` now also rejects `0.0.0.0` and the IPv4-mapped
  `::ffff:127.0.0.0/8` (and `::ffff:0.0.0.0`, `::`).
- A **stopped session keeps its name**; the name becomes reusable once
  `hisn ls --prune` removes the directory and repairs the index. `reserve`
  checks the index (race-free across concurrent `run`s), and `release` drops a
  name only if it still maps to the releasing session's id.
- `touch_lease` writes `session.json` only when the session has a lease
  (`idle_timeout` set); admission (a new client or exec) and the idle check
  share the lease lock, so an exec admitted during the idle check is not stopped
  under it.

### Known issues (0.4.1)
- **`ttyname()` inside an attach is still not fixed.** The client's pty slave is
  allocated on the host `devpts`, and the session has its own private `devpts`
  instance; the kernel refuses mounting a second, non-`newinstance` devpts in
  the session's user namespace, and devpts cannot carry an arbitrary node to
  bind onto. A Mashūra round (both readers) reviewed the options and both chose
  the only isolation-preserving one: allocate the attach's pty **inside** the
  session (as `init::open_pty` already does for the main command) and hand the
  **master** back to the client over the control socket. That is a protocol
  change (an fd travels sandbox→supervisor→client for the first time) and must
  be verified on a host (L76, with L10/L8 green, plus fd-count and fd-leak
  checks). Not shipped in 0.4.1; the L76 host step is listed below.
- L56 and L58 remain host-only / documented checks.

## [0.4.0] - 2026-11-07

0.4.0 adds seats: a hisn session is a named place that several clients join,
locally or over SSH (`ssh -t host hisn attach --session <name>`), sharing one
sandbox, one pid namespace, one session env snapshot and one audit log, with
idle leases, an explicit `hisn stop` that keeps the session directory, and
archival of the audit on prune.

**Host evidence:** `make leaktest` on a Fedora host: 308 passed, 0 failed, 6 skipped,
1 weak; remote attach verified on a second host (Fedora 44, kernel 7.2.13).

**Security:** equal access per uid in 0.4.0; the client record, the single
`authorize()` seam and the per-client audit ship now, so roles are a policy
change later.

### Added
- **Named sessions:** `hisn run --name <name>` (unique per user); `--session`
  accepts a name or id everywhere; `hisn ls` shows NAME, ID, STATE, CWD,
  ROOTFS, NET, AGE, CLIENTS, LEASE. A per-user index in the `/tmp/hisn-$UID`
  root is authoritative; a fallback scan repairs it (ADR 0014).
- **Attach:** `hisn attach --session <name|id>` — an interactive shell
  ($SHELL from the env snapshot, else /bin/sh) in the session cwd. Multiple
  attaches are peers. The detach key Ctrl-] d closes the client; the shell
  is killed on disconnect (no --detach in 0.4.0) (ADR 0015).
- **Client identity and the authorization seam:** every control request
  carries a `ClientRecord` (uid, pid, label, req_id, seq, principal). One
  `authorize()` function gates every op; in 0.4.0 it allows iff
  `uid == owner.uid`. The `Authorized` token cannot be forged outside the
  `authz` module. Every audit line carries `client`, `seq`, `authz`.
  Members are append-only in `session.json` (ADR 0016).
- **Session env snapshot:** `--env K=V` at run declares a session env;
  precedence: scrub < declared < computed; a request naming a declared key
  gets `E_ENV_LOCKED` (ADR 0017).
- **Leases, stop, archival:** `[session] idle_timeout` (duration string,
  default none). `hisn stop --session X` sets state stopped and keeps the
  dir. `ls --prune` archives `grants.jsonl` + `session.json` to
  `$XDG_STATE_HOME/hisn/audit/<id>.jsonl` (0600) before removing; `--purge`
  skips archival (ADR 0019). Idle expiry runs the same stop function as
  `hisn stop` (dir kept as `stopped`, audit `lease/expired`); a foreground
  `hisn run` then exits 143 with `hisn: session <name|id> stopped: idle for
  <d> (idle_timeout <d>)`. A stop racing the session end no longer removes
  the dir. `hisn ls --json` gains `dir`.
- **Lifecycle state:** `session.json` carries `state ∈ {creating, running,
  stopping, stopped, crashed}`.

### Known issues (0.4.1)
- `hisn run --detach` stays in the foreground instead of returning once the
  session is ready.
- Inside an attach, `ttyname()` fails (`tty: no such device`): the client's
  pty slave is not visible in the session's private `/dev/pts`. `isatty` is
  true (L20), so interactive programs work; programs that need the tty's
  name do not.
- `hisn ls --json` lacks the `clients` array and does not list a live
  attach under `execs`.
- CLIENTS is not zeroed on a stopped session.
- L56 and L58 remain host-only / documented checks (not automated in the
  leak suite).

### Changed
- Repository cleanup (no code change): process documents (plans, patches,
  host-run logs, the verification record) are removed from the tree; their
  decisions are in `docs/adr/`. The policy schema is regenerated from the
  struct (adds `landlock`, `shm`, `shm_size`, `tmp_size`). Example profiles use
  `/tmp/hisn-out` as `grantable_rw`, so they validate on a fresh host. CI builds
  the musl binary and validates the example profiles.

## [0.3.3] - 2026-11-06

### Fixed
- **Session DNS on systemd-resolved hosts.** The session's `/etc/resolv.conf`
  is now built from the host's non-loopback nameservers, else the
  systemd-resolved upstream file `/run/systemd/resolve/resolv.conf`, else the
  launch fails with `no usable DNS resolver …`. Loopback nameservers are never
  passed in, and an empty resolv.conf is never written. Evidence reported from a
  Fedora 45 host (hisn 0.3.2, wakil-dev rootfs): the session's resolv.conf was
  empty, `getent hosts example.com` returned rc=2, while `curl -sI https://1.1.1.1`
  returned HTTP/2 301. The host resolv.conf was the systemd stub (127.0.0.53)
  and the real upstreams were in `/run/systemd/resolve/resolv.conf`. The Fedora
  host itself was not re-run for this release. On the build host (non-loopback
  host resolv.conf) a `network = "host"` session showed the host nameserver
  with loopback dropped, and `getent hosts example.com` returned rc=0.
- **Rootfs sessions on `network = "host"` no longer fail with `no usable DNS
  resolver`** when the image's own `etc/resolv.conf` is empty (the wakil-dev
  image). The first version of this fix read only the image file for a rootfs
  session, so such a launch failed closed while the host had working
  resolvers. The precedence is now: `[net] nameservers`, then the host
  `/etc/resolv.conf`, then `/run/systemd/resolve/resolv.conf`, and the image's
  `etc/resolv.conf` only when neither host source has a usable nameserver. A
  populated image never shadows a working host resolver. The image file is read
  with `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`), so a symlink in any
  component, including `etc`, is refused, and the upstream file is read
  from the real host, not from inside the image. Regression check: leak test
  L50 (runs when `HISN_TEST_ROOTFS` is set).

### Added
- **`[net] nameservers = ["ip", ...]`** (profile): replaces the derived resolver
  list. Empty, non-IP and loopback entries are rejected at `hisn profile validate`.
- **`hisn exec --no-tty`**: non-interactive exec with no pty. Stdin is
  `/dev/null`; stdout and stderr are client-owned pipes that the client copies to
  its own stdout and stderr, so the sandbox never receives the caller's terminal.
  `--tty --no-tty` is a usage error. The refusal for a terminal without either
  flag still applies and now names both options.
- **`mounts.ro` accepts `src:dst`** (ADR 0012): the host path `src` is bound
  read-only (`ro,nosuid,nodev`) at the in-session path `dst`. Same-path entries
  are unchanged. `dst` under `/run/hisn` or a runtime root, `dst` containing
  `..`, and `dst` colliding with another session mount are rejected at validate,
  naming the path. A symlinked `src` directory is resolved on the host.
- `policy validate` and `profile validate` now run the mount plan, so mount
  conflicts are refused at validate, not only at session start.
- Leak tests L47–L49 (`src:dst` mount, validate refusals, symlinked source).

## [0.3.2] - 2026-11-05

Hardening before the tag (same version):
- `rootfs import` moved to `rootfs_import`: streaming `tar` crate extraction with
  explicit hardening, unique staging, no-clobber / rename-aside `--replace`,
  `manifest.json` written without following archive links, option-like
  `--from-image` values refused.
- `[rootfs] name` that cannot be resolved is an error (it used to fall back to the
  host toolchain); a rootfs overlapping a writable mount, or with a symlinked
  `/etc`, is refused.
- `[home] persist` refuses fixed host trees, shared dirs, hisn's own state dirs and
  directories owned by someone else.
- ssh proxy rejects malformed SIGN_REQUESTs locally, caps clients, times out idle
  ones.

### Added
- **Persistent `$HOME`** (`[home] persist`, `--home-persist`): a profile may
  declare a persistent home directory that survives across sessions, bind-mounted
  rw at the same in-sandbox path. Refuse list (real `$HOME`, ancestors of
  `$HOME`, `/`, cwd, ancestors of cwd) enforced before any namespace exists. Risk
  label `home-persist` (Data). ADR 0009. Leak test L42.
- **Read-only rootfs** (`[rootfs] name|path`, `--rootfs-path`): a profile may
  declare a rootfs tree that replaces the host toolchain dirs (`/usr`, `/bin`,
  `/sbin`, `/lib`, `/lib32`, `/lib64`, `/opt`, `/nix`, `/etc`) inside the sandbox.
  All rootfs mounts are `ro, nosuid, nodev`. Host `/usr`, `/opt`, `/nix` are not
  visible when a rootfs is set. `hisn rootfs import|list|path|rm` subcommand with
  streaming extraction (via the `tar` crate — handles ustar prefix, GNU
  LongLink, and PAX extended headers) and hardening (strip setuid, reject
  traversal, reject hard links outside, reject symlink-then-write, skip
  devices, atomic staging). `hisn check` reports the rootfs store. Risk label
  `rootfs` (Trust). ADR 0010. Leak tests L43, L44, L46.
- **SSH agent T1** (`[ssh] agent = true`, `keys = [...]`): a filtering proxy that
  forwards only `REQUEST_IDENTITIES` and `SIGN_REQUEST`, rejects all mutations
  (`ADD`, `REMOVE`, `LOCK`, `UNLOCK`, `EXTENSION`), filters by fingerprint
  allowlist, and injects `SSH_AUTH_SOCK` into the scrubbed env. The host
  `SSH_AUTH_SOCK` is never mounted. Every forwarded sign request is logged
  (fingerprint, session id) — allowlist or not. The accept loop retries on
  `EMFILE`/`ENFILE`/`EAGAIN`. Risk label `ssh-agent` (Signing). ADR 0011.
  Leak test L45.

### Changed
- `Cargo.toml` version bumped to 0.3.2.
- CI: musl target (`x86_64-unknown-linux-musl`) added to the release workflow
  alongside the glibc build, with a `-musl` suffix in the asset name. Glibc
  remains the default download.

### Tests
- L42 (home-persist): persist dir created, cross-session persistence (file
  written in session A exists in B), symlink escape blocked, pre-0.3.2 home
  location fails, each refuse-list case (real `$HOME`, ancestor of `$HOME`,
  `/`, cwd, ancestor of cwd) rejected before any namespace exists, HOME env
  is the sandbox path, persist ≠ real `$HOME`.
- L43 (rootfs, with `HISN_TEST_ROOTFS`): host `/opt` marker not visible,
  host binary not executable, `/usr` mount shows `ro,nosuid,nodev` in
  mountinfo, remount cannot drop ro, username matches, `nosuid` enforced.
- L44 (rootfs import hardening, always runs): path traversal, absolute names,
  hard link escape, setuid stripping on a synthetic tar.
- L46 (rootfs symlink traps, with `HISN_TEST_ROOTFS`): symlink traps in
  `/usr/local/bin` and absolute symlinks to host `$HOME` do not reach host
  data.
- L45 (ssh-agent): two ed25519 keys; with `keys=[fp1]`: `ssh-add -l` shows
  only key1, key2 filtered, ssh-add (add) and ssh-add -D (remove all) from
  inside session fail, host agent still lists both keys, proxy socket absent
  after teardown; without `keys=`: both keys listed, add/remove still fail
  (skip if ssh-agent or ssh-add not found).

## [0.3.1] - 2026-11-03

### Fixed
- L17 signal race (7b162c7, 809da11): the control thread left `SIGCHLD`,
  `SIGTERM`, `SIGINT`, `SIGHUP` and `SIGWINCH` unblocked, so the kernel could
  deliver them to it and the main thread's `sigsuspend` was never woken (a
  detached supervisor hung after its init exited; seen on ubuntu-22.04 CI).
  The control thread now blocks them. 7b162c7 also made the L29 test and
  `profiles/docker-socket.toml` use `network = "none"` (host mode needs
  Landlock ABI >= 6, absent on ubuntu-22.04).
- Verification rows for CI and the host run: see `docs/VERIFICATION.txt` (removed from the tree after 0.3.3; the release tags carry it).
  The 0.3.0 tag points at afdccd0 and does not contain these fixes.

## [0.3.0] - 2026-11-03

### Added
- **Profiles** (`hisn-profile/v1`): an envelope around `hisn-policy/v1` that
  layers orchestration surface (services, forwards, host_services, docker tier,
  risk labels) on top of the isolation contract. `hisn run --profile <name|path>`
  resolves the profile by name (`$HISN_PROFILES/<name>.toml`, then built-in
  `profiles/<name>.toml` next to the binary) or path. `--profile` and `--policy`
  are mutually exclusive. Built-in profiles: `base` (the 0..2 sandbox),
  `wakil` (0.2 sandbox + `grantable_rw`). `hisn profile list|explain|validate`.
  A profile under the session cwd or a rw grant cannot satisfy `risk_ack`
  (`E_PROFILE_UNTRUSTED`); `./<name>.toml` is not in the search path
  (`E_PROFILE_NOTFOUND` with `$HISN_PROFILES` unset).
  A profile with no new tables yields the 0.2 mount plan (L25).
- **Risk labels**: every profile capability that widens the boundary carries a
  fixed label (`none`, `data`, `signing`, `host-exec`, `root-equivalent`,
  `kernel-surface`), computed by hisn from the capability. `hisn run` prints
  `RISK: <label> — <capability>` per widening capability at start unless
  `--quiet-risk`. `root-equivalent`, `signing`, `host-exec` require a matching
  `risk_ack` (`E_RISK_ACK_REQUIRED` / `E_RISK_ACK_MISMATCH`). An unknown
  `[[forward]]` socket without explicit `risk` is a load error. Labels are
  recorded in `risk.json` in the session dir and in `inspect --json`.
- **Socket forwarding** (`[[forward]]`): expose an existing host unix socket
  inside at `expose` via `open_tree(OPEN_TREE_CLONE)` + `move_mount`, read-only.
  `connect` works; `unlink` → `EROFS`/`EBUSY`; the host path is absent inside.
- **Host-side services** (`[[host_services]]`): hisn starts a host-side process
  as the user (no extra privilege), waits for readiness (socket/tcp/command,
  timeout default 15 s, fail closed), then forwards its socket. Stop = signal +
  grace + KILL at session end. Requires `risk_ack = "host-exec"`.
- **Docker T2** (`[docker] tier = "socket"`): raw `[[forward]]` of the Docker
  daemon socket with label `root-equivalent` and required `risk_ack =
  "root-equivalent"`. `tier = "proxy"` and `nested_userns = true` are rejected
  with `E_NOT_SUPPORTED` (0.4). Shipped: `profiles/docker-socket.toml`,
  `profiles/deploy-example.toml`. The socket dies with the session;
  containers the daemon started do not.
- **In-sandbox services** (`[[services]]`): start a long-lived process inside
  the sandbox through the exec helper chain (same confinement as the main
  command), before START. Readiness: socket stat (for paths under cwd) with
  timeout (default 15 s, fail closed). Stop: best-effort signal + grace + KILL
  (checks if the service is still alive before sleeping). `restart = "none"`
  only. `ls --json` and `inspect --json` gain a `services` array (state is
  evidence-based: `"ready"` after readiness, `"exited"` when the status socket
  closes). Shipped: `profiles/kvr-example.toml`. `hisn profile explain` prints
  a socket-hijack warning for each `[[services]]` entry with a `socket` field.

### Changed
- `sethostname` in init is now best-effort (some containers block it via seccomp
  even in a new UTS ns; the hostname is cosmetic, not a security boundary).
  A WARN line is logged when it fails.

### Removed (0.3.0 scope)
- `ready.command` and `ready.tcp` are not in the `[[services]]` schema
  (`ServiceReadinessSpec` uses `deny_unknown_fields`). `ready.command` would
  run on the host with the user's credentials while the risk label says `none`
  (P25); re-adding it through the exec helper chain is 0.3b work. `ready.tcp`
  is not available for in-sandbox services in 0.3 (use `ready.socket`).

### Tests
- L25 (profile base == 0.2 plan), L26 (profile under cwd → E_PROFILE_UNTRUSTED),
  L29 (docker-socket: RISK line, docker ps, missing risk_ack → load error),
  L31 (in-sandbox service: connectable, dies with session, no extra mounts),
  L36 (forward: connect, unlink EROFS/EBUSY, host path absent, other sockets
  invisible), L37 (host_service: socket at expose, connect works, host process
  gone after session end), L41 (service readiness timeout → fail closed).

## [0.2.2] - 2026-11-02

### Fixed
- **User name inside the sandbox.** 0.2.1 took the name for `/etc/passwd` and
  `/etc/group` from `$USER`, which a scrubbed launch environment (Wakil,
  `env -i`) does not have, so `id -un` and `echo $USER` showed `user`. The name
  now comes from `getpwuid_r(geteuid())` (fallback `user` only if the lookup
  fails or the name is unusable; `hisn run -v` logs why).

### Changed
- `USER` and `LOGNAME` are set in the sandbox environment, computed from that
  name, like `HOME`: never copied from the host environment, and `env.pass`,
  `env.set` and `exec` requests cannot override them (an `exec` request naming
  them is refused as a computed name). POLICY-SPEC and DESIGN §8 updated.
  A 0.2.1 policy yields the same mount plan. Differences: the two new
  variables; the content of the generated `/etc/passwd` / `/etc/group` (host
  login name instead of the placeholder `user` under a scrubbed launch
  environment); a policy that set `USER`/`LOGNAME` now loses to the computed
  value. Session start now queries the host user database once
  (`getpwuid_r`), which can be slow with an unreachable network backend.

### Tests
- Leak test L1c (`id -un`, `$USER`, `$LOGNAME`, `getent passwd` show the host
  user, also for a session started under `env -i`); unit tests for the lookup
  and fallback, stub generation and the computed names.

## [0.2.1] - 2026-11-02

### Added
- **`/dev/shm`** (`session.shm`, default `false`): optional tmpfs at `/dev/shm`
  with configurable size (`session.shm_size`, MiB, default 64). Default off =
  no `/dev/shm` (0.2 behavior).
- **`/tmp` size** (`session.tmp_size`, MiB, default 1024, range 16..=65536):
  replaces the hardcoded 1 GiB constant with a policy key.
- **`--ready-fd N`** on `hisn run`: after the session is live, writes `"ready\n"`
  to fd N and closes it. For programmatic readiness (Wakil).
- **Opaque exec ids**: every exec gets `exec_id = "e-<n>"` (monotonic, never
  reused). `signal` accepts `exec_id` (preferred) or `pid` (deprecated, kept
  for 0.2 clients); a recycled `pid` is rejected with `E_NOT_FOUND`.
- **Frozen `--json` schemas**: `hisn ls --json` and `hisn inspect --json` emit
  `{"schema":"hisn-ls/v1",…}` / `{"schema":"hisn-inspect/v1",…}`. `cwd`,
  `hostname`, `network` are included in `ls --json`.
- **`hisn ls --prune`**: remove stale session directories (no live
  supervisor). Stale = control socket refuses AND supervisor pid is gone or
  has a different starttime. Removal is fd-relative (`openat2` with
  `NO_SYMLINKS|NO_XDEV|BENEATH`), so a planted symlink is unlinked and never
  followed and a planted bind mount is never entered; it is owner-checked and
  confined to the one session directory.
- **Stale session cleanup on `hisn run --session-id X`**: if the dir is
  stale, remove it and proceed; if live, `E_EXISTS` stands.
- **Stale session cleanup on `hisn kill --session X`**: if stale, remove the
  dir and exit 0 with `"session X was stale; removed"`.
- **`supervisor.pid`** file in the session dir: written at start with the
  supervisor pid and starttime for stale-detection.
- **R5 ancestry retry** (OPEN-POINTS P16): `is_descendant_of` retries the
  whole `/proc/<pid>/status` walk on `ENOENT`/`ESRCH`/`EINTR` (3 attempts,
  50 ms apart). The retry targets the sandbox init (a specific pid), not
  "any pid 1".

### Changed
- **passwd/group stub** verified to use the host username (`HostFacts.username`
  from `$USER`); `id -un` inside the sandbox prints the host username.
- **init argv scrub**: after START, init overwrites its argv memory in place
  with `"hisn-init"` so the session id, policy path, and session dir do not
  appear in `/proc/1/cmdline` inside the sandbox. Best-effort.
- **musl ioctl casts** (OPEN-POINTS P22): ioctl request constants cast with
  `as _` so `x86_64`/`aarch64-unknown-linux-musl` compile. The musl target
  has not been leak-tested (stdlib not installed in the build sandbox).

### Known issues
- Pending from the external §14 review (OPEN-POINTS): align DESIGN §4.5 with §7
  on root-tmpfs renames; stop a continuous stream of spawns from starving a
  hard revoke.

## [0.2.0] - 2026-11-01

First release.

### Added
- **Sandbox sessions** (`hisn run`): user, mount, pid, ipc, uts and net
  namespaces; an empty tmpfs root entered with `pivot_root` and the old root
  detached; the working directory at the identical host path (rw), a read-only
  toolchain, private tmpfs `$HOME`, `/tmp` and `/run`. Anything else does not
  exist (ENOENT).
- **Confinement inside the sandbox:** all capabilities dropped, `no_new_privs`,
  a seccomp denylist (`mount`, `unshare`, `setns`, `open_tree`, `ptrace`, `bpf`,
  `io_uring`, `clone` with `CLONE_NEW*`, `clone3` answered with ENOSYS, ...),
  Landlock as a second write-restricting layer, a non-dumpable capless PID 1,
  rlimits, and an environment rebuilt from scratch (`env.pass` allowlist).
- **Grants** (`hisn grant`, `hisn revoke`, `hisn ls`, `hisn inspect`,
  `hisn kill`): the host-side supervisor adds and removes bind mounts in a
  running session through a control socket the sandbox cannot name or use.
  Grants end with the session. Soft revoke guarantees only that the path no
  longer resolves; `revoke --hard` kills every sandbox process.
- **`hisn exec`** (v0.2): run further commands in a running session, in the same
  namespaces, with the same confinement and the same grants, optionally on a
  pty (`--tty`, with resize). `hisn run --detach` starts a session that is only
  exec'd into. Confinement is re-applied on every exec (DESIGN §14).
- **Policy** (`hisn-policy/v1` TOML, `hisn policy validate`, JSON schema in
  `schemas/`), including `[landlock] scoped` (below).
- **`hisn check`**: host capability report (kernel, user namespaces, Landlock,
  seccomp, mount API); exit 2 when a required capability is missing.
- **Leak suite** (`make leaktest`, L1-L24): one `PASS|FAIL|SKIP|WEAK` line per
  check and a `RESULT:` line; non-zero exit on any FAIL. `make leaktest-log`
  writes a dated log with a header (commit, tree state, date, host, kernel,
  hisn version). `docs/VERIFICATION.txt` recorded what was run, where (removed from the tree after 0.3.3).
- Documentation: DESIGN, POLICY-SPEC, OPEN-POINTS, ROADMAP, WAKIL-INTEGRATION.

### Changed
- Landlock `signal` and `abstract_unix_socket` scoping is **off by default**
  (`[landlock] scoped = []`) so that one exec can signal processes started by an
  earlier exec of the same session (OPEN-POINTS P17). The filesystem ruleset,
  capabilities, `no_new_privs`, seccomp and environment scrubbing are
  unchanged. Opt in with `scoped = ["signal"]` and/or
  `scoped = ["abstract_unix_socket"]`.
- With `network = "host"` the abstract-unix-socket scope is always applied; only
  `--allow-host-abstract-sockets` removes it, and that is audited (found by the
  external §14 review; already enforced, now covered by leak test L24).

### Security
- `hisn exec` verifies fail-closed, before running anything, that the root it
  entered is the sandbox root (DESIGN D25).

[Unreleased]: https://github.com/treeol/hisn/compare/v0.7.3...HEAD
[0.7.3]: https://github.com/treeol/hisn/compare/v0.7.2...v0.7.3
[0.7.2]: https://github.com/treeol/hisn/compare/v0.7.1...v0.7.2
[0.7.1]: https://github.com/treeol/hisn/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/treeol/hisn/compare/v0.6.7...v0.7.0
[0.6.7]: https://github.com/treeol/hisn/compare/v0.6.5...v0.6.7
[0.6.5]: https://github.com/treeol/hisn/compare/v0.6.4...v0.6.5
[0.6.4]: https://github.com/treeol/hisn/compare/v0.6.3...v0.6.4
[0.6.3]: https://github.com/treeol/hisn/compare/v0.6.2...v0.6.3
[0.6.2]: https://github.com/treeol/hisn/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/treeol/hisn/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/treeol/hisn/releases/tag/v0.6.0
[0.5.1]: https://github.com/treeol/hisn/releases/tag/v0.5.1
[0.5.0]: https://github.com/treeol/hisn/releases/tag/v0.5.0
[0.4.3]: https://github.com/treeol/hisn/releases/tag/v0.4.3
[0.4.2]: https://github.com/treeol/hisn/releases/tag/v0.4.2
[0.4.1]: https://github.com/treeol/hisn/releases/tag/v0.4.1
[0.3.2]: https://github.com/treeol/hisn/releases/tag/v0.3.2
[0.2.0]: https://github.com/treeol/hisn/releases/tag/v0.2.0
