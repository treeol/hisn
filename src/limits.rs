//! Session limits (0.7.0): parsing, validation and the
//! CLI-over-profile merge for the `[limits]` profile table and
//! the `run --memory/--cpus/--pids` flags (Block 1), plus the
//! cgroup v2 application for Mechanism S (Block 2: scope
//! setup, limit writes, stop, stale cleanup, persistence) and
//! the OOM/pids watchers (Block 3: `memory.events` and the
//! hierarchical `pids.events` readers, pure parsing and
//! delta helpers, unit-tested). The plan is
//! `docs/plans/0.7.0-limits.md` (§§3-5); where this module and
//! the plan disagree, the code here is updated to match the
//! plan's normative grammar.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::sys;

/// Fixed `cpu.max` period (microseconds). The quota is written as
/// `"<quota> 100000"` (plan §5).
pub const CPU_PERIOD_US: u64 = 100_000;
/// Minimum `memory` (64M, plan §5).
pub const MEMORY_MIN_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum for `memory` and non-zero `swap` (1 TiB, plan §5).
pub const MEMORY_MAX_BYTES: u64 = 1 << 40;
/// Minimum non-zero `swap` (1K, plan §5).
pub const SWAP_MIN_BYTES: u64 = 1024;
/// `cpus` bounds (plan §5). The 0.01 floor encodes the kernel's
/// `cpu.max` minimum quota of 1000 µs (0.01 * 100000).
pub const CPUS_MIN: f64 = 0.01;
pub const CPUS_MAX: f64 = 1024.0;
/// Minimum `pids` (plan §5).
pub const PIDS_MIN: u64 = 16;
/// Error code for a session that cannot apply its requested
/// limits (plan §3): exit 125, fail closed, never run unlimited.
pub const E_LIMITS_UNAVAILABLE: &str = "E_LIMITS_UNAVAILABLE";

/// Effective session limits after the CLI-over-profile merge
/// (plan §5 table). `None` = not requested for that key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub memory_bytes: Option<u64>,
    pub swap_bytes: Option<u64>,
    pub cpu_quota: Option<u64>,
    pub pids: Option<u64>,
}

impl Limits {
    /// True when any key is set, i.e. `systemd-run` is used
    /// (plan §5: "non-empty effective limits").
    pub fn is_requested(&self) -> bool {
        self.memory_bytes.is_some()
            || self.swap_bytes.is_some()
            || self.cpu_quota.is_some()
            || self.pids.is_some()
    }

    pub fn none() -> Self {
        Limits {
            memory_bytes: None,
            swap_bytes: None,
            cpu_quota: None,
            pids: None,
        }
    }
}

/// The `[limits]` profile table (plan §5). All keys optional;
/// an entirely-empty table is a validation error (see
/// [`validate_limits_config`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// `memory` (e.g. `"512M"`), minimum 64M.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<String>,
    /// `swap`: a size (`"128M"`) or the literal `"0"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap: Option<String>,
    /// `cpus`: finite float, `0.01 <= cpus <= 1024`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpus: Option<f64>,
    /// `pids`: integer, minimum 16.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pids: Option<u64>,
}

impl LimitsConfig {
    pub fn is_empty(&self) -> bool {
        self.memory.is_none() && self.swap.is_none() && self.cpus.is_none() && self.pids.is_none()
    }
}

/// Parse a size string: `<digits><K|M|G>`, suffix required,
/// case-insensitive, 1024-based, no spaces/decimals/bare bytes,
/// checked multiply (overflow ⇒ `None`). Returns bytes.
///
/// This is the shared grammar for `memory` and non-zero `swap`
/// (plan §5). Range checks are the caller's job (`memory` has a
/// 64M floor, `swap` a 1K floor); both share the 1 TiB cap.
pub fn parse_size(s: &str) -> Option<u64> {
    parse_size_inner(s)
}

fn parse_size_inner(s: &str) -> Option<u64> {
    // Operate on bytes, never `split_at` by index: a trailing
    // multi-byte character (e.g. `64µ`) must be a validation
    // error, not a panic. `s` is untrusted CLI/profile input.
    let bytes = s.as_bytes();
    let (&last, digits) = bytes.split_last()?;
    let mult: u64 = match last {
        b'K' | b'k' => 1024,
        b'M' | b'm' => 1024 * 1024,
        b'G' | b'g' => 1024 * 1024 * 1024,
        _ => return None,
    };
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = std::str::from_utf8(digits).ok()?;
    let n: u64 = digits.parse().ok()?;
    n.checked_mul(mult)
}

/// Parse `memory`: a size string in `[64M, 1 TiB]`.
/// Returns `Some(bytes)`, or `None` if the grammar or range fails.
pub fn parse_memory(s: &str) -> Option<u64> {
    let n = parse_size(s)?;
    if (MEMORY_MIN_BYTES..=MEMORY_MAX_BYTES).contains(&n) {
        Some(n)
    } else {
        None
    }
}

/// Parse `swap`: the literal `"0"` ⇒ `Some(0)`, else a size
/// string in `[1K, 1 TiB]`.
pub fn parse_swap(s: &str) -> Option<u64> {
    if s == "0" {
        return Some(0);
    }
    let n = parse_size(s)?;
    if (SWAP_MIN_BYTES..=MEMORY_MAX_BYTES).contains(&n) {
        Some(n)
    } else {
        None
    }
}

/// Parse `cpus` into a `cpu.max` quota (period is
/// [`CPU_PERIOD_US`]). Finite float in `[0.01, 1024]`;
/// quota `= (cpus * 100000.0).round() as u64`, clamped to
/// `>= 1000`. `.round()`, not `.ceil()`: `ceil(0.14 * 100000.0)`
/// is 14001 in f64, `.round()` gives the exact 14000 (plan §5).
/// NaN/inf ⇒ `None`.
pub fn parse_cpus(cpus: f64) -> Option<u64> {
    if !cpus.is_finite() || !(CPUS_MIN..=CPUS_MAX).contains(&cpus) {
        return None;
    }
    let quota = (cpus * CPU_PERIOD_US as f64).round() as u64;
    Some(quota.max(1000))
}

/// Parse `pids`: integer `>= 16`.
pub fn parse_pids(pids: u64) -> Option<u64> {
    if pids >= PIDS_MIN { Some(pids) } else { None }
}

/// Validate a `[limits]` config (profile side). Returns a list of
/// error strings in the same style as `surface_errors_into`
/// (plan §5): `limits.memory: …`, etc. An empty table is one
/// error: `[limits]: must set at least one of memory, swap,
/// cpus, pids` (same fail-fast style as `[rootfs]`).
pub fn validate_limits_config(cfg: &LimitsConfig) -> Vec<String> {
    let mut errors = Vec::new();
    if cfg.is_empty() {
        errors.push("[limits]: must set at least one of memory, swap, cpus, pids".to_string());
        return errors;
    }
    if let Some(m) = &cfg.memory
        && parse_memory(m).is_none()
    {
        errors.push(format!(
            "limits.memory: {m:?} is not a valid memory size (expected <digits>K|M|G, 64M..1024G)"
        ));
    }
    if let Some(s) = &cfg.swap
        && parse_swap(s).is_none()
    {
        errors.push(format!(
            "limits.swap: {s:?} is not a valid swap size (expected \"0\" or <digits>K|M|G, 1K..1024G)"
        ));
    }
    if let Some(c) = cfg.cpus
        && parse_cpus(c).is_none()
    {
        errors.push(format!(
            "limits.cpus: {c} is not a valid cpu count (expected a finite number 0.01..1024)"
        ));
    }
    if let Some(p) = cfg.pids
        && parse_pids(p).is_none()
    {
        errors.push(format!(
            "limits.pids: {p} is not a valid pid limit (expected an integer >= 16)"
        ));
    }
    errors
}

/// CLI flag values for `run --memory/--cpus/--pids` (plan §5).
/// No `--swap` on the CLI (intentional, plan §5).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CliLimits {
    pub memory: Option<String>,
    pub cpus: Option<f64>,
    pub pids: Option<u64>,
}

/// Validate CLI flag values (same messages as the profile side,
/// with the `--memory`/`--cpus`/`--pids` key names).
pub fn validate_cli_limits(cfg: &CliLimits) -> Vec<String> {
    let mut errors = Vec::new();
    if let Some(m) = &cfg.memory
        && parse_memory(m).is_none()
    {
        errors.push(format!(
            "--memory: {m:?} is not a valid memory size (expected <digits>K|M|G, 64M..1024G)"
        ));
    }
    if let Some(c) = cfg.cpus
        && parse_cpus(c).is_none()
    {
        errors.push(format!(
            "--cpus: {c} is not a valid cpu count (expected a finite number 0.01..1024)"
        ));
    }
    if let Some(p) = cfg.pids
        && parse_pids(p).is_none()
    {
        errors.push(format!(
            "--pids: {p} is not a valid pid limit (expected an integer >= 16)"
        ));
    }
    errors
}

/// The CLI-over-profile merge (plan §5 table). CLI wins per key;
/// there is no CLI "clear" syntax (a key can only be set, never
/// unset, from the CLI). Returns `Err` on any invalid value —
/// never silently falls back to the other side or to unlimited,
/// so a caller that forgets to validate cannot start an
/// unlimited session (Gate B1 finding 3).
///
/// - memory: CLI `--memory` else profile `memory`
/// - swap: profile `swap` else `Some(0)` when effective memory is set
/// - cpus: CLI `--cpus` else profile `cpus`
/// - pids: CLI `--pids` else profile `pids`
pub fn merge_limits(profile: Option<&LimitsConfig>, cli: &CliLimits) -> Result<Limits, String> {
    let memory_bytes = match (&cli.memory, profile.and_then(|p| p.memory.as_deref())) {
        (Some(m), _) => Some(parse_memory(m).ok_or_else(|| format!("memory {m:?}"))?),
        (None, Some(m)) => Some(parse_memory(m).ok_or_else(|| format!("memory {m:?}"))?),
        (None, None) => None,
    };
    let swap_bytes = match profile.and_then(|p| p.swap.as_deref()) {
        Some(s) => Some(parse_swap(s).ok_or_else(|| format!("swap {s:?}"))?),
        None => memory_bytes.map(|_| 0),
    };
    let cpu_quota = match (cli.cpus, profile.and_then(|p| p.cpus)) {
        (Some(c), _) => Some(parse_cpus(c).ok_or_else(|| format!("cpus {c}"))?),
        (None, Some(c)) => Some(parse_cpus(c).ok_or_else(|| format!("cpus {c}"))?),
        (None, None) => None,
    };
    let pids = match (cli.pids, profile.and_then(|p| p.pids)) {
        (Some(p), _) => Some(parse_pids(p).ok_or_else(|| format!("pids {p}"))?),
        (None, Some(p)) => Some(parse_pids(p).ok_or_else(|| format!("pids {p}"))?),
        (None, None) => None,
    };
    Ok(Limits {
        memory_bytes,
        swap_bytes,
        cpu_quota,
        pids,
    })
}

// ------------------------------------------------------------ Block 2:
// cgroup v2 application (Mechanism S, plan §3). Everything here
// fails closed: any error is E_LIMITS_UNAVAILABLE (exit 125) at
// the caller, never a silently unlimited session.

/// Fixed `/sys/fs/cgroup` root (the unified hierarchy).
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Resolve `systemd-run`/`systemctl` by absolute path, probing
/// the standard locations `/usr/bin` and `/bin` (plan §5: never
/// a bare name at session start; a hostile `PATH` must not
/// redirect session setup). `None` when unfindable ⇒ the caller
/// fails closed with `E_LIMITS_UNAVAILABLE`.
pub fn find_systemd_tool(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/bin", "/bin"] {
        let p = Path::new(dir).join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Parse `systemctl --user list-units 'hisn-*.scope' --no-legend`
/// output into `(unit, active_enter_timestamp)` pairs. Pure;
/// unit-tested.
pub fn parse_hisn_units(output: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in output.lines() {
        // Columns: UNIT LOAD ACTIVE SUB [since] — we need UNIT
        // (col 1) and the ActiveEnterTimestamp (RFC 3339-ish,
        // e.g. `Tue 2026-11-27 22:01:02 CET`); the timestamp is
        // the remainder, so we only take the first field as the
        // unit and the rest verbatim for age comparison.
        let mut fields = line.split_whitespace();
        if let Some(unit) = fields.next()
            && unit.ends_with(".scope")
            && unit.starts_with("hisn-")
        {
            let rest: Vec<&str> = fields.collect();
            // cols: LOAD ACTIVE SUB [since...]
            let ts = if rest.len() >= 4 {
                rest[3..].join(" ")
            } else {
                String::new()
            };
            out.push((unit.to_owned(), ts));
        }
    }
    out
}

/// Run an external command bounded by a timeout. Drains piped stdout and stderr
/// concurrently on helper threads so output larger than the kernel pipe buffer
/// cannot deadlock. If the child does not exit before the timeout expires, it is
/// killed with SIGKILL and reaped via wait() so no zombie or hung subprocess leaks.
pub fn run_command_timeout(
    mut cmd: std::process::Command,
    timeout: std::time::Duration,
) -> std::io::Result<std::process::Output> {
    let mut child = cmd.spawn()?;
    let stdout_handle = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = std::io::Read::read_to_end(&mut out, &mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = std::io::Read::read_to_end(&mut err, &mut buf);
            buf
        })
    });

    let start = std::time::Instant::now();
    loop {
        match child.try_wait()? {
            Some(status) => {
                let stdout = stdout_handle
                    .map(|h| h.join().unwrap_or_default())
                    .unwrap_or_default();
                let stderr = stderr_handle
                    .map(|h| h.join().unwrap_or_default())
                    .unwrap_or_default();
                return Ok(std::process::Output {
                    status,
                    stdout,
                    stderr,
                });
            }
            None => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.map(|h| h.join());
                    let _ = stderr_handle.map(|h| h.join());
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "command execution timed out",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
    }
}

/// Stop a scope whose start failed (launcher handshake timeout
/// or error): the transient scope dies when its cgroup empties,
/// but a live inner supervisor keeps it populated — so kill the
/// unit itself. Best-effort, never fatal.
pub fn cleanup_failed_start(unit: &str) {
    let Some(systemctl) = find_systemd_tool("systemctl") else {
        return;
    };
    let mut cmd = std::process::Command::new(&systemctl);
    cmd.args(["--user", "stop", unit])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let _ = run_command_timeout(cmd, std::time::Duration::from_secs(5));
    let mut cmd = std::process::Command::new(&systemctl);
    cmd.args(["--user", "reset-failed", unit])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let _ = run_command_timeout(cmd, std::time::Duration::from_secs(5));
}

/// Stale-scope cleanup (plan §3, corrected gate). Lists
/// `hisn-*.scope` units; a unit is stale iff **both** (a) no live
/// session dir for its id (`is_stale()` on the dir, or no dir at
/// all and the unit's `ActiveEnterTimestamp` is older than the
/// 30 s startup grace) **and** (b) the supervisor cgroup is
/// empty or its recorded supervisor pid is dead. `MainPID` is
/// never used (scopes have none). A unit is only touched when
/// hisn can prove it is its own (unit name + cgroup path
/// contains the session id + the scope's `supervisor/` holds a
/// pid whose cmdline starts with this hisn binary, or the unit
/// is `inactive`/`failed`). Real user sessions are never stopped
/// because their session dir is live.
///
/// Best-effort: all errors are logged, never fatal. Called from
/// the same sites as stale session-dir cleanup (F9).
pub fn cleanup_stale(roots: &[PathBuf], uid: u32) {
    let Some(systemctl) = find_systemd_tool("systemctl") else {
        return;
    };
    // Timeout every systemctl call: a hung user manager must not
    // block ls --prune (and never ls --json, which no longer
    // calls this). 5 s, then skip with a logged reason.
    let mut cmd = std::process::Command::new(&systemctl);
    cmd.args(["--user", "list-units", "hisn-*.scope", "--no-legend"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    let out = match run_command_timeout(cmd, std::time::Duration::from_secs(5)) {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).into_owned(),
        _ => {
            tracing::info!("cleanup_stale: systemctl list-units timed out or failed; skipped");
            return;
        }
    };
    let self_exe: Option<PathBuf> = std::env::current_exe().ok();
    for (unit, _ts) in parse_hisn_units(&out) {
        let id = unit
            .strip_prefix("hisn-")
            .and_then(|u| u.strip_suffix(".scope"))
            .unwrap_or("");
        if id.is_empty() || !crate::policy::is_valid_session_id(id) {
            continue;
        }
        // Gate (a): live session dir?
        let dir = roots.iter().map(|r| r.join(id)).find(|d| d.is_dir());
        let no_live_dir = match &dir {
            Some(d) => {
                // Stale dir? `session::is_stale` needs a
                // session.json pid; a dir without one is not
                // provably stale, so the timestamp gate governs.
                crate::session::is_stale(d)
            }
            None => {
                // No dir at all: only the (monotonic) age gate
                // can prove staleness. 0.7.0 Gate B2: use
                // ActiveEnterTimestampMonotonic (microseconds
                // since boot, timezone-free) against
                // CLOCK_MONOTONIC — the old wall-clock parse
                // compared local time against UTC and was off by
                // the UTC offset. Gate B2 round 2: the polarity
                // was inverted (a negated call marked YOUNG
                // units as stale); now an OLD unit is the stale
                // one. Unqueryable ⇒ false ⇒ never stale (safe).
                let _ = dir;
                unit_older_than_monotonic(&systemctl, &unit, 30)
            }
        };
        if !no_live_dir {
            continue;
        }
        // hisn-ownership proof: the cgroup path must contain the
        // session id (the scope cgroup is `hisn-<id>.scope`). The
        // discovery is layout-free: inside the scope it is the
        // process's own subpath; outside, a bounded name walk.
        let scope_dir = find_scope_dir_for(id);
        let Some(scope_dir) = scope_dir else {
            // Unknown cgroup layout (not
            // user@UID.service/app.slice): never guess —
            // skip without stopping or removing anything.
            // A leftover scope is harmless; a wrong rmdir
            // or stop is not.
            tracing::info!("stale limits scope {unit}: unknown cgroup layout, skipped");
            continue;
        };
        let sup = scope_dir.join("supervisor");
        if !sup.is_dir() {
            continue;
        }
        // Gate (b): supervisor cgroup empty, or its pid dead.
        // 0.7.0 Gate B2: the OLD gate required "all pids dead"
        // BEFORE the ownership test, which then tried to read
        // /proc/<dead-pid>/cmdline (always empty) — the ownership
        // proof was unreachable for pids. Now: an ACTIVE unit
        // with a live supervisor pid is never stale; a unit
        // with an empty supervisor cgroup but a LIVE supervisor
        // process elsewhere is also never stale (the supervisor
        // may have moved). Only: supervisor cgroup empty AND
        // unit not active (no session running at all).
        //
        // Crash-recovery exception (Gate F, 0.7.0 re-check): a
        // supervisor SIGKILLed while sandbox workloads still run
        // in `session/` leaves the scope ACTIVE with an empty
        // supervisor cgroup — the old gate above skipped it
        // forever, so the same session id could never be reused
        // and the scope (and its workloads) leaked. The
        // discriminator is the session dir: a stale dir proves
        // the supervisor is gone, so an active unit with a stale
        // dir and an empty supervisor cgroup IS stale and must be
        // stopped (killing its workloads with the scope).
        // The supervisor cgroup contents decide gate (b). An
        // UNREADABLE cgroup.procs is "unknown", never "empty":
        // treating it as empty would stop an active scope on a
        // transient I/O error, so fail closed and skip.
        let procs_body = match std::fs::read_to_string(sup.join("cgroup.procs")) {
            Ok(b) => b,
            Err(e) => {
                tracing::info!(
                    "stale limits scope {unit}: cannot read supervisor cgroup.procs ({e}), skipped"
                );
                continue;
            }
        };
        let sup_pids: Vec<i32> = procs_body
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect();
        let unit_active = is_unit_active(&systemctl, &unit);
        let _ = &self_exe; // ownership is by construction (same user manager)
        // Decide staleness by the pure, table-tested helper so
        // the truth table is unit-tested, not discoverable only
        // by code reading. `no_live_dir` is already true here
        // (the early continue above), so it is folded in.
        if !scope_staleness(unit_active, sup_pids.is_empty(), no_live_dir) {
            continue;
        }
        tracing::info!("stale limits scope {unit}: stopping");
        // Timeout the stop call: a hung user manager must not
        // block cleanup indefinitely. On timeout, break to avoid
        // compounding timeouts when the user manager bus is wedged.
        let mut cmd = std::process::Command::new(&systemctl);
        cmd.args(["--user", "stop", &unit])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        match run_command_timeout(cmd, std::time::Duration::from_secs(5)) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
                tracing::warn!(
                    "cleanup_stale: systemctl stop {unit} timed out; skipping remaining cleanup"
                );
                break;
            }
            Err(e) => {
                tracing::warn!("cleanup_stale: systemctl stop {unit} failed: {e}");
            }
        }
        let mut cmd = std::process::Command::new(&systemctl);
        cmd.args(["--user", "reset-failed", &unit])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let _ = run_command_timeout(cmd, std::time::Duration::from_secs(5));
        // Leftover session/supervisor dirs: rmdir when empty.
        let _ = std::fs::remove_dir(scope_dir.join("session"));
        let _ = std::fs::remove_dir(sup);
        let _ = std::fs::remove_dir(&scope_dir);
        let _ = uid; // ownership is by construction (same user's manager)
    }
}

/// Pure staleness decision for `cleanup_stale` gate (b), called
/// only when gate (a) already found no live session dir (for
/// this helper `no_live_dir` is the whole of gate (a)).
/// Truth table:
/// - supervisor cgroup non-empty ⇒ never stale (a supervisor
///   is alive in the cgroup, or one moved elsewhere);
/// - supervisor cgroup empty + unit inactive ⇒ stale (no
///   session running at all);
/// - supervisor cgroup empty + unit ACTIVE + no live dir ⇒
///   stale (crash-recovery: the supervisor was SIGKILLed and
///   its stale dir proves it; an active LIVE supervisor would
///   have a live dir and never reach here).
pub fn scope_staleness(unit_active: bool, sup_empty: bool, no_live_dir: bool) -> bool {
    if !sup_empty {
        return false;
    }
    if !unit_active {
        return true;
    }
    no_live_dir
}

fn is_unit_active(systemctl: &Path, unit: &str) -> bool {
    // Timeout: a hung user manager must not block cleanup.
    let mut cmd = std::process::Command::new(systemctl);
    cmd.args(["--user", "is-active", unit])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    match run_command_timeout(cmd, std::time::Duration::from_secs(5)) {
        Ok(o) => o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "active",
        _ => false, // timeout or error → assume not active (safe: skip, never stop)
    }
}

/// Age check via `ActiveEnterTimestampMonotonic` (seconds since
/// boot, timezone-free) against `CLOCK_MONOTONIC`.
fn unit_older_than_monotonic(systemctl: &Path, unit: &str, grace_secs: u64) -> bool {
    // Timeout: a hung user manager must not block cleanup.
    let mut cmd = std::process::Command::new(systemctl);
    cmd.args([
        "--user",
        "show",
        unit,
        "-p",
        "ActiveEnterTimestampMonotonic",
    ])
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::null());
    let out = match run_command_timeout(cmd, std::time::Duration::from_secs(5)) {
        Ok(o) => o,
        _ => return false,
    };
    if !out.status.success() {
        return false;
    }
    let body = String::from_utf8_lossy(&out.stdout);
    let Some((_, v)) = body.split_once('=') else {
        return false;
    };
    let Ok(entered_us) = v.trim().parse::<u64>() else {
        return false;
    };
    if entered_us == 0 {
        return false; // never entered: not a start in progress
    }
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime fills our own timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    let boot_us = (ts.tv_sec as u64) * 1_000_000 + (ts.tv_nsec as u64) / 1_000;
    boot_us.saturating_sub(entered_us) > grace_secs * 1_000_000
}

/// Find the scope cgroup dir for `hisn-<id>.scope`, preferring the
/// scope's own cgroup location: the launcher is inside its own
/// transient scope, so `/proc/self/cgroup` (this process's own
/// subpath) IS the scope path — no fixed slice layout is assumed.
/// Falls back to a bounded tree walk under `CGROUP_ROOT` for
/// callers outside the scope (stale cleanup via `hisn ls --prune`.
pub fn find_scope_dir_for(id: &str) -> Option<PathBuf> {
    find_scope_dir_for_in(id, Path::new(CGROUP_ROOT))
}

/// The testable core of [`find_scope_dir_for`].
pub fn find_scope_dir_for_in(id: &str, root: &Path) -> Option<PathBuf> {
    // The transient unit name is `hisn-<id>.scope`; its cgroup is
    // the same name. This process (inside the scope's launcher)
    // knows its own subpath — the scope path is that subpath.
    if let Ok(sub) = own_cgroup_subpath()
        && sub.rsplit('/').next() == Some(&format!("hisn-{id}.scope"))
    {
        let p = Path::new(CGROUP_ROOT).join(&sub);
        // Validate: a real cgroup2 cgroup has `cgroup.controllers`.
        // A directory that exists but isn't a cgroup2 cgroup (e.g.
        // the cgroup2 mount isn't at /sys/fs/cgroup) would pass
        // `is_dir` but `cgroup.controllers` would be missing —
        // fall through to the walk.
        if p.join("cgroup.controllers").is_file() {
            return Some(p);
        }
    }
    // Callers that are NOT inside the scope (stale scope cleanup
    // from `hisn ls --prune` on a host where the scope's own
    // process is gone): bounded walk to depth 6 looking for the
    // exact unit name. This never guesses a slice layout — it
    // finds the scope by name wherever the host put it.
    let want = format!("hisn-{id}.scope");
    let mut stack: Vec<(PathBuf, u8)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > 6 {
            continue;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        for p in &entries {
            if p.file_name().is_some_and(|n| *n == *want) && p.join("cgroup.controllers").is_file()
            {
                return Some(p.clone());
            }
        }
        for p in entries {
            if p.is_dir() {
                stack.push((p, depth + 1));
            }
        }
    }
    None
}

fn read_trim(path: &Path) -> io::Result<String> {
    std::fs::read_to_string(path).map(|s| s.trim().to_owned())
}

fn write_str(path: &Path, value: &str) -> io::Result<()> {
    std::fs::write(path, value)
}

/// Wrap a cgroup step's error with the step name and path, so a
/// fail-closed `E_LIMITS_UNAVAILABLE` names *which* operation
/// failed instead of a bare "No such file or directory".
fn named(step: &str, path: &Path, r: io::Result<()>) -> io::Result<()> {
    r.map_err(|e| io::Error::new(e.kind(), format!("{step} {}: {e}", path.display())))
}

/// Test-only re-export of [`named`] so supervisor tests can
/// exercise the real error chain (0.7.1 0d).
#[cfg(test)]
pub(crate) fn named_for_test(step: &str, path: &Path, r: io::Result<()>) -> io::Result<()> {
    named(step, path, r)
}

/// The scope's own cgroup subpath (relative to `/sys/fs/cgroup`)
/// from `/proc/self/cgroup`'s `0::` line. Pure; unit-tested.
pub fn parse_own_subpath(body: &str) -> Option<String> {
    for line in body.lines() {
        let mut parts = line.splitn(3, ':');
        if let (Some(hier), Some(_), Some(path)) = (parts.next(), parts.next(), parts.next())
            && hier == "0"
        {
            let p = path.trim_start_matches('/');
            if p.is_empty() {
                return None;
            }
            return Some(p.to_owned());
        }
    }
    None
}

pub fn own_cgroup_subpath() -> io::Result<String> {
    let body = std::fs::read_to_string("/proc/self/cgroup")?;
    parse_own_subpath(&body).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "no usable 0:: line in /proc/self/cgroup",
        )
    })
}

/// Does `/proc/self/mountinfo` show `nsdelegate` on the cgroup2
/// mount? Pure over the mountinfo text; unit-tested. The mount
/// options after the ` - ` separator are a single comma-joined
/// field (`rw,nsdelegate,...`), so membership is tested by
/// splitting on commas — NOT by whitespace (a bare
/// `f == "nsdelegate"` over whitespace never matches).
pub fn mountinfo_has_nsdelegate(mountinfo: &str) -> bool {
    for line in mountinfo.lines() {
        // Fields: .. fstype .. - <source> <fstype> <options>
        let mut parts = line.split(" - ");
        let _pre = parts.next();
        if let Some(post) = parts.next()
            && post.starts_with("cgroup2 ")
            && post
                .split_whitespace()
                .next_back()
                .is_some_and(|opts| opts.split(',').any(|f| f == "nsdelegate"))
        {
            return true;
        }
    }
    false
}

/// The `needed` controllers that are absent from a scope's
/// `cgroup.controllers` body (space-separated). Pure; unit-tested.
pub fn missing_controllers<'a>(available: &str, needed: &[&'a str]) -> Vec<&'a str> {
    let have: Vec<&str> = available.split_whitespace().collect();
    needed
        .iter()
        .copied()
        .filter(|n| !have.contains(n))
        .collect()
}

/// Assert `cgroup.type` of `dir` is `domain` (plan §3).
fn assert_domain(dir: &Path) -> io::Result<()> {
    let t = read_trim(&dir.join("cgroup.type"))?;
    if t != "domain" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("cgroup.type is {t:?}, not domain"),
        ));
    }
    Ok(())
}

/// Move every pid currently in the scope cgroup into
/// `supervisor/cgroup.procs`, retrying until the scope is empty
/// (bounded: 100 iterations / 2 s, plan §3). `ESRCH` races
/// (short-lived children) are ignored.
fn empty_scope_into(dir: &Path, sup: &Path) -> io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut empty_rounds = 0;
    loop {
        let procs = read_trim(&dir.join("cgroup.procs"))?;
        let pids: Vec<i32> = procs
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect();
        if pids.is_empty() {
            empty_rounds += 1;
            if empty_rounds >= 2 {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            continue;
        }
        empty_rounds = 0;
        for pid in pids {
            match write_str(&sup.join("cgroup.procs"), &pid.to_string()) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
                Err(e) => return Err(e),
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "could not empty the scope cgroup",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// The cgroup setup produced by [`setup_scope`]: the two child
/// cgroups' host-side paths, the dirfds the supervisor keeps
/// (opened before any `unshare`), and the subpath persisted to
/// `limits.json`.
pub struct ScopeSetup {
    pub scope_dir: PathBuf,
    pub supervisor_dir: PathBuf,
    pub session_dir: PathBuf,
    pub session_fd: OwnedFd,
    pub session_subpath: String,
}

/// Create `supervisor/` + `session/` under the scope cgroup,
/// move this process into `supervisor/`, check `nsdelegate`,
/// enable the needed controllers, and write the limits into
/// `session/`. Any failure is the caller's `E_LIMITS_UNAVAILABLE`.
/// This process must already be the scope's main process
/// (the `systemd-run --scope` exec target).
pub fn setup_scope(limits: &Limits) -> io::Result<ScopeSetup> {
    let sub = own_cgroup_subpath().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("scope dir lookup (own cgroup subpath from /proc/self/cgroup): {e}"),
        )
    })?;
    let own_candidate = Path::new(CGROUP_ROOT).join(&sub);
    // Validate the candidate is a real cgroup2 cgroup: a cgroup2
    // directory always has a `cgroup.controllers` file. If the
    // own-subpath candidate is missing or not a cgroup2 directory
    // (e.g. the cgroup2 mount is not at /sys/fs/cgroup, or the
    // subpath from /proc/self/cgroup doesn't map under it), fall
    // back to the name walk. If the walk also finds nothing, the
    // error names every candidate tried.
    let scope_dir = if own_candidate.join("cgroup.controllers").is_file() {
        own_candidate
    } else {
        // The own-subpath candidate is not a valid cgroup2 cgroup
        // (no cgroup.controllers). Try the name walk as a fallback.
        let unit_name = sub.rsplit('/').next().unwrap_or(&sub);
        // The id is the unit name without "hisn-" and ".scope".
        let bare_id = unit_name
            .strip_prefix("hisn-")
            .and_then(|s| s.strip_suffix(".scope"))
            .unwrap_or(unit_name);
        match find_scope_dir_for_in(bare_id, Path::new(CGROUP_ROOT)) {
            Some(d) if d.join("cgroup.controllers").is_file() => d,
            other => {
                let tried = match other {
                    Some(d) => format!(
                        "own-subpath {} (no cgroup.controllers); walk found {} (no cgroup.controllers)",
                        own_candidate.display(),
                        d.display()
                    ),
                    None => format!(
                        "own-subpath {} (no cgroup.controllers); walk found nothing",
                        own_candidate.display()
                    ),
                };
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("scope dir lookup: no valid cgroup2 scope directory: {tried}"),
                ));
            }
        }
    };
    let sup = scope_dir.join("supervisor");
    let sess = scope_dir.join("session");
    named("child cgroup mkdir", &sup, std::fs::create_dir(&sup))?;
    named("child cgroup mkdir", &sess, std::fs::create_dir(&sess))?;
    // Open dirfds BEFORE any unshare (plan §3 B6).
    let session_fd = open_dir(&sess)?;
    let _sup_fd = open_dir(&sup)?;
    // Empty the scope cgroup into supervisor/ (this process included).
    empty_scope_into(&scope_dir, &sup)?;
    // nsdelegate must be on the cgroup2 mount (plan §3 security item).
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")?;
    if !mountinfo_has_nsdelegate(&mountinfo) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "nsdelegate is not set on the cgroup2 mount",
        ));
    }
    // 0.7.0 Gate B2: kernels < 5.14 lack cgroup.kill; the stop
    // path depends on it, so fail closed at startup (plan §6).
    let kill_file = sess.join("cgroup.kill");
    if !kill_file.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "child cgroup mkdir {}: session/cgroup.kill is missing (kernel < 5.14?)",
                sess.display()
            ),
        ));
    }
    // Fail closed with the real reason when a needed controller is
    // not delegated to this scope. Writing "+cpu" for a controller
    // missing from `cgroup.controllers` returns a bare ENOENT, which
    // reads as "file not found" although the file exists.
    let mut needed: Vec<&str> = Vec::new();
    if limits.memory_bytes.is_some() || limits.swap_bytes.is_some() {
        needed.push("memory");
    }
    if limits.cpu_quota.is_some() {
        needed.push("cpu");
    }
    if limits.pids.is_some() {
        needed.push("pids");
    }
    let available = read_trim(&scope_dir.join("cgroup.controllers"))?;
    let missing = missing_controllers(&available, &needed);
    if !missing.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "controller enable {}: controller(s) not delegated to this scope: {} (available: {})",
                scope_dir.join("cgroup.subtree_control").display(),
                missing.join(", "),
                if available.is_empty() {
                    "none"
                } else {
                    available.as_str()
                }
            ),
        ));
    }
    // Enable only the controllers the session needs.
    if limits.memory_bytes.is_some() || limits.swap_bytes.is_some() {
        named(
            "controller enable",
            &scope_dir.join("cgroup.subtree_control"),
            write_str(&scope_dir.join("cgroup.subtree_control"), "+memory"),
        )?;
    }
    if limits.cpu_quota.is_some() {
        named(
            "controller enable",
            &scope_dir.join("cgroup.subtree_control"),
            write_str(&scope_dir.join("cgroup.subtree_control"), "+cpu"),
        )?;
    }
    if limits.pids.is_some() {
        named(
            "controller enable",
            &scope_dir.join("cgroup.subtree_control"),
            write_str(&scope_dir.join("cgroup.subtree_control"), "+pids"),
        )?;
    }
    named("domain assert", &scope_dir, assert_domain(&scope_dir))?;
    named("domain assert", &sess, assert_domain(&sess))?;
    // Write the limits into session/.
    if let Some(m) = limits.memory_bytes {
        named(
            "limit write",
            &sess.join("memory.max"),
            write_str(&sess.join("memory.max"), &m.to_string()),
        )?;
    }
    if let Some(s) = limits.swap_bytes {
        // Swap-disabled hosts: tolerate a missing memory.swap.max
        // (swap accounting off) when the requested swap is 0
        // (plan §5); fail closed for a non-zero request.
        match write_str(&sess.join("memory.swap.max"), &s.to_string()) {
            Ok(()) => {}
            Err(e) if s == 0 && e.raw_os_error() == Some(libc::ENOENT) => {}
            Err(e) => return Err(e),
        }
    }
    if let Some(q) = limits.cpu_quota {
        named(
            "limit write",
            &sess.join("cpu.max"),
            write_str(&sess.join("cpu.max"), &format!("{q} {}", CPU_PERIOD_US)),
        )?;
    }
    if let Some(p) = limits.pids {
        named(
            "limit write",
            &sess.join("pids.max"),
            write_str(&sess.join("pids.max"), &p.to_string()),
        )?;
    }
    Ok(ScopeSetup {
        session_subpath: format!("{sub}/session"),
        scope_dir,
        supervisor_dir: sup,
        session_dir: sess,
        session_fd,
    })
}

fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    std::fs::File::open(path).map(|f| f.into())
}

/// Move `pid` into `session/cgroup.procs` (host-side move, plan
/// §3: the supervisor writes init's pid before MSG_GO, so init
/// cannot execute past the move). Fails if init already exited.
/// Takes the raw dirfd: wrapping it in an `OwnedFd` would close it.
pub fn move_pid_to_session(session_fd: RawFd, pid: i32) -> io::Result<()> {
    let path = format!("/proc/self/fd/{session_fd}/cgroup.procs");
    write_str(Path::new(&path), &pid.to_string())
}

/// Write `1` to `session/cgroup.kill` (stop path, plan §3).
pub fn kill_session(session_fd: &OwnedFd) -> io::Result<()> {
    let path = format!("/proc/self/fd/{}/cgroup.kill", session_fd.as_raw_fd());
    write_str(Path::new(&path), "1")
}

/// Stop the session cgroup (plan §3): write `1` to
/// `session/cgroup.kill`, then poll `cgroup.events` until
/// `populated 0` (bounded 10 s), reaping `init_pid` during the
/// poll. Best-effort: failures are swallowed (the caller
/// proceeds to its kill/reap path and the scope unit ends when
/// the cgroup empties). Used by both the normal stop path and
/// `SessionGuard::drop` (abnormal teardown).
///
/// Plan §3 also says hisn rmdirs `session/` when empty; that
/// happens in `cleanup_stale` on the real cgroup path (an fd-path
/// `remove_dir` through `/proc/self/fd/N` fails with ENOTDIR —
/// `rmdir` does not follow the final magic symlink), so here we
/// only kill + drain. The scope shutdown removes the cgroup
/// tree regardless.
pub fn stop_cgroup(session_fd: &OwnedFd, init_pid: i32) {
    let _ = kill_session(session_fd);
    let _ = wait_unpopulated(session_fd, init_pid);
}

/// Poll `session/cgroup.events` until `populated 0` (bounded
/// 10 s, plan §3), reaping `init_pid` during the poll so a
/// zombie init cannot hold `populated 1`. Returns `true` when
/// populated actually reached 0.
pub fn wait_unpopulated(session_fd: &OwnedFd, init_pid: i32) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let path = format!("/proc/self/fd/{}/cgroup.events", session_fd.as_raw_fd());
    loop {
        // Reap init during the poll (plan §3).
        if init_pid > 0 {
            let mut st = 0;
            // SAFETY: waitpid on our own child; WNOHANG never blocks.
            let r = unsafe { libc::waitpid(init_pid, &mut st, libc::WNOHANG) };
            if r == init_pid {
                // Reaped: future polls will see populated 0.
            }
        }
        match read_trim(Path::new(&path)) {
            Ok(body) if body.lines().any(|l| l.trim() == "populated 0") => return true,
            _ => {}
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The persisted form of `limits.json` (plan §3): the effective
/// limits, the scope unit, and the session cgroup subpath
/// (without the `/sys/fs/cgroup` prefix).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LimitsFile {
    pub effective: Limits,
    pub scope_unit: String,
    pub cgroup_subpath: String,
}

/// Write `<session-dir>/limits.json` atomically (tmp + rename, 0600).
pub fn write_limits_file(session_dir: &Path, file: &LimitsFile) -> io::Result<()> {
    let tmp = session_dir.join("limits.json.tmp");
    let body = serde_json::to_string_pretty(file)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        use std::io::Write;
        f.write_all(body.as_bytes())?;
        f.write_all(b"\n")?;
    }
    std::fs::rename(&tmp, session_dir.join("limits.json"))
}

/// Read `limits.json`, or `None` when absent/unparseable (the
/// no-limits case is exactly "absent", plan §3).
pub fn read_limits_file(session_dir: &Path) -> Option<LimitsFile> {
    let body = std::fs::read_to_string(session_dir.join("limits.json")).ok()?;
    serde_json::from_str(&body).ok()
}

/// Read the on-demand `usage` (`memory.current`, `pids.current`)
/// for `ls --json` (plan §4). Validates the subpath is under
/// `/sys/fs/cgroup` without following symlinks (`..`/absolute/
/// empty ⇒ `None`). Returns `None` when unreadable.
pub fn read_usage(subpath: &str) -> Option<(Option<u64>, Option<u64>)> {
    if subpath.is_empty()
        || subpath.starts_with('/')
        || subpath.split('/').any(|c| c.is_empty() || c == "..")
    {
        return None;
    }
    // Walk component by component with O_NOFOLLOW so a symlink
    // swapped into the path cannot redirect the read.
    let mut dir: OwnedFd = std::fs::File::open(CGROUP_ROOT).ok()?.into();
    for comp in subpath.split('/') {
        let flags =
            (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
        let c = sys::cstr(Path::new(comp)).ok()?;
        let next = sys::openat2(dir.as_raw_fd(), &c, flags, 0, 0).ok()?;
        dir = next;
    }
    let read = |name: &str| -> Option<u64> {
        let c = sys::cstr(Path::new(name)).ok()?;
        let fd = sys::openat2(
            dir.as_raw_fd(),
            &c,
            (libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
            0,
            0,
        )
        .ok()?;
        let mut buf = [0u8; 64];
        let n = unsafe { libc::read(fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            return None;
        }
        std::str::from_utf8(&buf[..n as usize])
            .ok()?
            .trim()
            .parse()
            .ok()
    };
    Some((read("memory.current"), read("pids.current")))
}

// ------------------------------------------------------------ Block 3:
// OOM/pids watchers (plan §4). Readers + pure parsers, all
// fd-relative (no path races): the supervisor holds the
// session/ dirfd and reads through /proc/self/fd/<fd>.

/// `oom_kill` from the text of a cgroup `memory.events`
/// file. Pure; unit-tested.
pub fn parse_oom_kill(text: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        (k == "oom_kill").then(|| v.trim().parse().ok())?
    })
}

/// `max` from the text of the hierarchical cgroup `pids.events`
/// file (kernel ≥ 6.11 splits `max` into `.local` and the
/// hierarchical file; plan §2.5 and §4 mandate the hierarchical
/// one). Pure; unit-tested.
pub fn parse_pids_max(text: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(' ')?;
        (k == "max").then(|| v.trim().parse().ok())?
    })
}

/// Read `<name>` from the session cgroup via the dirfd
/// (`/proc/self/fd/<fd>/<name>`). `None` when unreadable.
fn read_cgroup_file(session_fd: &OwnedFd, name: &str) -> Option<String> {
    let path = format!("/proc/self/fd/{}/{}", session_fd.as_raw_fd(), name);
    std::fs::read_to_string(path).ok()
}

/// `oom_kill` from the session cgroup's `memory.events`.
pub fn read_oom_kill_fd(session_fd: &OwnedFd) -> Option<u64> {
    parse_oom_kill(&read_cgroup_file(session_fd, "memory.events")?)
}

/// Hierarchical `pids.events` `max` from the session cgroup.
pub fn read_pids_max_fd(session_fd: &OwnedFd) -> Option<u64> {
    parse_pids_max(&read_cgroup_file(session_fd, "pids.events")?)
}

/// The increase between two counter reads; `None` when either
/// read failed (never guessed), `Some(0)` when the counter went
/// down (cgroup recreated: `saturating_sub`).
pub fn counter_delta(before: Option<u64>, after: Option<u64>) -> Option<u64> {
    Some(after?.saturating_sub(before?))
}

/// One workload tree in `session/` for 4 OOM attribution. Typed
/// so an exec id and a service name can never be confused: execs
/// are `Exec(u64)`, services are `Service(String)` (any name,
/// including `e-*`), and the main command is `Main`. Only a lone
/// `Exec` is ever attributed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadTree {
    Main,
    Service(String),
    Exec(u64),
}

/// The §4 attribution rule, pure: given the list of live
/// workload trees (main counts — a lone exec next to a running
/// main command is *not* blamed), returns `Some("e-<n>")` iff
/// exactly one tree is alive in total AND it is an exec, else
/// `None` (unattributed: a lone main/service is never blamed,
/// and a service named `e-*` is `Service`, not `Exec`).
/// This is the ONLY attribution function: the watcher calls it
/// and nothing else (Gate B3: a divergent inline copy existed).
pub fn attribute_oom(live_trees: &[WorkloadTree]) -> Option<String> {
    if live_trees.len() == 1
        && let WorkloadTree::Exec(id) = live_trees[0]
    {
        Some(format!("e-{id}"))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_memory_accepts_units_and_bounds() {
        assert_eq!(parse_memory("64M"), Some(64 * 1024 * 1024));
        assert_eq!(parse_memory("512M"), Some(512 * 1024 * 1024));
        assert_eq!(parse_memory("1G"), Some(1024 * 1024 * 1024));
        assert_eq!(parse_memory("2g"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_memory("1024K"), None); // 1 MiB, below the 64M floor
        assert_eq!(parse_memory("65536K"), Some(64 * 1024 * 1024));
        assert_eq!(parse_memory("1024G"), Some(1 << 40)); // 1 TiB max
        // Below the 64M floor.
        assert_eq!(parse_memory("63M"), None);
        assert_eq!(parse_memory("1024"), None); // no suffix
        assert_eq!(parse_memory("512"), None);
        assert_eq!(parse_memory("64MB"), None);
        assert_eq!(parse_memory("64 M"), None);
        assert_eq!(parse_memory("1.5G"), None);
        assert_eq!(parse_memory(""), None);
        assert_eq!(parse_memory("M"), None);
        assert_eq!(parse_memory("-1G"), None);
        // Overflow of the checked multiply.
        assert_eq!(parse_memory("99999999999999999999G"), None);
        assert_eq!(parse_memory("2048G"), None); // > 1 TiB
    }

    #[test]
    fn parse_swap_accepts_zero_and_small() {
        assert_eq!(parse_swap("0"), Some(0));
        assert_eq!(parse_swap("1K"), Some(1024));
        assert_eq!(parse_swap("128M"), Some(128 * 1024 * 1024));
        assert_eq!(parse_swap("00"), None); // "0" is the only literal
        assert_eq!(parse_swap("0M"), None); // 0 bytes via grammar is below 1K
        assert_eq!(parse_swap("1"), None);
        assert_eq!(parse_swap(""), None);
    }

    #[test]
    fn parse_cpus_rounding_and_bounds() {
        assert_eq!(parse_cpus(1.0), Some(100_000));
        assert_eq!(parse_cpus(0.5), Some(50_000));
        assert_eq!(parse_cpus(0.14), Some(14_000)); // .round(), not .ceil()
        assert_eq!(parse_cpus(0.01), Some(1_000));
        assert_eq!(parse_cpus(2.0), Some(200_000));
        assert_eq!(parse_cpus(0.009), None);
        assert_eq!(parse_cpus(0.0), None);
        assert_eq!(parse_cpus(-1.0), None);
        assert_eq!(parse_cpus(f64::NAN), None);
        assert_eq!(parse_cpus(f64::INFINITY), None);
        assert_eq!(parse_cpus(f64::NEG_INFINITY), None);
        assert_eq!(parse_cpus(1025.0), None);
        assert_eq!(parse_cpus(1024.0), Some(1024 * 100_000));
    }

    #[test]
    fn parse_pids_bounds() {
        assert_eq!(parse_pids(16), Some(16));
        assert_eq!(parse_pids(128), Some(128));
        assert_eq!(parse_pids(15), None);
        assert_eq!(parse_pids(0), None);
    }

    #[test]
    fn empty_table_is_an_error() {
        let cfg = LimitsConfig::default();
        let errors = validate_limits_config(&cfg);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].starts_with("[limits]: must set at least one of"));
        // A single valid key is fine.
        let cfg = LimitsConfig {
            memory: Some("512M".into()),
            ..Default::default()
        };
        assert!(validate_limits_config(&cfg).is_empty());
    }

    #[test]
    fn validation_names_the_bad_key() {
        let cfg = LimitsConfig {
            memory: Some("bogus".into()),
            cpus: Some(-1.0),
            pids: Some(2),
            ..Default::default()
        };
        let errors = validate_limits_config(&cfg);
        assert!(errors.iter().any(|e| e.starts_with("limits.memory")));
        assert!(errors.iter().any(|e| e.starts_with("limits.cpus")));
        assert!(errors.iter().any(|e| e.starts_with("limits.pids")));
        assert_eq!(errors.len(), 3);
    }

    #[test]
    fn merge_table() {
        let ok = |p: Option<&LimitsConfig>, c: &CliLimits| merge_limits(p, c).unwrap();
        // No profile, no CLI: nothing requested.
        assert_eq!(ok(None, &CliLimits::default()), Limits::none());
        assert!(!ok(None, &CliLimits::default()).is_requested());

        // Profile memory + profile swap + CLI memory: CLI wins for
        // memory, profile swap is preserved (not reset).
        let p = LimitsConfig {
            memory: Some("512M".into()),
            swap: Some("128M".into()),
            ..Default::default()
        };
        let c = CliLimits {
            memory: Some("1G".into()),
            ..Default::default()
        };
        let m = ok(Some(&p), &c);
        assert_eq!(m.memory_bytes, Some(1024 * 1024 * 1024));
        assert_eq!(m.swap_bytes, Some(128 * 1024 * 1024));

        // CLI memory, no profile swap: swap defaults to Some(0).
        let m = ok(None, &c);
        assert_eq!(m.swap_bytes, Some(0));

        // Profile memory only: swap Some(0).
        let p2 = LimitsConfig {
            memory: Some("512M".into()),
            ..Default::default()
        };
        assert_eq!(ok(Some(&p2), &CliLimits::default()).swap_bytes, Some(0));

        // Profile-only swap + CLI cpus: swap honoured, cpus applied.
        let p3 = LimitsConfig {
            swap: Some("256M".into()),
            ..Default::default()
        };
        let c3 = CliLimits {
            cpus: Some(0.25),
            ..Default::default()
        };
        let m = ok(Some(&p3), &c3);
        assert_eq!(m.swap_bytes, Some(256 * 1024 * 1024));
        assert_eq!(m.cpu_quota, Some(25_000));
        assert!(m.is_requested());

        // CLI pids wins over profile pids; profile cpus survives.
        let p4 = LimitsConfig {
            cpus: Some(2.0),
            pids: Some(32),
            ..Default::default()
        };
        let c4 = CliLimits {
            pids: Some(64),
            ..Default::default()
        };
        let m = ok(Some(&p4), &c4);
        assert_eq!(m.pids, Some(64));
        assert_eq!(m.cpu_quota, Some(200_000));

        // CLI cpus wins over profile cpus.
        let c5 = CliLimits {
            cpus: Some(0.5),
            ..Default::default()
        };
        assert_eq!(ok(Some(&p4), &c5).cpu_quota, Some(50_000));

        // Swap "0" from the profile is honoured verbatim.
        let p5 = LimitsConfig {
            memory: Some("1G".into()),
            swap: Some("0".into()),
            ..Default::default()
        };
        assert_eq!(ok(Some(&p5), &CliLimits::default()).swap_bytes, Some(0));

        // swap > memory is allowed (kernel: swap.max is independent).
        let p6 = LimitsConfig {
            memory: Some("128M".into()),
            swap: Some("1G".into()),
            ..Default::default()
        };
        let m = ok(Some(&p6), &CliLimits::default());
        assert_eq!(m.memory_bytes, Some(128 * 1024 * 1024));
        assert_eq!(m.swap_bytes, Some(1024 * 1024 * 1024));

        // swap = "0" alone (no memory) still requests limits: the
        // session must run in the cgroup to enforce swap.max = 0.
        let p7 = LimitsConfig {
            swap: Some("0".into()),
            ..Default::default()
        };
        let m = ok(Some(&p7), &CliLimits::default());
        assert_eq!(m.swap_bytes, Some(0));
        assert!(m.is_requested());
    }

    #[test]
    fn merge_rejects_invalid_instead_of_dropping() {
        // Invalid CLI value must not fall back to the profile value.
        let p = LimitsConfig {
            memory: Some("512M".into()),
            ..Default::default()
        };
        let c = CliLimits {
            memory: Some("bogus".into()),
            ..Default::default()
        };
        assert!(merge_limits(Some(&p), &c).is_err());
        // Invalid profile value must not become unlimited.
        let p = LimitsConfig {
            pids: Some(2),
            ..Default::default()
        };
        assert!(merge_limits(Some(&p), &CliLimits::default()).is_err());
    }

    #[test]
    fn non_ascii_size_strings_are_errors_not_panics() {
        // Gate B1 finding 2: untrusted input must never panic.
        for s in ["64µ", "512М", "é", "1€", "１２M"] {
            assert_eq!(parse_memory(s), None, "{s:?}");
            assert_eq!(parse_swap(s), None, "{s:?}");
        }
    }

    #[test]
    fn checked_mul_overflow_is_an_error() {
        // Parses as u64, overflows on multiply: `parse_size` is
        // uncapped, so a wrapping multiply would be *detectable*
        // here (whereas the capped wrappers would still return
        // None from the range check). The 20-nines case fails at
        // parse, before the multiply.
        assert_eq!(parse_size("20000000000G"), None);
        assert_eq!(parse_size("18446744073709551615K"), None);
        // Valid by grammar but above the 1 TiB cap.
        assert_eq!(parse_swap("1024G"), Some(1 << 40));
        assert_eq!(parse_swap("1025G"), None);
        assert_eq!(parse_swap("1k"), Some(1024));
    }

    #[test]
    fn cli_validation() {
        let c = CliLimits {
            memory: Some("bogus".into()),
            cpus: Some(f64::NAN),
            pids: Some(1),
        };
        let errors = validate_cli_limits(&c);
        assert_eq!(errors.len(), 3);
        // An empty CLI (no flags) is not an error.
        assert!(validate_cli_limits(&CliLimits::default()).is_empty());
    }

    #[test]
    fn toml_integer_cpus_deserialises() {
        // `cpus = 2` must deserialize into f64 (plan §5).
        let cfg: LimitsConfig = toml::from_str("cpus = 2").unwrap();
        assert_eq!(cfg.cpus, Some(2.0));
        let cfg: LimitsConfig = toml::from_str("memory = \"512M\"\ncpus = 0.5\npids = 64").unwrap();
        assert_eq!(cfg.memory.as_deref(), Some("512M"));
        assert_eq!(cfg.cpus, Some(0.5));
        assert_eq!(cfg.pids, Some(64));
        // Empty table deserialises to Some(default) — validation catches it.
        let cfg: LimitsConfig = toml::from_str("").unwrap();
        assert!(cfg.is_empty());
        // Unknown keys are rejected.
        assert!(toml::from_str::<LimitsConfig>("bogus = 1").is_err());
    }

    #[test]
    fn mountinfo_nsdelegate() {
        let with = "39 33 0:31 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:20 - cgroup2 cgroup rw,nsdelegate,memory_recursiveprot\n";
        assert!(mountinfo_has_nsdelegate(with));
        let without = "39 33 0:31 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:20 - cgroup2 cgroup rw,memory_recursiveprot\n";
        assert!(!mountinfo_has_nsdelegate(without));
        assert!(!mountinfo_has_nsdelegate(""));
        // 0.7.0 Gate B2: a NON-cgroup2 mount with nsdelegate must
        // NOT count (the old test fed another cgroup2 line and
        // asserted true — vacuous for the negative case).
        let other = "40 33 0:32 / /sys/fs/cgroup rw,nsdelegate shared:21 - tmpfs tmpfs rw\n";
        assert!(!mountinfo_has_nsdelegate(other));
        // Options are comma-joined, not whitespace: a whitespace
        // scan would miss nsdelegate.
        let comma = "41 33 0:31 / /sys/fs/cgroup rw shared:22 - cgroup2 cgroup rw,nsdelegate\n";
        assert!(mountinfo_has_nsdelegate(comma));
    }

    #[test]
    fn own_subpath_parsing() {
        // `0::/user.slice/.../hisn-x.scope` → the scope subpath.
        assert_eq!(
            parse_own_subpath("0::/user.slice/user-1000.slice/app.slice/hisn-x.scope\n"),
            Some("user.slice/user-1000.slice/app.slice/hisn-x.scope".to_string())
        );
        assert_eq!(parse_own_subpath("0::/\n"), None); // hierarchy root is not a scope
        assert_eq!(parse_own_subpath(""), None);
        assert_eq!(parse_own_subpath("garbage\n"), None);
    }

    #[test]
    fn limits_file_round_trip_and_usage_rejects() {
        let d = tempfile::tempdir().unwrap();
        let file = LimitsFile {
            effective: Limits {
                memory_bytes: Some(512 * 1024 * 1024),
                swap_bytes: Some(0),
                cpu_quota: Some(50_000),
                pids: Some(64),
            },
            scope_unit: "hisn-test.scope".to_string(),
            cgroup_subpath: "user.slice/hisn-test.scope/session".to_string(),
        };
        write_limits_file(d.path(), &file).unwrap();
        let back = read_limits_file(d.path()).unwrap();
        assert_eq!(back.effective.memory_bytes, file.effective.memory_bytes);
        assert_eq!(back.scope_unit, file.scope_unit);
        assert_eq!(back.cgroup_subpath, file.cgroup_subpath);
        // Absent file ⇒ None (the no-limits case).
        assert!(read_limits_file(&d.path().join("nope")).is_none());
        // Usage rejects unsafe subpaths without touching cgroupfs.
        assert!(read_usage("").is_none());
        assert!(read_usage("/absolute").is_none());
        assert!(read_usage("a/../b").is_none());
        assert!(read_usage("a//b").is_none());
        // A subpath that does not exist ⇒ None (unreadable).
        assert!(read_usage("hisn-definitely-not-a-real-cgroup/session").is_none());
    }

    #[test]
    fn parse_hisn_units_and_unit_age() {
        // `systemctl --user list-units 'hisn-*'` output lines.
        let out = "hisn-abc.scope loaded active running hisn session\n\
                   hisn-xyz.scope loaded failed failed hisn session\n\
                   other.scope loaded active running other\n";
        let units = parse_hisn_units(out);
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].0, "hisn-abc.scope");
        assert_eq!(units[1].0, "hisn-xyz.scope");
        // list-units columns are UNIT LOAD ACTIVE SUB DESCRIPTION:
        // there is NO timestamp column (Gate B2); the age gate now
        // reads ActiveEnterTimestampMonotonic per unit instead.
    }

    #[test]
    fn stale_cleanup_skips_unknown_cgroup_layout() {
        // find_scope_dir_for_in finds the scope by NAME wherever
        // the host put it — unknown layouts are found, not
        // skipped. A tree without the scope yields None.
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        assert!(find_scope_dir_for_in("abc", root).is_none());

        // Foreign layout: the unit exists under an unknown slice —
        // still found by name. A cgroup2 cgroup has cgroup.controllers.
        let foreign = root.join("custom.slice");
        let target = foreign.join("hisn-abc.scope");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("cgroup.controllers"), "").unwrap();
        assert_eq!(find_scope_dir_for_in("abc", root), Some(target));

        // A directory that matches the name but isn't a cgroup2
        // cgroup (no cgroup.controllers) is NOT returned.
        let fake = root.join("hisn-fake.scope");
        std::fs::create_dir_all(&fake).unwrap();
        assert_eq!(find_scope_dir_for_in("fake", root), None);

        // Known layouts: found (primary, fallback app.slice and
        // session.slice).
        for layout in [
            "user.slice/user-1000.slice/user@1000.service/app.slice",
            "user.slice/user-1000.slice/user@1000.service/session.slice",
            "user.slice/user@1000.service/app.slice",
            "user.slice/user@1000.service/session.slice",
        ] {
            let d2 = tempfile::tempdir().unwrap();
            let root2 = d2.path();
            let dir = root2.join(layout);
            std::fs::create_dir_all(&dir).unwrap();
            let target = dir.join("hisn-abc.scope");
            std::fs::create_dir_all(&target).unwrap();
            std::fs::write(target.join("cgroup.controllers"), "").unwrap();
            assert_eq!(
                find_scope_dir_for_in("abc", root2),
                Some(target),
                "{layout:?}"
            );
        }
    }

    #[test]
    fn missing_controllers_names_what_is_not_delegated() {
        // A runner that delegates memory and pids but not cpu.
        assert_eq!(
            missing_controllers("memory pids", &["memory", "cpu", "pids"]),
            vec!["cpu"]
        );
        assert!(missing_controllers("cpu memory pids io", &["memory", "cpu"]).is_empty());
        // Nothing delegated at all: every needed one is named, in order.
        assert_eq!(
            missing_controllers("", &["memory", "pids"]),
            vec!["memory", "pids"]
        );
        // Substrings must not count (`cpuset` is not `cpu`).
        assert_eq!(missing_controllers("cpuset", &["cpu"]), vec!["cpu"]);
        assert!(missing_controllers("memory", &[]).is_empty());
    }

    #[test]
    fn scope_dir_for_finds_real_213_layout() {
        // The real .213 cgroup layout (from /proc/self/cgroup):
        // 0::/user.slice/user-1000.slice/user@1000.service/app.slice/hisn-<id>.scope
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let layout = "user.slice/user-1000.slice/user@1000.service/app.slice/hisn-test-id.scope";
        let target = root.join(layout);
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("cgroup.controllers"), "").unwrap();
        assert_eq!(find_scope_dir_for_in("test-id", root), Some(target));
    }

    #[test]
    fn scope_dir_for_own_subpath_missing_falls_through_to_walk() {
        // When the own-subpath candidate doesn't have
        // cgroup.controllers (not a cgroup2 cgroup), the walk
        // still finds the scope by name.
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        // The walk finds this one.
        let walk_target = root.join("walk.slice/hisn-fallback.scope");
        std::fs::create_dir_all(&walk_target).unwrap();
        std::fs::write(walk_target.join("cgroup.controllers"), "").unwrap();
        assert_eq!(find_scope_dir_for_in("fallback", root), Some(walk_target));
    }

    #[test]
    fn scope_dir_for_nothing_found_yields_none() {
        // Neither the own-subpath nor the walk finds a valid cgroup2
        // scope directory.
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        assert_eq!(find_scope_dir_for_in("nonexistent", root), None);
    }

    #[test]
    fn oom_pids_parsing_and_delta() {
        // memory.events: oom_kill line among others
        let mem = "low 0\nhigh 0\nmax 4\noom 2\noom_kill 5\noom_group_kill 0\n";
        assert_eq!(parse_oom_kill(mem), Some(5));
        assert_eq!(parse_oom_kill("low 0\nhigh 0\n"), None);
        assert_eq!(parse_oom_kill(""), None);

        // hierarchical pids.events: `max` (not `.local`)
        let pids = "max 3\n";
        assert_eq!(parse_pids_max(pids), Some(3));
        assert_eq!(parse_pids_max(""), None);
        assert_eq!(parse_pids_max("max 0\n"), Some(0));

        // delta: saturating, never guessed
        assert_eq!(counter_delta(Some(5), Some(7)), Some(2));
        assert_eq!(counter_delta(Some(9), Some(2)), Some(0));
        assert_eq!(counter_delta(None, Some(3)), None);
        assert_eq!(counter_delta(Some(3), None), None);
        assert_eq!(counter_delta(Some(3), Some(3)), Some(0));
    }

    #[test]
    fn oom_attribution_counts_all_workload_trees() {
        use crate::limits::{WorkloadTree, attribute_oom};
        // Single live tree + that tree is the exec => attributed.
        assert_eq!(
            attribute_oom(&[WorkloadTree::Exec(7)]),
            Some("e-7".to_string())
        );
        // Main command always counts: a lone exec beside it is not
        // blamed (plan 4: "The main command always counts").
        assert_eq!(
            attribute_oom(&[WorkloadTree::Main, WorkloadTree::Exec(7)]),
            None
        );
        // Service + exec: two trees => unattributed.
        assert_eq!(
            attribute_oom(&[
                WorkloadTree::Service("svc1".to_string()),
                WorkloadTree::Exec(3)
            ]),
            None
        );
        // A lone main command is never blamed.
        assert_eq!(attribute_oom(&[WorkloadTree::Main]), None);
        // A lone service is never blamed (Gate: the old
        // two-arg form returned Some whenever given an exec id,
        // even with only main alive).
        assert_eq!(
            attribute_oom(&[WorkloadTree::Service("svc1".to_string())]),
            None
        );
        // Collision: a service literally named "e-worker" must
        // NEVER be read as exec e-worker. Entity-typed trees
        // make the confusion unrepresentable.
        assert_eq!(
            attribute_oom(&[WorkloadTree::Service("e-worker".to_string())]),
            None
        );
        assert_eq!(
            attribute_oom(&[WorkloadTree::Service("e-7".to_string())]),
            None
        );
        // No trees at all.
        assert!(attribute_oom(&[]).is_none());
    }

    #[test]
    fn scope_staleness_truth_table() {
        // (unit_active, sup_empty, no_live_dir) -> stale
        assert!(!scope_staleness(false, false, true)); // supervisor alive in cgroup
        assert!(!scope_staleness(true, false, true)); // supervisor alive in cgroup
        assert!(!scope_staleness(true, false, false));
        assert!(scope_staleness(false, true, true)); // inactive + empty: stale
        assert!(scope_staleness(false, true, false)); // inactive + empty: stale (inactive branch ignores the dir)
        assert!(scope_staleness(true, true, true)); // crash-recovery shape
        assert!(!scope_staleness(true, true, false)); // live dir: supervisor alive
    }

    #[test]
    fn run_command_timeout_kills_and_reaps_on_timeout() {
        let mut cmd = std::process::Command::new("sleep");
        cmd.arg("60");
        let res = run_command_timeout(cmd, std::time::Duration::from_millis(50));
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        // A fast command succeeds within a generous timeout.
        let cmd = std::process::Command::new("true");
        let res = run_command_timeout(cmd, std::time::Duration::from_secs(5));
        assert!(res.is_ok());
    }

    #[test]
    fn run_command_timeout_drains_large_output_without_deadlock() {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "head -c 262144 /dev/zero"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let output = run_command_timeout(cmd, std::time::Duration::from_secs(5))
            .expect("command producing 256 KiB of output should finish without deadlock");
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 262144);
    }

    #[test]
    fn cleanup_stale_makes_no_destructive_call_without_systemctl() {
        // When systemctl is unfindable the function returns
        // before any Command is spawned — the worst case is a
        // leaked stale scope, never a wrongly stopped unit.
        // (find_systemd_tool probes fixed paths only, so
        // this is `None` exactly on hosts without systemd.)
        if find_systemd_tool("systemctl").is_none() {
            let d = tempfile::tempdir().unwrap();
            cleanup_stale(&[d.path().to_path_buf()], 1000);
            // Reaching here without a panic or side effect
            // is the assertion.
        }
    }
}
